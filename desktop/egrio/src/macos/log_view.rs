//! The log on macOS: every line in one read-only text view (TextKit 1) that
//! scrolls.
//!
//! - A selection crosses lines and is copied as plain text: the view is
//!   selectable, neither editable nor rich (`NSText.h`).
//! - A line that goes on starts under its message: the paragraph style's
//!   `headIndent`, "the indentation of the paragraph's lines other than the
//!   first" (`NSParagraphStyle.h`), as wide as the characters before the
//!   message.
//! - Every line fragment has the same height and baseline, whatever fonts
//!   its glyphs come from: the layout manager asks its delegate before it
//!   keeps a line fragment (`NSLayoutManager.h`,
//!   `layoutManager:shouldSetLineFragmentRect:lineFragmentUsedRect:baselineOffset:inTextContainer:forGlyphRange:`).
//! - The colors are AppKit's semantic ones, resolved for the appearance
//!   each time the text draws.
//! - The selection stays over its characters as lines leave and come: the
//!   view moves it behind text its storage takes, so it is put back. While
//!   the pointer selects, the text stays as it is: `mouseDown:` returns when
//!   the button is up, and the lines that came meanwhile show then.
//! - A view at its end stays there through its own size changes: a text
//!   view of another width scrolls to what it showed at its top (seen in
//!   `setFrameSize:` on macOS 27; no header states it), which is the
//!   reader's place only away from the end. The layout manager uses
//!   non-contiguous layout without background idle layout
//!   (`allowsNonContiguousLayout`, `backgroundLayoutEnabled`,
//!   `NSLayoutManager.h`), so head trims and arrivals lay out only the
//!   visible viewport or the text's end (`ensureLayoutForBoundingRect:inTextContainer:`
//!   and `ensureLayoutForCharacterRange:`) instead of re-typesetting every
//!   off-screen line.

use std::cell::{Cell, RefCell};
use std::ptr::NonNull;

use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObjectProtocol, ProtocolObject};
use objc2::{
    define_class, msg_send, sel, AnyThread, DeclaredClass, MainThreadMarker, MainThreadOnly,
};
use objc2_app_kit::{
    NSAutoresizingMaskOptions, NSBorderType, NSEvent, NSFontAttributeName,
    NSForegroundColorAttributeName, NSLayoutManager, NSLayoutManagerDelegate,
    NSMutableParagraphStyle, NSParagraphStyleAttributeName, NSScrollView, NSTextContainer,
    NSTextView, NSViewBoundsDidChangeNotification, NSViewFrameDidChangeNotification,
};
use objc2_foundation::{
    NSAttributedStringKey, NSDictionary, NSMutableAttributedString, NSNotification,
    NSNotificationCenter, NSObject, NSPoint, NSRange, NSRect, NSSize, NSString,
};

use egrio_ui::node::{Log, LogChanges, LogLine, TextStyle, Tone};

use super::style;

/// From one line's top to the next one's.
const LINE_HEIGHT: f64 = 18.0;

/// A text view takes any height its text needs.
const UNLIMITED: f64 = f32::MAX as f64;

define_class!(
    /// Lays a log's lines out one height apart. Its value is a line's
    /// baseline under its top.
    #[unsafe(super(NSObject))]
    #[name = "EgrioLogLineGrid"]
    #[thread_kind = MainThreadOnly]
    #[ivars = f64]
    struct LineGrid;

    unsafe impl NSObjectProtocol for LineGrid {}

    unsafe impl NSLayoutManagerDelegate for LineGrid {
        #[unsafe(method(layoutManager:shouldSetLineFragmentRect:lineFragmentUsedRect:baselineOffset:inTextContainer:forGlyphRange:))]
        fn should_set_line_fragment(
            &self,
            _layout: &NSLayoutManager,
            rect: NonNull<NSRect>,
            used: NonNull<NSRect>,
            baseline: NonNull<f64>,
            _container: &NSTextContainer,
            _glyphs: NSRange,
        ) -> bool {
            // SAFETY: the layout manager gives the line fragment's two
            // rectangles and its baseline to change in place.
            unsafe {
                (*rect.as_ptr()).size.height = LINE_HEIGHT;
                (*used.as_ptr()).size.height = LINE_HEIGHT;
                *baseline.as_ptr() = *self.ivars();
            }
            true
        }
    }
);

pub struct Ivars {
    /// Gives every line its height. The layout manager does not keep it.
    grid: Retained<LineGrid>,
    /// What every character has: the font, the label color and the indent of
    /// a line that goes on.
    attributes: Retained<NSDictionary<NSAttributedStringKey, AnyObject>>,
    /// The lines in the text.
    shown: RefCell<Log>,
    /// The view showed its end when it last moved, so it goes on showing it.
    following: Cell<bool>,
    /// The pointer is selecting.
    selecting: Cell<bool>,
    /// `show` is mutating text storage; intermediate `setFrameSize:` / scroll
    /// notifications wait for `show` to finish laying out and scrolling once.
    updating: Cell<bool>,
    /// The lines that came while the pointer selected.
    waiting: RefCell<Option<Log>>,
}

define_class!(
    #[unsafe(super(NSTextView))]
    #[name = "EgrioLogTextView"]
    #[thread_kind = MainThreadOnly]
    #[ivars = Ivars]
    pub struct LogTextView;

    unsafe impl NSObjectProtocol for LogTextView {}

    impl LogTextView {
        #[unsafe(method(mouseDown:))]
        fn mouse_down(&self, event: &NSEvent) {
            // The view tracks the pointer until the button is up.
            self.ivars().selecting.set(true);
            let _: () = unsafe { msg_send![super(self), mouseDown: event] };
            self.ivars().selecting.set(false);
            if let Some(log) = self.ivars().waiting.take() {
                self.show(&log);
            }
        }

        #[unsafe(method(scrollRectToVisible:))]
        fn scroll_rect_to_visible(&self, rect: NSRect) -> bool {
            if self.ivars().updating.get() {
                false
            } else {
                unsafe { msg_send![super(self), scrollRectToVisible: rect] }
            }
        }

        #[unsafe(method(setFrameSize:))]
        fn set_frame_size(&self, size: NSSize) {
            // While `show` applies a head trim and tail append, skip
            // intermediate scroll updates so the clip view does not jump twice
            // or flash overlay scrollers on every tick.
            if self.ivars().updating.get() {
                let _: () = unsafe { msg_send![super(self), setFrameSize: size] };
                return;
            }
            // The visible area gives the view its width, the layout its
            // height. A height change can happen while scrolling into a
            // non-contiguous layout hole before `egrioLogScrolled:` fires:
            // keep following the end only when widening while already
            // following, or when the viewport is actually at the end.
            let widened = size.width != self.frame().size.width;
            let following = if widened {
                self.ivars().following.get()
            } else {
                self.at_end()
            };
            let _: () = unsafe { msg_send![super(self), setFrameSize: size] };
            if following {
                self.ivars().following.set(true);
                if widened {
                    self.lay_out();
                }
                self.scroll_to_end();
            }
        }

        /// The visible part moved over the text.
        #[unsafe(method(egrioLogScrolled:))]
        fn scrolled(&self, _notification: &NSNotification) {
            if !self.ivars().updating.get() {
                self.ivars().following.set(self.at_end());
            }
        }

        /// The area the text shows in has another size.
        #[unsafe(method(egrioLogResized:))]
        fn resized(&self, _notification: &NSNotification) {
            if self.ivars().following.get() {
                self.scroll_to_end();
            }
        }
    }
);

/// A log's text view in the scroll view that shows it.
pub fn log_view(
    mtm: MainThreadMarker,
    props: &Log,
) -> (Retained<NSScrollView>, Retained<LogTextView>) {
    let scroll = NSScrollView::new(mtm);
    scroll.setBorderType(NSBorderType::NoBorder);
    scroll.setHasVerticalScroller(true);
    scroll.setHasHorizontalScroller(false);
    scroll.setAutohidesScrollers(true);
    scroll.setDrawsBackground(false);

    let font = style::font(TextStyle::Mono);
    // The font's own height in the middle of the line's.
    let baseline =
        ((LINE_HEIGHT - (font.ascender() - font.descender())) / 2.0 + font.ascender()).round();
    let grid = LineGrid::alloc(mtm).set_ivars(baseline);
    let grid: Retained<LineGrid> = unsafe { msg_send![super(grid), init] };
    let paragraph = NSMutableParagraphStyle::new();
    paragraph.setHeadIndent(LogLine::MESSAGE as f64 * font.maximumAdvancement().width);
    let color = style::color(Tone::Default);
    let keys: [&NSAttributedStringKey; 3] = unsafe {
        [
            NSFontAttributeName,
            NSForegroundColorAttributeName,
            NSParagraphStyleAttributeName,
        ]
    };
    let values: [&AnyObject; 3] = [font.as_ref(), color.as_ref(), paragraph.as_ref()];

    let view = LogTextView::alloc(mtm).set_ivars(Ivars {
        grid,
        attributes: NSDictionary::from_slices(&keys, &values),
        shown: RefCell::new(props.clone()),
        following: Cell::new(true),
        selecting: Cell::new(false),
        updating: Cell::new(false),
        waiting: RefCell::new(None),
    });
    let view: Retained<LogTextView> =
        unsafe { msg_send![super(view), initUsingTextLayoutManager: false] };
    view.setEditable(false);
    view.setSelectable(true);
    view.setRichText(false);
    view.setUsesFontPanel(false);
    view.setAutomaticLinkDetectionEnabled(false);
    view.setAutomaticDataDetectionEnabled(false);
    super::text::disable_writing_tools_on_text_view(&view);
    view.setDrawsBackground(false);
    view.setTextContainerInset(NSSize::ZERO);
    // As wide as the visible area, as tall as its text.
    view.setMaxSize(NSSize::new(UNLIMITED, UNLIMITED));
    view.setVerticallyResizable(true);
    view.setHorizontallyResizable(false);
    view.setAutoresizingMask(NSAutoresizingMaskOptions::ViewWidthSizable);
    if let Some(container) = unsafe { view.textContainer() } {
        // The text starts at the view's edge, in line with what is above it.
        container.setLineFragmentPadding(0.0);
        container.setWidthTracksTextView(true);
    }
    if let Some(manager) = unsafe { view.layoutManager() } {
        manager.setDelegate(Some(ProtocolObject::from_ref(&*view.ivars().grid)));
        // Lay out only what shows or is measured: removing old lines from the
        // head of a full log buffer then leaves off-screen lines untouched
        // instead of re-typesetting all 500 lines on every arrival
        // (`NSLayoutManager.h`: `allowsNonContiguousLayout`, `backgroundLayoutEnabled`).
        manager.setAllowsNonContiguousLayout(true);
        manager.setBackgroundLayoutEnabled(false);
    }
    scroll.setDocumentView(Some(&view));
    // The visible area has no height yet, and puts what it takes in above
    // its top by the text view's own.
    view.setFrameOrigin(NSPoint::ZERO);

    let clip = scroll.contentView();
    clip.setPostsBoundsChangedNotifications(true);
    clip.setPostsFrameChangedNotifications(true);
    let center = NSNotificationCenter::defaultCenter();
    unsafe {
        center.addObserver_selector_name_object(
            &view,
            sel!(egrioLogScrolled:),
            Some(NSViewBoundsDidChangeNotification),
            Some(&clip),
        );
        center.addObserver_selector_name_object(
            &view,
            sel!(egrioLogResized:),
            Some(NSViewFrameDidChangeNotification),
            Some(&clip),
        );
    }
    if let Some(storage) = unsafe { view.textStorage() } {
        storage.setAttributedString(&view.text_of(&props.lines, false));
    }
    (scroll, view)
}

impl LogTextView {
    /// Shows `log`'s lines in place of the ones in the text.
    pub fn show(&self, log: &Log) {
        let ivars = self.ivars();
        if ivars.selecting.get() {
            ivars.waiting.replace(Some(log.clone()));
            return;
        }
        let changes = log.changes(&ivars.shown.borrow());
        let old = ivars.shown.replace(log.clone());
        let (Some(storage), Some(manager), Some(container)) = (unsafe {
            (
                self.textStorage(),
                self.layoutManager(),
                self.textContainer(),
            )
        }) else {
            return;
        };
        let following = ivars.following.get();
        match changes {
            LogChanges::None => {}
            LogChanges::Advanced { dropped, added } => {
                let leaving: usize = old.lines[..dropped]
                    .iter()
                    .map(|line| line.text.encode_utf16().count() + 1)
                    .sum();
                let leaving = NSRange::new(0, leaving.min(storage.length()));
                // What the reader looks at stays where it is while the
                // lines above it leave.
                let place = (!following).then(|| {
                    let lost = if leaving.length == 0 {
                        0.0
                    } else {
                        let glyphs = unsafe {
                            manager.glyphRangeForCharacterRange_actualCharacterRange(
                                leaving,
                                std::ptr::null_mut(),
                            )
                        };
                        manager
                            .boundingRectForGlyphRange_inTextContainer(glyphs, &container)
                            .size
                            .height
                    };
                    (self.top() - lost).max(0.0)
                });
                let selected = self.selectedRange();
                let arriving = &log.lines[log.lines.len() - added..];
                ivars.updating.set(true);
                // Keep an empty selection at character 0 so `endEditing`'s
                // `_scrollRangeToVisible:` check validates only glyph 0 instead
                // of filling all glyph holes up to the end of a 500-line buffer;
                // `scrollRectToVisible:` ignores any scroll while `updating`.
                if selected.length == 0 && selected.location > 0 {
                    self.setSelectedRange(NSRange::new(0, 0));
                }
                // Suspend automatic vertical resizing across the delete+append
                // pair so `NSTextStorage::endEditing` does not shrink and grow
                // the text view twice per tick.
                self.setVerticallyResizable(false);
                // Keep head removals and tail appends as separate edits so
                // NSTextStorage does not merge their ranges across the entire
                // buffer and force TextKit to re-typeset every untouched line.
                if leaving.length > 0 {
                    storage.beginEditing();
                    storage.deleteCharactersInRange(leaving);
                    storage.endEditing();
                }
                if !arriving.is_empty() {
                    let appended = self.text_of(arriving, storage.length() > 0);
                    storage.beginEditing();
                    storage.appendAttributedString(&appended);
                    storage.endEditing();
                }
                self.setVerticallyResizable(true);
                if selected.length > 0 {
                    let start = selected.location.saturating_sub(leaving.length);
                    let end = (selected.location + selected.length).saturating_sub(leaving.length);
                    let next_selection = NSRange::new(start, end - start);
                    if self.selectedRange() != next_selection {
                        self.setSelectedRange(next_selection);
                    }
                }
                match place {
                    Some(top) => {
                        self.sync_height();
                        self.scroll_to(top);
                        self.lay_out_visible();
                    }
                    None => {
                        self.lay_out_end();
                        self.sync_height();
                        self.scroll_to_end();
                        self.lay_out_visible();
                    }
                }
                ivars.updating.set(false);
            }
            LogChanges::Replaced => {
                ivars.updating.set(true);
                ivars.following.set(true);
                self.setVerticallyResizable(false);
                storage.setAttributedString(&self.text_of(&log.lines, false));
                self.setVerticallyResizable(true);
                self.setSelectedRange(NSRange::new(0, 0));
                self.lay_out_end();
                self.sync_height();
                self.scroll_to_end();
                self.lay_out_visible();
                ivars.updating.set(false);
            }
        }
    }

    /// Updates the text view's height once from the layout manager's used rect,
    /// avoiding redundant `setFrameSize:` and clip-view notifications when a
    /// head-trim and tail-append keep the document height unchanged.
    fn sync_height(&self) {
        let parts = unsafe { (self.layoutManager(), self.textContainer()) };
        if let (Some(manager), Some(container)) = parts {
            let used = manager.usedRectForTextContainer(&container).size.height;
            let visible = self
                .enclosingScrollView()
                .map_or(0.0, |scroll| scroll.contentView().bounds().size.height);
            let wanted = used.max(visible);
            let frame = self.frame().size;
            if (frame.height - wanted).abs() > 0.5 {
                self.setFrameSize(NSSize::new(frame.width, wanted));
            }
        }
    }

    /// Lays out the visible portion of the text view.
    fn lay_out_visible(&self) {
        let parts = unsafe { (self.layoutManager(), self.textContainer()) };
        if let (Some(manager), Some(container)) = parts {
            let visible = self
                .enclosingScrollView()
                .map_or_else(|| self.bounds(), |scroll| scroll.contentView().bounds());
            manager.ensureLayoutForBoundingRect_inTextContainer(visible, &container);
        }
    }

    /// Lays out the end of the text so the view knows its height there and
    /// draws the last lines without laying out off-screen lines above them.
    fn lay_out_end(&self) {
        let parts = unsafe { (self.textStorage(), self.layoutManager()) };
        if let (Some(storage), Some(manager)) = parts {
            let len = storage.length();
            // Enough trailing characters to cover the visible viewport at the end.
            let tail = len.min(4096);
            manager.ensureLayoutForCharacterRange(NSRange::new(len - tail, tail));
        }
    }

    /// Lays out the end after a width change when following.
    fn lay_out(&self) {
        self.lay_out_end();
        self.sync_height();
        self.lay_out_visible();
    }

    /// How far down the text the visible part starts.
    fn top(&self) -> f64 {
        self.enclosingScrollView()
            .map_or(0.0, |scroll| scroll.contentView().bounds().origin.y)
    }

    /// How far down the text the visible part can start.
    fn room(&self) -> f64 {
        let visible = self
            .enclosingScrollView()
            .map_or(0.0, |scroll| scroll.contentView().bounds().size.height);
        (self.frame().size.height - visible).max(0.0)
    }

    fn at_end(&self) -> bool {
        self.top() >= self.room() - 1.0
    }

    fn scroll_to(&self, y: f64) {
        if let Some(scroll) = self.enclosingScrollView() {
            let clip = scroll.contentView();
            if (clip.bounds().origin.y - y).abs() < 0.5 {
                return;
            }
            clip.scrollToPoint(NSPoint::new(clip.bounds().origin.x, y));
            scroll.reflectScrolledClipView(&clip);
        }
    }

    fn scroll_to_end(&self) {
        self.scroll_to(self.room());
    }

    /// `lines` as attributed text, a line break between two of them and,
    /// where they go on after text, before the first.
    fn text_of(&self, lines: &[LogLine], after_text: bool) -> Retained<NSMutableAttributedString> {
        let mut text = String::new();
        // Where each line starts, in UTF-16 units as the text counts.
        let mut starts = Vec::with_capacity(lines.len());
        let mut length = 0;
        for line in lines {
            if after_text || !text.is_empty() {
                text.push('\n');
                length += 1;
            }
            starts.push(length);
            text.push_str(&line.text);
            length += line.text.encode_utf16().count();
        }
        let attributed = unsafe {
            NSMutableAttributedString::initWithString_attributes(
                NSMutableAttributedString::alloc(),
                &NSString::from_str(&text),
                Some(&self.ivars().attributes),
            )
        };
        let key: &NSAttributedStringKey = unsafe { NSForegroundColorAttributeName };
        let time = style::color(Tone::Muted);
        for (line, start) in lines.iter().zip(starts) {
            let range = |part: std::ops::Range<usize>| NSRange::new(start + part.start, part.len());
            // SAFETY: the foreground color attribute's value is a color.
            unsafe {
                attributed.addAttribute_value_range(key, &time, range(LogLine::TIME));
                attributed.addAttribute_value_range(
                    key,
                    &style::color(line.tone),
                    range(LogLine::LEVEL),
                );
            }
        }
        attributed
    }
}
