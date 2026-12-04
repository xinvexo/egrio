//! The log on Windows: every line a paragraph of one read-only `RichEditBox`
//! (`msftedit.dll`), which lays out edits incrementally so streaming lines at
//! the ring's capacity stays O(1) instead of re-laying out all paragraphs on
//! every append.
//!
//! - A selection crosses lines and the box copies it as plain text
//!   (`RichEditClipboardFormat::PlainText`); the box draws no surface or border
//!   of its own (lightweight styling, matching `text_editor.rs`).
//! - Every line is `LINE_HEIGHT` tall (`ITextParagraphFormat.SetLineSpacing`
//!   with `LineSpacingRule::Exactly`, via [`Document::of`]).
//! - A wrapped continuation line hangs under its message: the default paragraph
//!   format's left indent is the width before the message and its first-line
//!   indent is the negative of that (`ITextParagraphFormat.SetIndents`).
//! - Colors come from zero-size swatch borders bound to `{ThemeResource}`
//!   brushes and alpha-blended onto the card surface color (Win32 RichEdit
//!   `CHARFORMAT2.crTextColor` ignores alpha), re-applied on
//!   `ActualThemeChanged`.
//! - A view at its end stays there as lines arrive or the view resizes; a view
//!   scrolled up stays over the lines it was showing when old lines drop from
//!   the top, suppressing RichEdit's deferred `EnsureRectVisible` scrollback.
//! - While the pointer selects, the document stays as it is, and the lines
//!   that arrived meanwhile apply once the button is up.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use windows_core::{EventRevoker, Interface, Result};

use egrio_ui::node::{Log, LogChanges, LogLine, TextStyle, Tone};

use super::bindings::{
    Border, Color, DependencyObject, ElementTheme, FrameworkElement, Grid, IScrollViewer,
    IUIElement, RichEditBox, RoutedEvent, ScrollBarVisibility, ScrollMode, ScrollViewer,
    SolidColorBrush, TextWrapping, UIElement,
};
use super::rich_edit::Document;
use super::routed_pointer::Listener;
use super::surface::{check, label, natural_width};
use super::xaml::{self, Element};

/// Font size of the log view (`TextStyle::Mono`).
const FONT: f64 = 12.0;

/// The tones a span of a log line can carry, in the order `swatches` holds them.
const TONES: [Tone; 7] = [
    Tone::Default,
    Tone::Muted,
    Tone::Faint,
    Tone::Accent,
    Tone::Success,
    Tone::Warning,
    Tone::Danger,
];

pub struct LogView(Rc<Inner>);

struct Inner {
    root: Grid,
    field: RichEditBox,
    document: Document,
    /// Zero-size borders resolving `{ThemeResource}` brushes in the live theme.
    base_swatch: Border,
    card_swatch: Border,
    tone_swatches: [Border; 7],
    /// The internal `ScrollViewer` of `field`, found on `Loaded`.
    scroll: RefCell<Option<IScrollViewer>>,
    /// The lines currently in the document.
    shown: RefCell<Log>,
    /// UTF-16 code-unit length of each line in `shown` (excluding `\r`).
    lengths: RefCell<Vec<usize>>,
    /// Total UTF-16 length of `shown` including inter-line `\r` breaks
    /// (excluding RichEdit's immutable final `\r`).
    total_utf16: Cell<usize>,
    /// The reader was at the end of the log, so new lines keep showing the end.
    following: Cell<bool>,
    /// A coalesced deferred scroll-to-end is queued for after layout.
    end_pending: Cell<bool>,
    /// True while our own `ChangeView` is executing, so `ViewChanged` ignores it.
    programmatic: Cell<bool>,
    /// Offset to hold against RichEdit's deferred `EnsureRectVisible` after a
    /// head-drop while scrolled up.
    pin: Cell<Option<f64>>,
    /// The pointer is selecting.
    selecting: Cell<bool>,
    /// The lines that arrived while the pointer selected.
    waiting: RefCell<Option<Log>>,
    events: RefCell<Vec<EventRevoker>>,
    pointer_events: RefCell<Vec<Listener>>,
}

impl LogView {
    pub fn new(props: &Log) -> Result<Self> {
        let field = xaml::chromeless_rich_edit(
            FONT,
            "0",
            TextWrapping::Wrap,
            &[("Foreground", xaml::theme(xaml::tone_brush(Tone::Default)))],
        )?;
        ScrollViewer::SetHorizontalScrollBarVisibility(&field, ScrollBarVisibility::Disabled)?;
        ScrollViewer::SetHorizontalScrollMode(&field, ScrollMode::Disabled)?;
        ScrollViewer::SetVerticalScrollBarVisibility(&field, ScrollBarVisibility::Auto)?;

        let document = Document::of(&field)?;
        document.set_hanging_indent(message_indent()?)?;
        field.SetIsReadOnly(true)?;

        let root = Grid::new()?;
        let children = root.panel().Children()?;
        let base_swatch = swatch("SolidBackgroundFillColorBaseBrush")?;
        let card_swatch = swatch("CardBackgroundFillColorDefaultBrush")?;
        children.Append(&base_swatch.cast::<UIElement>()?)?;
        children.Append(&card_swatch.cast::<UIElement>()?)?;
        let mut tone_vec = Vec::with_capacity(TONES.len());
        for tone in TONES {
            let border = swatch(xaml::tone_brush(tone))?;
            children.Append(&border.cast::<UIElement>()?)?;
            tone_vec.push(border);
        }
        let tone_swatches: [Border; 7] = tone_vec.try_into().expect("TONES has seven entries");
        children.Append(&field.cast::<UIElement>()?)?;

        let inner = Rc::new(Inner {
            root,
            field,
            document,
            base_swatch,
            card_swatch,
            tone_swatches,
            scroll: RefCell::new(None),
            shown: RefCell::new(Log::default()),
            lengths: RefCell::new(Vec::new()),
            total_utf16: Cell::new(0),
            following: Cell::new(true),
            end_pending: Cell::new(false),
            programmatic: Cell::new(false),
            pin: Cell::new(None),
            selecting: Cell::new(false),
            waiting: RefCell::new(None),
            events: RefCell::new(Vec::new()),
            pointer_events: RefCell::new(Vec::new()),
        });

        inner.wire()?;
        inner.show(props)?;
        Ok(Self(inner))
    }

    pub fn element(&self) -> Result<FrameworkElement> {
        xaml::as_element(&self.0.root)
    }

    /// Shows `log`'s lines in place of the ones in the text.
    pub fn show(&self, log: &Log) -> Result<()> {
        self.0.show(log)
    }
}

impl Inner {
    fn wire(self: &Rc<Self>) -> Result<()> {
        let mut events = self.events.borrow_mut();

        let weak = Rc::downgrade(self);
        events.push(self.field.fe().Loaded(move |_, _| {
            if let Some(this) = weak.upgrade() {
                check(this.loaded(), "hook the log's scroll viewer");
            }
        })?);

        let weak = Rc::downgrade(self);
        events.push(self.field.fe().SizeChanged(move |_, _| {
            if let Some(this) = weak.upgrade() {
                if this.following.get() {
                    this.queue_end();
                }
            }
        })?);

        let weak = Rc::downgrade(self);
        events.push(self.field.fe().ActualThemeChanged(move |_, _| {
            if let Some(this) = weak.upgrade() {
                check(this.recolor_all(), "recolor the log for the new theme");
            }
        })?);

        drop(events);

        // The box handles the presses that select, so they are heard handled;
        // a press may end in any of the three ("UIElement.PointerReleased").
        self.hear_pointer(UIElement::PointerPressedEvent()?, true)?;
        for end in [
            UIElement::PointerReleasedEvent()?,
            UIElement::PointerCanceledEvent()?,
            UIElement::PointerCaptureLostEvent()?,
        ] {
            self.hear_pointer(end, false)?;
        }
        Ok(())
    }

    fn loaded(self: &Rc<Self>) -> Result<()> {
        if self.scroll.borrow().is_none() {
            if let Some(scroll) = xaml::scroll_viewer(&self.field) {
                let weak = Rc::downgrade(self);
                let changed = scroll.ViewChanged(move |_, _| {
                    if let Some(this) = weak.upgrade() {
                        check(this.view_changed(), "track the log's scroll position");
                    }
                })?;
                self.events.borrow_mut().push(changed);
                self.watch_user_scroll(&scroll.cast()?)?;
                *self.scroll.borrow_mut() = Some(scroll);
            }
        }
        // Re-apply palette once attached to the live visual tree so theme
        // brushes are resolved for the window's active theme.
        self.recolor_all()?;
        if self.following.get() && !self.shown.borrow().lines.is_empty() {
            self.queue_end();
        }
        Ok(())
    }

    /// Releases any scroll pin as soon as the user scrolls with the wheel or
    /// moves over a scrollbar (matching `text_editor.rs`).
    fn watch_user_scroll(self: &Rc<Self>, scroll: &DependencyObject) -> Result<()> {
        let mut heard = vec![(
            scroll.cast::<IUIElement>()?,
            UIElement::PointerWheelChangedEvent()?,
        )];
        let mut bars = Vec::new();
        xaml::scroll_bars(scroll, &mut bars);
        for bar in bars {
            heard.push((bar, UIElement::PointerMovedEvent()?));
        }
        for (element, event) in heard {
            let weak = Rc::downgrade(self);
            let listener = Listener::new(&element, event, move |_| {
                if let Some(this) = weak.upgrade() {
                    this.pin.set(None);
                }
            })?;
            self.pointer_events.borrow_mut().push(listener);
        }
        Ok(())
    }

    fn hear_pointer(self: &Rc<Self>, event: RoutedEvent, pressed: bool) -> Result<()> {
        let weak = Rc::downgrade(self);
        let listener = Listener::new(&self.field.ui(), event, move |args| {
            let Some(this) = weak.upgrade() else {
                return;
            };
            if pressed {
                this.pin.set(None);
            }
            let selecting = pressed
                && args
                    .GetCurrentPoint(None::<&UIElement>)
                    .and_then(|point| point.Properties())
                    .and_then(|properties| properties.IsLeftButtonPressed())
                    .unwrap_or(false);
            this.selecting.set(selecting);
            if !selecting {
                if let Some(log) = this.waiting.take() {
                    check(
                        this.show(&log),
                        "show the lines that came during a selection",
                    );
                }
            }
        })?;
        self.pointer_events.borrow_mut().push(listener);
        Ok(())
    }

    fn view_changed(&self) -> Result<()> {
        if self.programmatic.get() {
            return Ok(());
        }
        let Some(scroll) = self.scroll_viewer() else {
            return Ok(());
        };
        let offset = scroll.VerticalOffset()?;
        if let Some(pinned) = self.pin.get() {
            if (offset - pinned).abs() > 1.0 {
                self.scroll_to(pinned)?;
                return Ok(());
            }
        }
        let room = scroll.ScrollableHeight()?;
        self.following.set(offset >= room - 1.0);
        Ok(())
    }

    fn scroll_viewer(&self) -> Option<IScrollViewer> {
        if let Some(scroll) = self.scroll.borrow().clone() {
            return Some(scroll);
        }
        xaml::scroll_viewer(&self.field)
    }

    fn scroll_to(&self, offset: f64) -> Result<()> {
        let Some(scroll) = self.scroll_viewer() else {
            return Ok(());
        };
        self.programmatic.set(true);
        let result = scroll.ChangeViewWithOptionalAnimation(None, Some(offset), None, true);
        self.programmatic.set(false);
        result.map(|_| ())
    }

    fn scroll_to_end(&self) -> Result<()> {
        let Some(scroll) = self.scroll_viewer() else {
            return Ok(());
        };
        let room = scroll.ScrollableHeight()?;
        if (scroll.VerticalOffset()? - room).abs() <= 0.5 {
            return Ok(());
        }
        self.scroll_to(room)
    }

    /// Schedules a single deferred scroll-to-end after WinUI finishes layout
    /// for newly appended lines or a width change.
    fn queue_end(self: &Rc<Self>) {
        if !self.end_pending.replace(true) {
            let weak = Rc::downgrade(self);
            super::later(move || {
                if let Some(this) = weak.upgrade() {
                    this.end_pending.set(false);
                    if this.following.get() {
                        check(this.scroll_to_end(), "scroll the log to its end");
                    }
                }
            });
        }
    }

    fn edit<R>(&self, work: impl FnOnce(&Document) -> Result<R>) -> Result<R> {
        self.field.SetIsReadOnly(false)?;
        let result = {
            let _batch = self.document.batch();
            work(&self.document)
        };
        let lock = self.field.SetIsReadOnly(true);
        result.and_then(|value| lock.map(|()| value))
    }

    fn palette(&self) -> [Color; 7] {
        let dark = self.field.fe().ActualTheme().ok() == Some(ElementTheme::Dark);
        let fallback_bg = if dark {
            Color {
                a: 255,
                r: 44,
                g: 44,
                b: 44,
            }
        } else {
            Color {
                a: 255,
                r: 251,
                g: 251,
                b: 251,
            }
        };
        let fallback_fg = if dark {
            Color {
                a: 255,
                r: 255,
                g: 255,
                b: 255,
            }
        } else {
            Color {
                a: 255,
                r: 27,
                g: 27,
                b: 27,
            }
        };
        let base = brush_color(&self.base_swatch).unwrap_or(fallback_bg);
        let bg = brush_color(&self.card_swatch)
            .map(|card| blend(card, base))
            .unwrap_or(base);
        std::array::from_fn(|index| {
            let raw = brush_color(&self.tone_swatches[index]).unwrap_or(fallback_fg);
            blend(raw, bg)
        })
    }

    fn color_lines(
        doc: &Document,
        lines: &[LogLine],
        lengths: &[usize],
        mut offset: usize,
        palette: &[Color; 7],
    ) -> Result<()> {
        let muted = palette[tone_index(Tone::Muted)];
        let default = palette[tone_index(Tone::Default)];
        for (line, &len) in lines.iter().zip(lengths) {
            if len >= LogLine::TIME.end {
                doc.paint(
                    offset + LogLine::TIME.start..offset + LogLine::TIME.end,
                    muted,
                )?;
            }
            if len >= LogLine::LEVEL.end {
                doc.paint(
                    offset + LogLine::LEVEL.start..offset + LogLine::LEVEL.end,
                    palette[tone_index(line.tone)],
                )?;
            }
            if len > LogLine::MESSAGE {
                doc.paint(offset + LogLine::MESSAGE..offset + len, default)?;
            }
            offset += len + 1;
        }
        Ok(())
    }

    fn recolor_all(&self) -> Result<()> {
        let shown = self.shown.borrow();
        let lengths = self.lengths.borrow();
        if shown.lines.is_empty() {
            return Ok(());
        }
        let palette = self.palette();
        self.edit(|doc| Self::color_lines(doc, &shown.lines, &lengths, 0, &palette))
    }

    fn show(self: &Rc<Self>, log: &Log) -> Result<()> {
        if self.selecting.get() {
            self.waiting.replace(Some(log.clone()));
            return Ok(());
        }
        let changes = log.changes(&self.shown.borrow());
        let old_len = self.lengths.borrow().len();
        let effective = match changes {
            LogChanges::None => return Ok(()),
            LogChanges::Advanced { dropped, .. } if dropped >= old_len && old_len > 0 => {
                LogChanges::Replaced
            }
            other => other,
        };

        self.shown.replace(log.clone());
        let palette = self.palette();

        match effective {
            LogChanges::None => {}
            LogChanges::Advanced { dropped, added } => {
                let mut lengths = self.lengths.borrow_mut();
                let leaving = leaving_utf16(&lengths, dropped);
                let scroll = self.scroll_viewer();
                let (top, at_end) = match &scroll {
                    Some(view) => {
                        let offset = view.VerticalOffset()?;
                        let room = view.ScrollableHeight()?;
                        let end = self.following.get() || offset >= room - 1.0;
                        (offset, end)
                    }
                    None => (0.0, self.following.get()),
                };
                // Only query character coordinates when scrolled up and lines
                // leave from the top; following at the end pays zero layout
                // queries.
                let leaving_height = if !at_end && leaving > 0 {
                    let first_y = self.document.rect(0..0)?.y;
                    let next_y = self.document.rect(leaving..leaving)?.y;
                    f64::from(next_y - first_y).max(0.0)
                } else {
                    0.0
                };
                let selection = self.document.selection()?;
                let has_selection = selection.start < selection.end;

                if dropped > 0 {
                    lengths.drain(..dropped);
                }
                let remaining_lines = lengths.len();
                let remaining_total = total_utf16(&lengths);

                let added_slice = &log.lines[log.lines.len() - added..];
                let added_lengths: Vec<usize> = added_slice
                    .iter()
                    .map(|line| line.text.encode_utf16().count())
                    .collect();
                let (append_start, append_text) =
                    append_payload(remaining_lines, remaining_total, added_slice);

                lengths.extend_from_slice(&added_lengths);
                let new_total = total_utf16(&lengths);
                self.total_utf16.set(new_total);
                drop(lengths);

                self.edit(|doc| {
                    if leaving > 0 {
                        doc.replace(0..leaving, "")?;
                    }
                    if !added_slice.is_empty() {
                        if remaining_lines == 0 {
                            doc.set_text(&append_text)?;
                        } else {
                            doc.replace(remaining_total..remaining_total, &append_text)?;
                        }
                        Self::color_lines(
                            doc,
                            added_slice,
                            &added_lengths,
                            append_start,
                            &palette,
                        )?;
                    }
                    if has_selection {
                        let start = selection.start.saturating_sub(leaving).min(new_total);
                        let end = selection.end.saturating_sub(leaving).min(new_total);
                        doc.select(start..end)?;
                    } else if at_end {
                        doc.select(new_total..new_total)?;
                    }
                    Ok(())
                })?;

                if at_end {
                    self.following.set(true);
                    self.pin.set(None);
                    self.scroll_to_end()?;
                    self.queue_end();
                } else if leaving_height > 0.0 {
                    let target = (top - leaving_height).max(0.0);
                    self.pin.set(Some(target));
                    self.scroll_to(target)?;
                }
            }
            LogChanges::Replaced => {
                let new_lengths: Vec<usize> = log
                    .lines
                    .iter()
                    .map(|line| line.text.encode_utf16().count())
                    .collect();
                let new_total = total_utf16(&new_lengths);
                let joined = join_lines(&log.lines);
                *self.lengths.borrow_mut() = new_lengths;
                self.total_utf16.set(new_total);
                self.following.set(true);
                self.pin.set(None);

                let lengths = self.lengths.borrow();
                self.edit(|doc| {
                    doc.set_text(&joined)?;
                    Self::color_lines(doc, &log.lines, &lengths, 0, &palette)?;
                    doc.select(new_total..new_total)?;
                    Ok(())
                })?;
                self.scroll_to_end()?;
                self.queue_end();
            }
        }
        Ok(())
    }
}

fn tone_index(tone: Tone) -> usize {
    match tone {
        Tone::Default => 0,
        Tone::Muted => 1,
        Tone::Faint => 2,
        Tone::Accent => 3,
        Tone::Success => 4,
        Tone::Warning => 5,
        Tone::Danger => 6,
    }
}

/// A zero-size, non-interactive `Border` styled with a `{ThemeResource}` brush
/// so its resolved `Color` tracks Light, Dark, and High Contrast themes.
fn swatch(brush: &str) -> Result<Border> {
    let border = Border::new()?;
    border.fe().SetWidth(0.0)?;
    border.fe().SetHeight(0.0)?;
    border.ui().SetIsHitTestVisible(false)?;
    border.fe().SetStyle(&xaml::style(
        "Border",
        None,
        &[("Background", xaml::theme(brush))],
    )?)?;
    Ok(border)
}

fn brush_color(border: &Border) -> Option<Color> {
    border
        .Background()
        .ok()?
        .cast::<SolidColorBrush>()
        .ok()?
        .Color()
        .ok()
}

/// Alpha-blends `fg` over opaque `bg` into an opaque RGB `Color` suitable for
/// Win32 RichEdit `CHARFORMAT2.crTextColor`.
fn blend(fg: Color, bg: Color) -> Color {
    if fg.a == 255 {
        return fg;
    }
    let alpha = u16::from(fg.a);
    let inv = 255 - alpha;
    Color {
        a: 255,
        r: ((u16::from(fg.r) * alpha + u16::from(bg.r) * inv + 127) / 255) as u8,
        g: ((u16::from(fg.g) * alpha + u16::from(bg.g) * inv + 127) / 255) as u8,
        b: ((u16::from(fg.b) * alpha + u16::from(bg.b) * inv + 127) / 255) as u8,
    }
}

/// UTF-16 code units removed when the first `dropped` lines leave (each
/// dropped line includes its trailing `\r` break).
fn leaving_utf16(lengths: &[usize], dropped: usize) -> usize {
    lengths[..dropped.min(lengths.len())]
        .iter()
        .map(|len| len + 1)
        .sum()
}

/// Total UTF-16 code units of `lengths` joined with single `\r` separators
/// (excluding RichEdit's immutable final `\r`).
fn total_utf16(lengths: &[usize]) -> usize {
    if lengths.is_empty() {
        0
    } else {
        lengths.iter().sum::<usize>() + (lengths.len() - 1)
    }
}

fn join_lines(lines: &[LogLine]) -> String {
    let cap: usize = lines.iter().map(|line| line.text.len() + 1).sum();
    let mut text = String::with_capacity(cap);
    for (index, line) in lines.iter().enumerate() {
        if index > 0 {
            text.push('\n');
        }
        text.push_str(&line.text);
    }
    text
}

/// Returns `(first_added_line_offset, text_to_insert)` for appending `added`
/// after `remaining_lines` (total UTF-16 length `remaining_total`).
fn append_payload(
    remaining_lines: usize,
    remaining_total: usize,
    added: &[LogLine],
) -> (usize, String) {
    if added.is_empty() {
        return (remaining_total, String::new());
    }
    let joined = join_lines(added);
    if remaining_lines == 0 {
        (0, joined)
    } else {
        let mut text = String::with_capacity(joined.len() + 1);
        text.push('\n');
        text.push_str(&joined);
        (remaining_total + 1, text)
    }
}

/// How wide the characters before a line's message are in the log's font.
fn message_indent() -> Result<f64> {
    // A measure is in whole pixels, so ten times the characters are measured.
    let sample = label(
        &"0".repeat(10 * LogLine::MESSAGE),
        TextStyle::Mono,
        Tone::Default,
    )?;
    Ok(natural_width(&sample)? / 10.0)
}

#[cfg(feature = "test-control")]
impl LogView {
    pub fn scroll(&self) -> Option<ScrollViewer> {
        self.0.pin.set(None);
        self.0
            .scroll_viewer()
            .and_then(|scroll| scroll.cast::<ScrollViewer>().ok())
    }

    /// The lines the text has, how far it is scrolled and how much of it
    /// is selected, in UTF-16 units.
    pub fn details(&self) -> Result<String> {
        let this = &self.0;
        let (offset, room) = match this.scroll_viewer() {
            Some(view) => (view.VerticalOffset()?, view.ScrollableHeight()?),
            None => (0.0, 0.0),
        };
        let selection = this.document.selection()?;
        let selected = selection.end.saturating_sub(selection.start);
        Ok(format!(
            "Log {} lines scrolled {offset:.0} of {room:.0} selected {selected}",
            this.shown.borrow().lines.len(),
        ))
    }

    /// What a copy of the selection takes.
    pub fn selected(&self) -> Result<String> {
        self.0.document.selected_text()
    }

    /// Selects from `range`'s start to its end, UTF-16 units of the lines
    /// with a line end between two.
    pub fn select(&self, range: std::ops::Range<usize>) -> Result<()> {
        self.0.document.select(range)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(text: &str) -> LogLine {
        LogLine {
            seq: 0,
            tone: Tone::Default,
            text: text.into(),
        }
    }

    #[test]
    fn blend_keeps_opaque_and_composites_translucent_brushes() {
        let opaque = Color {
            a: 255,
            r: 200,
            g: 100,
            b: 50,
        };
        let bg = Color {
            a: 255,
            r: 255,
            g: 255,
            b: 255,
        };
        assert_eq!(blend(opaque, bg), opaque);

        let muted = Color {
            a: 158,
            r: 0,
            g: 0,
            b: 0,
        };
        let mixed = blend(muted, bg);
        assert_eq!(mixed.a, 255);
        assert_eq!((mixed.r, mixed.g, mixed.b), (97, 97, 97));
    }

    #[test]
    fn utf16_offsets_track_drops_and_appends_across_surrogate_pairs() {
        let lines = vec![line("abc"), line("a😀"), line("xy")];
        let mut lengths: Vec<usize> = lines
            .iter()
            .map(|item| item.text.encode_utf16().count())
            .collect();
        // "abc\ra😀\rxy" -> 3 + 1 + 3 + 1 + 2 = 10
        assert_eq!(lengths, vec![3, 3, 2]);
        assert_eq!(total_utf16(&lengths), 10);

        let leaving = leaving_utf16(&lengths, 1);
        assert_eq!(leaving, 4); // "abc\r"
        lengths.drain(..1);
        let remaining_total = total_utf16(&lengths);
        assert_eq!(remaining_total, 6); // "a😀\rxy"

        let (start, payload) = append_payload(lengths.len(), remaining_total, &[line("z")]);
        assert_eq!(start, 7);
        assert_eq!(payload, "\nz");
    }
}
