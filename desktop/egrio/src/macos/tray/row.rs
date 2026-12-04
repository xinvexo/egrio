//! A row of a policy group's submenu: the view of a menu item, which draws
//! what a standard item draws (the highlight, the check mark and the title)
//! and a latency in a column at the end, which a standard item has no place
//! for. "A menu item with a view does not draw its title, state, font, or
//! other standard drawing attributes, and assigns drawing responsibility
//! entirely to the view", and "a view in a menu item will receive mouse and
//! keyboard events normally" (`NSMenuItem.h`, `view`).
//!
//! So a row draws lit while its item is highlighted, which holds under the
//! pointer and under the keyboard alike (`highlighted`: "whether the menu
//! item should be drawn highlighted or not"); AppKit draws the row again
//! when that changes. And a row chooses itself, the events being its own:
//! a click goes to the view, and Return on the highlighted item of a view
//! sends nothing (macOS 27.2). The row takes the click and, as the first
//! responder the menu makes of its highlighted item's view, the keys that
//! choose a standard item. Either sends the item's action to the item's
//! target, as AppKit does for a standard item (`NSApplication`,
//! `sendAction:to:from:`). Type select goes by the item's title.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, Bool, NSObjectProtocol};
use objc2::{define_class, msg_send, DeclaredClass, MainThreadMarker, MainThreadOnly, Message};
use objc2_app_kit::{
    NSAccessibility, NSAccessibilityMenuItemRole, NSApplication, NSAutoresizingMaskOptions,
    NSBezierPath, NSColor, NSCompositingOperation, NSEvent, NSFont, NSFontAttributeName,
    NSFontWeightBold, NSForegroundColorAttributeName, NSImage, NSImageSymbolConfiguration,
    NSImageSymbolScale, NSLineBreakMode, NSMenu, NSMutableParagraphStyle,
    NSParagraphStyleAttributeName, NSRectFillUsingOperation, NSStringDrawing, NSTextAlignment,
    NSView,
};
use objc2_foundation::{
    NSAttributedStringKey, NSDictionary, NSPoint, NSProcessInfo, NSRect, NSSize, NSString,
};

use egrio_ui::backend::TrayLatency;
use egrio_ui::node::Tone;

use super::super::style;

/// The latency's column and what separates it from the title.
const LATENCY: f64 = 54.0;
const GAP: f64 = 14.0;

/// The measures of the system's own menu items, which a row follows so that
/// a group's submenu looks like the menus beside it. AppKit names none of
/// them. Those of the menus macOS 26 brought are a standard item's as macOS
/// 27.2 lays it out: a row 24 points high for the 13 point menu font, its
/// highlight 5 points in from each end, the check mark's image at 12 points
/// and the title's text at 29, and 16 points after the longest title. The
/// ones for the systems before it are not taken from a menu there.
struct Measures {
    /// How much taller a row is than its font's size.
    rise: f64,
    /// The highlight: what it leaves free at each end of the row, and its
    /// corners.
    inset: f64,
    radius: f64,
    /// Where the check mark and the title start.
    check: f64,
    title: f64,
    /// What a row leaves free after its last text.
    end: f64,
}

impl Measures {
    fn system() -> Self {
        if NSProcessInfo::processInfo()
            .operatingSystemVersion()
            .majorVersion
            >= 26
        {
            Self {
                rise: 11.0,
                inset: 5.0,
                radius: 7.0,
                check: 12.0,
                title: 29.0,
                end: 16.0,
            }
        } else {
            Self {
                rise: 9.0,
                inset: 5.0,
                radius: 4.0,
                check: 10.0,
                title: 26.0,
                end: 14.0,
            }
        }
    }
}

/// What the rows of one submenu share: their fonts and their measures.
pub struct RowLook {
    measures: Measures,
    font: Retained<NSFont>,
    /// The latency column's font, whose digits are all one width.
    digits: Retained<NSFont>,
    /// A title that does not fit ends in an ellipsis.
    cut: Retained<NSMutableParagraphStyle>,
    /// A latency ends where its column does.
    trailing: Retained<NSMutableParagraphStyle>,
    /// The check mark a standard item shows on macOS 27.2: the `checkmark`
    /// symbol at the font's size, bold, in the small scale. A template,
    /// which has a shape and no color.
    check: Option<Retained<NSImage>>,
    width: f64,
    height: f64,
    /// The height of a line of text in a row.
    line: f64,
}

impl RowLook {
    /// For a submenu of rows with these titles: room for the longest one
    /// and the latency column.
    pub fn of(menu: &NSMenu, titles: &[Cow<'_, str>]) -> Self {
        let measures = Measures::system();
        let font = menu.font().unwrap_or_else(|| NSFont::menuFontOfSize(0.0));
        let keys: [&NSAttributedStringKey; 1] = [unsafe { NSFontAttributeName }];
        let values: [&AnyObject; 1] = [font.as_ref()];
        let attributes = NSDictionary::from_slices(&keys, &values);
        // SAFETY: the dictionary maps the font attribute to a font.
        let size =
            |text: &str| unsafe { NSString::from_str(text).sizeWithAttributes(Some(&attributes)) };
        let widest = titles
            .iter()
            .map(|title| size(title).width)
            .fold(0.0, f64::max)
            .ceil();
        let cut = NSMutableParagraphStyle::new();
        cut.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
        let trailing = NSMutableParagraphStyle::new();
        trailing.setAlignment(NSTextAlignment::Right);
        let mark = NSImageSymbolConfiguration::configurationWithPointSize_weight_scale(
            font.pointSize(),
            unsafe { NSFontWeightBold },
            NSImageSymbolScale::Small,
        );
        Self {
            digits: style::numeric_font(font.pointSize()),
            cut,
            trailing,
            check: style::named_symbol("checkmark")
                .and_then(|symbol| symbol.imageWithSymbolConfiguration(&mark)),
            width: (measures.title + widest + GAP + LATENCY + measures.end).clamp(180.0, 420.0),
            height: font.pointSize() + measures.rise,
            line: size("0").height.ceil().max(font.pointSize() + 4.0),
            font,
            measures,
        }
    }

    /// Draws the check mark in `color`, the one of the row's title, in the
    /// middle of the row's height. An image of its own gives the template
    /// the color, as the tint of an image view does: there the color fills
    /// only where the symbol drew.
    fn draw_check(&self, color: &NSColor) {
        let Some(check) = self.check.clone() else {
            return;
        };
        let size = check.size();
        let color = color.retain();
        let tint = RcBlock::new(move |rect: NSRect| -> Bool {
            check.drawInRect(rect);
            color.setFill();
            NSRectFillUsingOperation(rect, NSCompositingOperation::SourceIn);
            Bool::YES
        });
        NSImage::imageWithSize_flipped_drawingHandler(size, false, &tint).drawInRect(NSRect::new(
            NSPoint::new(
                self.measures.check,
                ((self.height - size.height) / 2.0).floor(),
            ),
            size,
        ));
    }

    /// Draws `text` on the row's line, from `x` to `end`.
    fn draw(
        &self,
        text: &NSString,
        x: f64,
        end: f64,
        font: &NSFont,
        color: &NSColor,
        paragraph: &NSMutableParagraphStyle,
    ) {
        let keys: [&NSAttributedStringKey; 3] = unsafe {
            [
                NSFontAttributeName,
                NSForegroundColorAttributeName,
                NSParagraphStyleAttributeName,
            ]
        };
        let values: [&AnyObject; 3] = [font.as_ref(), color.as_ref(), paragraph.as_ref()];
        let attributes = NSDictionary::from_slices(&keys, &values);
        let line = NSRect::new(
            NSPoint::new(x, (self.height - self.line) / 2.0),
            NSSize::new((end - x).max(0.0), self.line),
        );
        // SAFETY: the dictionary maps each attribute to a value of its kind.
        unsafe { text.drawInRect_withAttributes(line, Some(&attributes)) };
    }
}

pub struct RowIvars {
    look: Rc<RowLook>,
    /// A member's row keeps a column for its latency; the test's title has
    /// the row to itself.
    member: bool,
    title: RefCell<Retained<NSString>>,
    enabled: Cell<bool>,
    checked: Cell<bool>,
    /// The latency and the color that rates it.
    latency: RefCell<Option<(Retained<NSString>, Tone)>>,
}

define_class!(
    /// A row of a group's submenu: a check mark, the title and a latency
    /// column, which the row draws itself, and it takes the click and the
    /// keys that choose it.
    #[unsafe(super(NSView))]
    #[name = "EgrioTrayRow"]
    #[thread_kind = MainThreadOnly]
    #[ivars = RowIvars]
    pub struct MenuRow;

    unsafe impl NSObjectProtocol for MenuRow {}

    impl MenuRow {
        /// The menu makes the view of its highlighted item the first
        /// responder of its window.
        #[unsafe(method(acceptsFirstResponder))]
        fn accepts_first_responder(&self) -> bool {
            true
        }

        /// Return, Enter and Space choose the row, as they choose a
        /// standard item. The menu has moved its highlight by a key before
        /// the key gets here; whatever else comes goes up the responders.
        #[unsafe(method(keyDown:))]
        fn key_down(&self, event: &NSEvent) {
            let key = event
                .charactersIgnoringModifiers()
                .map(|characters| characters.to_string());
            if matches!(key.as_deref(), Some("\r" | "\u{3}" | " ")) {
                self.choose();
            } else {
                let _: () = unsafe { msg_send![super(self), keyDown: event] };
            }
        }

        /// The release chooses, as it does in a standard item.
        #[unsafe(method(mouseDown:))]
        fn mouse_down(&self, _event: &NSEvent) {}

        #[unsafe(method(mouseUp:))]
        fn mouse_up(&self, event: &NSEvent) {
            let point = self.convertPoint_fromView(event.locationInWindow(), None);
            if self.mouse_inRect(point, self.bounds()) {
                self.choose();
            }
        }

        #[unsafe(method(accessibilityPerformPress))]
        fn accessibility_perform_press(&self) -> bool {
            self.choose()
        }

        #[unsafe(method(drawRect:))]
        fn draw_rect(&self, _dirty: NSRect) {
            let ivars = self.ivars();
            let look = &ivars.look;
            let measures = &look.measures;
            let bounds = self.bounds();
            let lit = self
                .enclosingMenuItem()
                .is_some_and(|item| item.isHighlighted());
            if lit {
                NSColor::controlAccentColor().setFill();
                NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(
                    NSRect::new(
                        NSPoint::new(measures.inset, 0.0),
                        NSSize::new(
                            (bounds.size.width - 2.0 * measures.inset).max(0.0),
                            bounds.size.height,
                        ),
                    ),
                    measures.radius,
                    measures.radius,
                )
                .fill();
            }
            let enabled = ivars.enabled.get();
            let text = if lit {
                NSColor::selectedMenuItemTextColor()
            } else if enabled {
                NSColor::labelColor()
            } else {
                NSColor::disabledControlTextColor()
            };
            if ivars.checked.get() {
                look.draw_check(&text);
            }
            let end = bounds.size.width - measures.end;
            let title_end = if ivars.member {
                end - LATENCY - GAP
            } else {
                end
            };
            look.draw(
                &ivars.title.borrow(),
                measures.title,
                title_end,
                &look.font,
                &text,
                &look.cut,
            );
            if let Some((latency, tone)) = ivars.latency.borrow().as_ref() {
                // A lit row's latency takes the row's color.
                let color = if lit {
                    text.clone()
                } else {
                    style::color(*tone)
                };
                look.draw(
                    latency,
                    end - LATENCY,
                    end,
                    &look.digits,
                    &color,
                    &look.trailing,
                );
            }
        }
    }
);

impl MenuRow {
    pub fn new(
        mtm: MainThreadMarker,
        look: &Rc<RowLook>,
        title: &NSString,
        member: bool,
    ) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(RowIvars {
            look: look.clone(),
            member,
            title: RefCell::new(title.retain()),
            enabled: Cell::new(true),
            checked: Cell::new(false),
            latency: RefCell::new(None),
        });
        let this: Retained<Self> = unsafe {
            msg_send![super(this), initWithFrame: NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(look.width, look.height))]
        };
        this.setAutoresizingMask(NSAutoresizingMaskOptions::ViewWidthSizable);
        this.setAccessibilityElement(true);
        this.setAccessibilityRole(Some(unsafe { NSAccessibilityMenuItemRole }));
        this
    }

    /// Gives the row and its item another title.
    pub fn retitle(&self, title: &NSString) {
        if let Some(item) = self.enclosingMenuItem() {
            item.setTitle(title);
        }
        self.ivars().title.replace(title.retain());
        self.describe();
        self.setNeedsDisplay(true);
    }

    /// Shows the states of what the row stands for. Its item takes whether
    /// it can be chosen, which the menu's highlight goes by.
    pub fn show(&self, enabled: bool, checked: bool, latency: Option<TrayLatency>) {
        let ivars = self.ivars();
        ivars.enabled.set(enabled);
        if let Some(item) = self.enclosingMenuItem() {
            item.setEnabled(enabled);
        }
        ivars.checked.set(checked);
        ivars
            .latency
            .replace(latency.map(|latency| (NSString::from_str(&latency.text()), latency.tone())));
        self.setAccessibilityEnabled(enabled);
        self.describe();
        self.setNeedsDisplay(true);
    }

    /// Names the row for accessibility: its title and its latency.
    fn describe(&self) {
        let ivars = self.ivars();
        let title = ivars.title.borrow();
        let label = match ivars.latency.borrow().as_ref() {
            Some((latency, _)) => NSString::from_str(&format!("{title} {latency}")),
            None => title.clone(),
        };
        self.setAccessibilityLabel(Some(&label));
    }

    /// Chooses the row as AppKit chooses a standard item: the item's action
    /// goes to the item's target.
    fn choose(&self) -> bool {
        let Some(item) = self.enclosingMenuItem() else {
            return false;
        };
        let (true, Some(action)) = (item.isEnabled(), item.action()) else {
            return false;
        };
        let app = NSApplication::sharedApplication(MainThreadMarker::from(self));
        let sender: &AnyObject = item.as_ref();
        // SAFETY: the action takes its sender, which is the item, as the
        // actions of menu items do.
        unsafe { app.sendAction_to_from(action, item.target().as_deref(), Some(sender)) }
    }

    /// What the row shows, for test control: the check, the title and the
    /// latency.
    #[cfg(feature = "test-control")]
    pub fn shown(&self) -> (bool, String, String) {
        let ivars = self.ivars();
        (
            ivars.checked.get(),
            ivars.title.borrow().to_string(),
            ivars
                .latency
                .borrow()
                .as_ref()
                .map(|(text, _)| text.to_string())
                .unwrap_or_default(),
        )
    }
}
