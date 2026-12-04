//! The ruler beside the profile editor's text: the scroll view's vertical
//! ruler (`NSRulerView.h`), with the line numbers and, in a column of its own
//! next to the text, the marks of the regions that fold. A folded region's
//! first line always shows its mark; the lines that fold show theirs while
//! the pointer is over the ruler (`NSTrackingArea.h`), and a click on a mark
//! folds or unfolds its line's region.

use std::cell::Cell;

use objc2::rc::{Retained, Weak};
use objc2::runtime::{AnyObject, NSObjectProtocol};
use objc2::{
    define_class, msg_send, AllocAnyThread, DeclaredClass, MainThreadMarker, MainThreadOnly,
};
use objc2_app_kit::{
    NSBezierPath, NSColor, NSEvent, NSFont, NSFontAttributeName, NSForegroundColorAttributeName,
    NSLineCapStyle, NSLineJoinStyle, NSRulerOrientation, NSRulerView, NSScrollView,
    NSStringDrawing, NSTrackingArea, NSTrackingAreaOptions, NSView,
};
use objc2_foundation::{NSAttributedStringKey, NSDictionary, NSPoint, NSRect, NSSize, NSString};

use egrio_ui::code::{self, Class};

use super::{layout::dynamic, CodeTextView};
use crate::macos::style;

/// The space before the line numbers.
const PADDING: f64 = 8.0;
/// The width of the fold marks' column, between the numbers and the text.
const MARKS: f64 = 14.0;
/// How far a fold mark reaches from its middle along its line and across.
const REACH: f64 = 3.5;
const DEPTH: f64 = 1.75;

pub struct RulerIvars {
    text: Weak<CodeTextView>,
    font: Retained<NSFont>,
    /// The width of one digit.
    digit: f64,
    /// The digits there is room for.
    digits: Cell<usize>,
    /// The pointer is over the ruler.
    pointed: Cell<bool>,
}

define_class!(
    /// The line numbers and fold marks beside the text.
    #[unsafe(super(NSRulerView))]
    #[name = "EgrioLineRuler"]
    #[thread_kind = MainThreadOnly]
    #[ivars = RulerIvars]
    pub struct LineRuler;

    unsafe impl NSObjectProtocol for LineRuler {}

    impl LineRuler {
        #[unsafe(method(drawRect:))]
        fn draw_rect(&self, dirty: NSRect) {
            NSColor::textBackgroundColor().setFill();
            NSBezierPath::fillRect(dirty);
            let ivars = self.ivars();
            let Some(text) = ivars.text.load() else {
                return;
            };
            let keys: [&NSAttributedStringKey; 2] =
                unsafe { [NSFontAttributeName, NSForegroundColorAttributeName] };
            let faint = dynamic(code::faint);
            let values: [&AnyObject; 2] = [ivars.font.as_ref(), faint.as_ref()];
            let attributes = NSDictionary::from_slices(&keys, &values);
            let folded = dynamic(|dark| code::color(Class::Punctuation, dark));
            let view: &NSView = &text;
            let visible = self.convertRect_toView(dirty, Some(view));
            let width = self.bounds().size.width;
            for (line, fragment) in text.lines_in(visible) {
                let label = NSString::from_str(&(line + 1).to_string());
                // SAFETY: the dictionary maps the font and the color
                // attributes to a font and a color.
                let size = unsafe { label.sizeWithAttributes(Some(&attributes)) };
                let top = self.convertPoint_fromView(fragment.origin, Some(view)).y;
                let at = NSPoint::new(
                    width - MARKS - size.width,
                    top + (fragment.size.height - size.height) / 2.0,
                );
                unsafe { label.drawAtPoint_withAttributes(at, Some(&attributes)) };
                let middle = NSPoint::new(width - MARKS / 2.0, top + fragment.size.height / 2.0);
                match text.folds_at(line) {
                    Some(true) => {
                        folded.setStroke();
                        self.mark(middle, true);
                    }
                    Some(false) if ivars.pointed.get() => {
                        faint.setStroke();
                        self.mark(middle, false);
                    }
                    _ => {}
                }
            }
        }

        /// A click on a line's mark folds or unfolds its region.
        #[unsafe(method(mouseDown:))]
        fn mouse_down(&self, event: &NSEvent) {
            let Some(text) = self.ivars().text.load() else {
                return;
            };
            let across = self.convertPoint_fromView(event.locationInWindow(), None).x;
            if across < self.bounds().size.width - MARKS {
                return;
            }
            let view: &NSView = &text;
            let point = view.convertPoint_fromView(event.locationInWindow(), None);
            let row = NSRect::new(NSPoint::new(0.0, point.y), NSSize::new(1.0, 1.0));
            let line = text.lines_in(row).into_iter().find(|(_, fragment)| {
                fragment.origin.y <= point.y && point.y < fragment.origin.y + fragment.size.height
            });
            if let Some((line, _)) = line {
                text.toggle_fold(line);
            }
        }

        #[unsafe(method(mouseEntered:))]
        fn mouse_entered(&self, _event: &NSEvent) {
            self.point(true);
        }

        #[unsafe(method(mouseExited:))]
        fn mouse_exited(&self, _event: &NSEvent) {
            self.point(false);
        }
    }
);

impl LineRuler {
    pub fn new(
        mtm: MainThreadMarker,
        scroll: &NSScrollView,
        text: &CodeTextView,
    ) -> Retained<Self> {
        let font = style::numeric_font(10.5);
        let keys: [&NSAttributedStringKey; 1] = [unsafe { NSFontAttributeName }];
        let values: [&AnyObject; 1] = [font.as_ref()];
        let attributes = NSDictionary::from_slices(&keys, &values);
        // SAFETY: the dictionary maps the font attribute to a font.
        let digit = unsafe { NSString::from_str("0").sizeWithAttributes(Some(&attributes)) }.width;
        let this = Self::alloc(mtm).set_ivars(RulerIvars {
            text: Weak::new(text),
            font,
            digit,
            digits: Cell::new(0),
            pointed: Cell::new(false),
        });
        let this: Retained<Self> = unsafe {
            msg_send![
                super(this),
                initWithScrollView: scroll,
                orientation: NSRulerOrientation::VerticalRuler,
            ]
        };
        // Before macOS 14 views clip their drawing; since then a ruler
        // has to ask for it (`NSView.h`, `clipsToBounds`).
        this.setClipsToBounds(true);
        // The pointer's coming and going, for the marks of the lines that
        // fold.
        let over = unsafe {
            NSTrackingArea::initWithRect_options_owner_userInfo(
                NSTrackingArea::alloc(),
                NSRect::ZERO,
                NSTrackingAreaOptions::MouseEnteredAndExited
                    | NSTrackingAreaOptions::ActiveInKeyWindow
                    | NSTrackingAreaOptions::InVisibleRect,
                Some(&this),
                None,
            )
        };
        this.addTrackingArea(&over);
        this.fit(1);
        this
    }

    /// Makes room for the digits of `lines` line numbers.
    pub fn fit(&self, lines: usize) {
        let ivars = self.ivars();
        let digits = code::line_number_digits(lines);
        if ivars.digits.replace(digits) != digits {
            self.setRuleThickness(PADDING + (digits as f64 * ivars.digit).ceil() + MARKS);
        }
    }

    fn point(&self, pointed: bool) {
        if self.ivars().pointed.replace(pointed) != pointed {
            self.setNeedsDisplay(true);
        }
    }

    /// Strokes a region's mark around `middle`: pointing at the text when the
    /// region is folded, down the lines it shows otherwise.
    fn mark(&self, middle: NSPoint, folded: bool) {
        let down = if self.isFlipped() { DEPTH } else { -DEPTH };
        let (first, tip, last) = if folded {
            (
                NSPoint::new(middle.x - DEPTH, middle.y - REACH),
                NSPoint::new(middle.x + DEPTH, middle.y),
                NSPoint::new(middle.x - DEPTH, middle.y + REACH),
            )
        } else {
            (
                NSPoint::new(middle.x - REACH, middle.y - down),
                NSPoint::new(middle.x, middle.y + down),
                NSPoint::new(middle.x + REACH, middle.y - down),
            )
        };
        let path = NSBezierPath::bezierPath();
        path.moveToPoint(first);
        path.lineToPoint(tip);
        path.lineToPoint(last);
        path.setLineWidth(1.25);
        path.setLineCapStyle(NSLineCapStyle::Round);
        path.setLineJoinStyle(NSLineJoinStyle::Round);
        path.stroke();
    }
}
