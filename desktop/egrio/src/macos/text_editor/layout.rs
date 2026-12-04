//! TextKit layout for the code view's highlights, visible lines, indentation guides,
//! fold markers, and pointer hit testing.

use std::cell::OnceCell;
use std::ops::Range;

use egrio_ui::code::{self, Class, Rgb, INDENT};
use objc2::{rc::Retained, DeclaredClass};
use objc2_app_kit::{NSBezierPath, NSColor, NSForegroundColorAttributeName};
use objc2_foundation::{NSAttributedStringKey, NSPoint, NSPointInRect, NSRange, NSRect, NSSize};

use super::super::style;
use super::{CodeTextView, UNLIMITED};

/// The mark after a folded line's text: its width, its height as a part of
/// the line's, and the space between the text and it.
const MARK_WIDTH: f64 = 20.0;
const MARK_HEIGHT: f64 = 0.6;
const MARK_GAP: f64 = 6.0;
/// UTF-16 headroom colored on either side of the visible viewport so short
/// scrolls find their lines already colored.
const PAINT_HEADROOM: usize = 2_048;

struct Palette {
    classes: [Retained<NSColor>; 10],
    faint: Retained<NSColor>,
    folded_ground: Retained<NSColor>,
}

impl Palette {
    fn build() -> Self {
        let classes = [
            Class::Comment,
            Class::Key,
            Class::Ignored,
            Class::Refused,
            Class::String,
            Class::Number,
            Class::Constant,
            Class::Punctuation,
            Class::Reference,
            Class::RuleKind,
        ]
        .map(|class| dynamic(move |dark| code::color(class, dark)));
        let faint = dynamic(code::faint);
        let folded_ground = faint.colorWithAlphaComponent(0.3);
        Self {
            classes,
            faint,
            folded_ground,
        }
    }

    fn class(&self, class: Class) -> &NSColor {
        let index = match class {
            Class::Comment => 0,
            Class::Key => 1,
            Class::Ignored => 2,
            Class::Refused => 3,
            Class::String => 4,
            Class::Number => 5,
            Class::Constant => 6,
            Class::Punctuation => 7,
            Class::Reference => 8,
            Class::RuleKind => 9,
        };
        &self.classes[index]
    }
}

thread_local! {
    static PALETTE: OnceCell<Palette> = const { OnceCell::new() };
}

fn with_palette<R>(f: impl FnOnce(&Palette) -> R) -> R {
    PALETTE.with(|cell| f(cell.get_or_init(Palette::build)))
}

impl CodeTextView {
    /// Clears temporary foreground attributes in `range`.
    pub(super) fn clear_colors(&self, range: Range<usize>) {
        let end = range.end.min(self.string().length());
        if range.start >= end {
            return;
        }
        let Some(layout) = (unsafe { self.layoutManager() }) else {
            return;
        };
        let key: &NSAttributedStringKey = unsafe { NSForegroundColorAttributeName };
        layout.removeTemporaryAttribute_forCharacterRange(
            key,
            NSRange::new(range.start, end - range.start),
        );
    }

    /// Colors any visible stretch of the document that does not yet carry its
    /// temporary foreground attributes.
    pub(super) fn paint_visible(&self) {
        let (Some(layout), Some(container)) = (unsafe { self.layoutManager() }, unsafe {
            self.textContainer()
        }) else {
            return;
        };
        let ivars = self.ivars();
        let parsed = ivars.parsed.borrow();
        let highlight = parsed.highlight();
        let limit = highlight.length.min(self.string().length());
        if limit == 0 {
            return;
        }
        let rect = self.visibleRect();
        let origin = self.textContainerOrigin();
        let inside = NSRect::new(
            NSPoint::new(0.0, (rect.origin.y - origin.y).max(0.0)),
            NSSize::new(UNLIMITED, rect.size.height.max(1.0)),
        );
        let glyphs = layout.glyphRangeForBoundingRect_inTextContainer(inside, &container);
        let characters = unsafe {
            layout.characterRangeForGlyphRange_actualGlyphRange(glyphs, std::ptr::null_mut())
        };
        let start = characters
            .location
            .saturating_sub(PAINT_HEADROOM)
            .min(limit);
        let end = characters
            .location
            .saturating_add(characters.length)
            .saturating_add(PAINT_HEADROOM)
            .min(limit);
        let missing = ivars.painted.borrow_mut().show(start..end);
        if missing.is_empty() {
            return;
        }
        let key: &NSAttributedStringKey = unsafe { NSForegroundColorAttributeName };
        with_palette(|palette| {
            for stretch in missing {
                for span in highlight.spans_in(stretch.clone()) {
                    let s = span.start.max(stretch.start).min(limit);
                    let e = span.end.min(stretch.end).min(limit);
                    if s < e {
                        // SAFETY: the foreground color attribute's value is a color.
                        unsafe {
                            layout.addTemporaryAttribute_value_forCharacterRange(
                                key,
                                palette.class(span.class),
                                NSRange::new(s, e - s),
                            );
                        }
                    }
                }
            }
        });
    }

    /// The lines that show in `rect` of the view: each one's number from
    /// zero and the rectangle of its line fragment.
    pub(super) fn lines_in(&self, rect: NSRect) -> Vec<(usize, NSRect)> {
        let (Some(layout), Some(container)) = (unsafe { self.layoutManager() }, unsafe {
            self.textContainer()
        }) else {
            return Vec::new();
        };
        let origin = self.textContainerOrigin();
        // The whole width: a line shows wherever `rect` crosses it.
        let inside = NSRect::new(
            NSPoint::new(0.0, rect.origin.y - origin.y),
            NSSize::new(UNLIMITED, rect.size.height),
        );
        let glyphs = layout.glyphRangeForBoundingRect_inTextContainer(inside, &container);
        let characters = unsafe {
            layout.characterRangeForGlyphRange_actualGlyphRange(glyphs, std::ptr::null_mut())
        };
        let parsed = self.ivars().parsed.borrow();
        let highlight = parsed.highlight();
        if highlight.line_starts.is_empty() {
            return Vec::new();
        }
        // The text's length as the layout has it: an input method's
        // composition is in the text before it is reported.
        let length = self.string().length();
        let first = highlight.line_of(characters.location);
        let last = highlight.line_of(characters.location + characters.length);
        // A folded region's lines lie in its first line's fragment.
        let hidden = self.ivars().hidden.hidden();
        let mut lines = Vec::new();
        let mut line = first;
        while line <= last {
            let start = highlight.line_starts[line];
            if let Some(span) = hidden.covering_caret(start) {
                line = highlight.line_of(span.end) + 1;
                continue;
            }
            let fragment = if start < length {
                let glyph = layout.glyphIndexForCharacterAtIndex(start);
                unsafe {
                    layout
                        .lineFragmentRectForGlyphAtIndex_effectiveRange(glyph, std::ptr::null_mut())
                }
            } else {
                // The empty line after the last line break.
                layout.extraLineFragmentRect()
            };
            if fragment.size.height != 0.0 {
                lines.push((
                    line,
                    NSRect::new(
                        NSPoint::new(fragment.origin.x + origin.x, fragment.origin.y + origin.y),
                        fragment.size,
                    ),
                ));
            }
            line += 1;
        }
        lines
    }

    /// Where the mark of a folded `line` is, after its text; `fragment` is
    /// the line's, as `lines_in` gives it. The used rectangle of a line
    /// fragment is in the container and holds the fragment's padding
    /// (`NSLayoutManager.h`).
    fn folded_mark(&self, line: usize, fragment: NSRect) -> Option<NSRect> {
        let layout = unsafe { self.layoutManager() }?;
        let container = unsafe { self.textContainer() }?;
        let start = *self
            .ivars()
            .parsed
            .borrow()
            .highlight()
            .line_starts
            .get(line)?;
        if start >= self.string().length() {
            return None;
        }
        let glyph = layout.glyphIndexForCharacterAtIndex(start);
        // SAFETY: no effective range is asked for.
        let used = unsafe {
            layout.lineFragmentUsedRectForGlyphAtIndex_effectiveRange(glyph, std::ptr::null_mut())
        };
        let text_end = self.textContainerOrigin().x + used.origin.x + used.size.width
            - container.lineFragmentPadding();
        let height = (fragment.size.height * MARK_HEIGHT).round();
        Some(NSRect::new(
            NSPoint::new(
                (text_end + MARK_GAP).round(),
                fragment.origin.y + ((fragment.size.height - height) / 2.0).round(),
            ),
            NSSize::new(MARK_WIDTH, height),
        ))
    }

    /// The marks of the folded lines that show in `rect`, each with its
    /// line.
    fn folded_marks(&self, rect: NSRect) -> Vec<(usize, NSRect)> {
        if self.ivars().folding.borrow().is_empty() {
            return Vec::new();
        }
        self.lines_in(rect)
            .into_iter()
            .filter(|(line, _)| self.ivars().folding.borrow().folded(*line))
            .filter_map(|(line, fragment)| Some((line, self.folded_mark(line, fragment)?)))
            .collect()
    }

    /// The folded line whose mark is under `point` of the view.
    pub(super) fn folded_mark_at(&self, point: NSPoint) -> Option<usize> {
        let row = NSRect::new(NSPoint::new(0.0, point.y), NSSize::new(1.0, 1.0));
        self.folded_marks(row)
            .into_iter()
            .find_map(|(line, mark)| NSPointInRect(point, mark).then_some(line))
    }

    /// Draws the marks of the folded lines over the text: three dots on a
    /// faint ground.
    pub(super) fn draw_folded(&self, rect: NSRect) {
        let marks = self.folded_marks(rect);
        if marks.is_empty() {
            return;
        }
        with_palette(|palette| {
            for (_, mark) in marks {
                palette.folded_ground.setFill();
                NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(mark, 3.0, 3.0).fill();
                palette.class(Class::Punctuation).setFill();
                let middle = NSPoint::new(
                    mark.origin.x + mark.size.width / 2.0,
                    mark.origin.y + mark.size.height / 2.0,
                );
                for dot in [-1.0, 0.0, 1.0] {
                    NSBezierPath::bezierPathWithOvalInRect(NSRect::new(
                        NSPoint::new(middle.x + dot * 4.5 - 1.0, middle.y - 1.0),
                        NSSize::new(2.0, 2.0),
                    ))
                    .fill();
                }
            }
        });
    }

    pub(super) fn draw_guides(&self, rect: NSRect) {
        let ivars = self.ivars();
        let lines = self.lines_in(rect);
        let parsed = ivars.parsed.borrow();
        let highlight = parsed.highlight();
        let padding = unsafe { self.textContainer() }
            .map_or(0.0, |container| container.lineFragmentPadding());
        with_palette(|palette| palette.faint.setFill());
        for (line, fragment) in lines {
            let guides = highlight.guides.get(line).copied().unwrap_or(0);
            for level in 0..guides {
                let x = fragment.origin.x + padding + f64::from(level) * INDENT as f64 * ivars.cell;
                NSBezierPath::fillRect(NSRect::new(
                    NSPoint::new(x.floor(), fragment.origin.y),
                    NSSize::new(1.0, fragment.size.height),
                ));
            }
        }
    }

    /// The place in the text of the character under `point` of the view.
    pub(super) fn place_at(&self, point: NSPoint) -> Option<usize> {
        let layout = unsafe { self.layoutManager() }?;
        let container = unsafe { self.textContainer() }?;
        let origin = self.textContainerOrigin();
        let point = NSPoint::new(point.x - origin.x, point.y - origin.y);
        let index = unsafe {
            layout.characterIndexForPoint_inTextContainer_fractionOfDistanceBetweenInsertionPoints(
                point,
                &container,
                std::ptr::null_mut(),
            )
        };
        if index >= self.string().length() {
            return None;
        }
        // A point past a line's end names the line's last character.
        let glyph = layout.glyphIndexForCharacterAtIndex(index);
        let bounds =
            layout.boundingRectForGlyphRange_inTextContainer(NSRange::new(glyph, 1), &container);
        NSPointInRect(point, bounds).then_some(index)
    }
}

/// A color that follows the appearance it is drawn in.
pub(super) fn dynamic(color: impl Fn(bool) -> Rgb + 'static) -> Retained<NSColor> {
    style::dynamic_color(move |dark| {
        let Rgb(red, green, blue) = color(dark);
        NSColor::colorWithSRGBRed_green_blue_alpha(
            f64::from(red) / 255.0,
            f64::from(green) / 255.0,
            f64::from(blue) / 255.0,
            1.0,
        )
    })
}
