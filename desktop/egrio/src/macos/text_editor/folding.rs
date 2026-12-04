//! The text the profile editor's layout does not show: the hidden stretches
//! of the regions its text view has folded (`egrio_ui::code::Hidden`), in
//! the places of the text storage as it is now.
//!
//! - The layout manager asks its delegate before it stores glyphs
//!   (`NSLayoutManager.h`,
//!   `layoutManager:shouldGenerateGlyphs:properties:characterIndexes:font:forGlyphRange:`);
//!   hidden characters, including the internal line breaks, are control
//!   glyphs with `NSControlCharacterActionZeroAdvancement`. TextKit filters
//!   them out of layout while preserving the character indexes used by the
//!   caret and selection. The final line break ends the visible header.
//!   Showing or hiding a stretch invalidates its glyphs and layout.
//! - The text storage tells its delegate every change of its characters
//!   before its layout managers hear of it (`NSTextStorage.h`,
//!   `textStorage:didProcessEditing:range:changeInLength:`), and the
//!   stretches move with the text: an input method's composition and an edit
//!   in the making change the text before the view reads it.

use std::cell::{Cell, Ref, RefCell};
use std::ptr::NonNull;

use objc2::rc::Retained;
use objc2::runtime::{NSObjectProtocol, ProtocolObject};
use objc2::{define_class, msg_send, AnyThread, DeclaredClass};
use objc2_app_kit::{
    NSControlCharacterAction, NSFont, NSGlyphProperty, NSLayoutManager, NSLayoutManagerDelegate,
    NSTextStorage, NSTextStorageDelegate, NSTextStorageEditActions,
};
use objc2_foundation::{NSInteger, NSObject, NSRange, NSUInteger};

use egrio_ui::code::Hidden;

pub struct HiddenIvars {
    hidden: RefCell<Hidden>,
    /// The text has changed since the view read it.
    edited: Cell<bool>,
}

define_class!(
    /// The delegate of a text view's layout manager and text storage that
    /// keeps what the layout hides.
    #[unsafe(super(NSObject))]
    #[name = "EgrioHiddenText"]
    #[ivars = HiddenIvars]
    pub struct HiddenText;

    unsafe impl NSObjectProtocol for HiddenText {}

    unsafe impl NSTextStorageDelegate for HiddenText {
        #[unsafe(method(textStorage:didProcessEditing:range:changeInLength:))]
        fn did_process_editing(
            &self,
            _storage: &NSTextStorage,
            edited: NSTextStorageEditActions,
            range: NSRange,
            change: NSInteger,
        ) {
            if edited.contains(NSTextStorageEditActions::EditedCharacters) {
                // `range` is of the text after the change.
                let before = range.length.saturating_add_signed(-change);
                let ivars = self.ivars();
                ivars
                    .hidden
                    .borrow_mut()
                    .replace(range.location..range.location + before, range.length);
                ivars.edited.set(true);
            }
        }
    }

    unsafe impl NSLayoutManagerDelegate for HiddenText {
        #[unsafe(method(layoutManager:shouldGenerateGlyphs:properties:characterIndexes:font:forGlyphRange:))]
        fn should_generate_glyphs(
            &self,
            layout: &NSLayoutManager,
            glyphs: NonNull<u16>,
            properties: NonNull<NSGlyphProperty>,
            characters: NonNull<NSUInteger>,
            font: &NSFont,
            range: NSRange,
        ) -> NSUInteger {
            let hidden = self.ivars().hidden.borrow();
            let count = range.length;
            if hidden.is_empty() || count == 0 {
                return 0;
            }
            // SAFETY: the layout manager gives `count` glyphs with as many
            // properties and character indexes.
            let (places, given) = unsafe {
                (
                    std::slice::from_raw_parts(characters.as_ptr(), count),
                    std::slice::from_raw_parts(properties.as_ptr(), count),
                )
            };
            if !places.iter().any(|place| hidden.hides(*place)) {
                // Zero leaves the glyphs to the layout manager.
                return 0;
            }
            let mut changed = given.to_vec();
            for (property, place) in changed.iter_mut().zip(places) {
                if hidden.hides(*place) {
                    *property = NSGlyphProperty::ControlCharacter;
                }
            }
            drop(hidden);
            let Some(changed) = NonNull::new(changed.as_mut_ptr()) else {
                return 0;
            };
            // SAFETY: the glyphs, character indexes and font are the layout
            // manager's own, and there are `count` properties.
            unsafe {
                layout.setGlyphs_properties_characterIndexes_font_forGlyphRange(
                    glyphs, changed, characters, font, range,
                );
            }
            count
        }

        #[unsafe(method(layoutManager:shouldUseAction:forControlCharacterAtIndex:))]
        fn should_use_action(
            &self,
            _layout: &NSLayoutManager,
            action: NSControlCharacterAction,
            place: NSUInteger,
        ) -> NSControlCharacterAction {
            if self.ivars().hidden.borrow().hides(place) {
                NSControlCharacterAction::ZeroAdvancement
            } else {
                action
            }
        }
    }
);

impl HiddenText {
    pub fn new() -> Retained<Self> {
        let this = Self::alloc().set_ivars(HiddenIvars {
            hidden: RefCell::new(Hidden::default()),
            edited: Cell::new(false),
        });
        unsafe { msg_send![super(this), init] }
    }

    pub fn attach(&self, layout: &NSLayoutManager, storage: &NSTextStorage) {
        layout.setDelegate(Some(ProtocolObject::from_ref(self)));
        storage.setDelegate(Some(ProtocolObject::from_ref(self)));
    }

    /// What the layout hides now.
    pub fn hidden(&self) -> Ref<'_, Hidden> {
        self.ivars().hidden.borrow()
    }

    /// Whether the text has changed since the view read it.
    pub fn edited(&self) -> bool {
        self.ivars().edited.get()
    }

    /// The view has read the text.
    pub fn read(&self) {
        self.ivars().edited.set(false);
    }

    /// Invalidates the glyphs and layout of the changed fold range.
    pub fn update(&self, hidden: Hidden, layout: &NSLayoutManager) -> bool {
        let changed = self.ivars().hidden.borrow_mut().update(hidden);
        let Some(changed) = changed else { return false };
        let range = NSRange::new(changed.start, changed.len());
        // SAFETY: the range is in the current text; no actual range is requested.
        unsafe {
            layout.invalidateGlyphsForCharacterRange_changeInLength_actualCharacterRange(
                range,
                0,
                std::ptr::null_mut(),
            );
            layout.invalidateLayoutForCharacterRange_actualCharacterRange(
                range,
                std::ptr::null_mut(),
            );
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egrio_ui::code::{highlight, Folding, Unit};
    use objc2_app_kit::NSTextContainer;
    use objc2_foundation::{NSSize, NSString};

    #[test]
    fn a_long_fold_keeps_the_following_line_next_to_its_header() {
        for count in [222, 2_000, 20_000] {
            let rules = "  - DOMAIN,rule-00000.example,DIRECT\n".repeat(count);
            let text = format!("mode: rule\nrules:\n{rules}log-level: info\n# end\n");
            let shown = highlight(&text, Unit::Utf16);
            let layout = NSLayoutManager::new();
            // This offscreen TextKit stack lives on the test thread (NSLayoutManager.h).
            layout.setBackgroundLayoutEnabled(false);
            let storage = NSTextStorage::new();
            storage.replaceCharactersInRange_withString(
                NSRange::new(0, 0),
                &NSString::from_str(&text),
            );
            let container = NSTextContainer::initWithSize(
                NSTextContainer::alloc(),
                NSSize::new(800.0, 1_000_000.0),
            );
            storage.addLayoutManager(&layout);
            layout.addTextContainer(&container);
            let hidden = HiddenText::new();
            hidden.attach(&layout, &storage);
            let row = |line: usize| {
                let glyph = layout.glyphIndexForCharacterAtIndex(shown.line_starts[line]);
                // SAFETY: this glyph belongs to the text, and no effective range is requested.
                unsafe {
                    layout
                        .lineFragmentRectForGlyphAtIndex_effectiveRange(glyph, std::ptr::null_mut())
                }
            };
            layout.ensureLayoutForTextContainer(&container);
            let next = count + 2;
            let expanded = row(next);
            let expanded_height = layout.usedRectForTextContainer(&container).size.height;

            let mut folding = Folding::default();
            assert!(folding.fold(&shown, 1));
            hidden.update(folding.hidden(&shown), &layout);
            layout.ensureLayoutForTextContainer(&container);
            let header = row(1);
            assert!(header.size.height > 0.0);
            assert_eq!(row(next).size.height, header.size.height);
            assert_eq!(row(next).origin.y, header.max().y, "{count} folded rules");
            assert!(layout.usedRectForTextContainer(&container).size.height < expanded_height);

            hidden.update(Hidden::default(), &layout);
            layout.ensureLayoutForTextContainer(&container);
            assert_eq!(row(next), expanded);
            assert_eq!(
                layout.usedRectForTextContainer(&container).size.height,
                expanded_height
            );
        }
    }
}
