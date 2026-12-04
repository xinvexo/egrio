//! The scroll view around the profile editor's text. A clip view accounts
//! for the scroll view's rulers by its content insets (`NSClipView.h`,
//! `automaticallyAdjustsContentInsets`): where the ruler lies over the clip
//! view's left edge, as on macOS 27, the clip view's bounds start before the
//! document's by the ruler's thickness while the document's first column
//! shows. AppKit leaves the bounds where they are when the insets change,
//! which is when the view is first laid out and when the ruler grows or
//! shrinks by a digit, and the document's first columns would lie under the
//! ruler. A view at the document's left edge is therefore kept at it.

use std::cell::Cell;

use objc2::rc::Retained;
use objc2::runtime::NSObjectProtocol;
use objc2::{define_class, msg_send, DeclaredClass, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{NSScrollView, NSView};
use objc2_foundation::NSPoint;

pub struct ScrollIvars {
    /// Where the clip view's bounds started across, at the document's left
    /// edge, when the scroll view last laid out its parts.
    left: Cell<f64>,
}

define_class!(
    /// The scroll view of the text and its ruler.
    #[unsafe(super(NSScrollView))]
    #[name = "EgrioEditorScroll"]
    #[thread_kind = MainThreadOnly]
    #[ivars = ScrollIvars]
    pub struct EditorScroll;

    unsafe impl NSObjectProtocol for EditorScroll {}

    impl EditorScroll {
        /// The scroll view lays out its parts (`NSScrollView.h`), which
        /// gives the clip view its insets.
        #[unsafe(method(tile))]
        fn tile(&self) {
            let _: () = unsafe { msg_send![super(self), tile] };
            let clip = self.contentView();
            let left = -clip.contentInsets().left;
            let was = self.ivars().left.replace(left);
            let origin = clip.bounds().origin;
            if left != was && origin.x == was {
                if let Some(document) = self.documentView() {
                    document.scrollPoint(NSPoint::new(left, origin.y));
                }
            }
        }
    }
);

impl EditorScroll {
    pub fn new(mtm: MainThreadMarker) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(ScrollIvars {
            left: Cell::new(0.0),
        });
        unsafe { msg_send![super(this), init] }
    }
}

/// Puts the scroll view around `document`, its document view, at the
/// document's start: the clip view's bounds at the least origin its insets
/// allow. `scrollPoint:` takes the origin for the clip view's bounds, as in
/// "Scrolling To a Specific Location" of the Scroll View Programming Guide
/// for Mac.
pub fn to_start(document: &NSView) {
    let Some(scroll) = document.enclosingScrollView() else {
        return;
    };
    let insets = scroll.contentView().contentInsets();
    document.scrollPoint(NSPoint::new(-insets.left, -insets.top));
}
