//! What the main window asks the user over itself: a dialog as a sheet,
//! whose content is a component tree, and the open panel for a file.

use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObjectProtocol};
use objc2::{define_class, msg_send, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSBackingStoreType, NSModalResponse, NSModalResponseOK, NSOpenPanel, NSSavePanel, NSView,
    NSWindow, NSWindowStyleMask,
};
use objc2_foundation::{NSArray, NSPoint, NSRect, NSSize, NSString};
use objc2_uniform_type_identifiers::UTType;

use egrio_ui::backend::{FileRequest, UiEvent};
use egrio_ui::node::ButtonKey;
use egrio_ui::reconcile::{Mounted, Patch};

use super::button::EgrioButton;
use super::widgets::Surface;

/// The space around a dialog's content.
const DIALOG_INSET: f64 = 20.0;

define_class!(
    #[unsafe(super(NSWindow))]
    #[name = "EgrioSheetWindow"]
    #[thread_kind = MainThreadOnly]
    struct SheetWindow;

    unsafe impl NSObjectProtocol for SheetWindow {}

    impl SheetWindow {
        #[unsafe(method(cancelOperation:))]
        fn cancel_operation(&self, sender: Option<&AnyObject>) {
            if let Some(content) = self.contentView() {
                if let Some(button) = find_escape_button(&content) {
                    if button.isEnabled() {
                        unsafe { button.performClick(sender) };
                        return;
                    }
                }
            }
            let _: () = unsafe { msg_send![super(self), cancelOperation: sender] };
        }
    }
);

fn find_escape_button(view: &NSView) -> Option<Retained<EgrioButton>> {
    if let Some(button) = view.downcast_ref::<EgrioButton>() {
        if matches!(
            button.key_kind(),
            Some(ButtonKey::Escape | ButtonKey::Dismiss)
        ) {
            return Some(objc2::Message::retain(button));
        }
    }
    for child in view.subviews().iter() {
        if let Some(found) = find_escape_button(&child) {
            return Some(found);
        }
    }
    None
}

/// An open dialog: the sheet and the views of its tree.
pub struct Dialog {
    sheet: Retained<NSWindow>,
    pub surface: Surface,
}

impl Dialog {
    /// Builds the sheet for `tree` and shows it over `parent`.
    pub fn open(
        mtm: MainThreadMarker,
        parent: &NSWindow,
        tree: &Mounted,
        post: fn(UiEvent),
    ) -> Self {
        let sheet: Retained<SheetWindow> = unsafe {
            msg_send![
                SheetWindow::alloc(mtm),
                initWithContentRect: NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(480.0, 200.0)),
                styleMask: NSWindowStyleMask::Titled,
                backing: NSBackingStoreType::Buffered,
                defer: false
            ]
        };
        let sheet = Retained::into_super(sheet);
        unsafe { sheet.setReleasedWhenClosed(false) };
        let host = NSView::new(mtm);
        sheet.setContentView(Some(&host));
        let mut surface = Surface::new(mtm, host.clone(), post);
        surface.set_root(tree, super::widgets::even_insets(DIALOG_INSET));
        // As large as its content asks.
        host.layoutSubtreeIfNeeded();
        sheet.setContentSize(host.fittingSize());
        parent.beginSheet_completionHandler(&sheet, None);
        Self { sheet, surface }
    }

    /// Applies a change to its tree. The sheet grows with its content by
    /// itself and is brought back down here when the content asks for less.
    pub fn apply(&mut self, patches: &[Patch]) {
        self.surface.apply(patches);
        let Some(host) = self.sheet.contentView() else {
            return;
        };
        host.layoutSubtreeIfNeeded();
        let (asked, size) = (host.fittingSize(), host.frame().size);
        if (asked.width - size.width).abs() > 0.5 || (asked.height - size.height).abs() > 0.5 {
            self.sheet.setContentSize(asked);
        }
    }

    pub fn window(&self) -> &NSWindow {
        &self.sheet
    }

    pub fn close(self, parent: &NSWindow) {
        end_sheets(&self.sheet);
        parent.endSheet(&self.sheet);
        self.sheet.orderOut(None);
    }
}

/// Dismisses every sheet attached to `window`, innermost first, including any
/// open or save panel presented over a dialog sheet.
pub fn end_sheets(window: &NSWindow) {
    let mut chain = Vec::new();
    let mut current = window.attachedSheet();
    while let Some(sheet) = current {
        current = sheet.attachedSheet();
        chain.push(sheet);
    }
    while let Some(sheet) = chain.pop() {
        if let Ok(panel) = sheet.clone().downcast::<NSSavePanel>() {
            unsafe { panel.cancel(None) };
        }
        let parent = chain.last().map(Retained::as_ref).unwrap_or(window);
        parent.endSheet(&sheet);
        sheet.orderOut(None);
    }
}

#[cfg(feature = "test-control")]
thread_local! {
    /// What the last open panel asked for, which test control answers.
    static ASKED: std::cell::Cell<egrio_ui::backend::FilePurpose> =
        const { std::cell::Cell::new(egrio_ui::backend::FilePurpose::ImportProfile) };
}

/// What the last open panel asked for.
#[cfg(feature = "test-control")]
pub fn asked() -> egrio_ui::backend::FilePurpose {
    ASKED.with(std::cell::Cell::get)
}

/// Asks for one existing file of the request's types over `parent`; the
/// answer comes back as a [`UiEvent::FileChosen`].
pub fn choose_file(
    mtm: MainThreadMarker,
    parent: &NSWindow,
    request: &FileRequest,
    post: fn(UiEvent),
) {
    #[cfg(feature = "test-control")]
    ASKED.with(|asked| asked.set(request.purpose));
    let panel = NSOpenPanel::openPanel(mtm);
    panel.setCanChooseFiles(true);
    panel.setCanChooseDirectories(false);
    panel.setAllowsMultipleSelection(false);
    let types: Vec<Retained<UTType>> = request
        .extensions
        .iter()
        .filter_map(|extension| UTType::typeWithFilenameExtension(&NSString::from_str(extension)))
        .collect();
    if !types.is_empty() {
        panel.setAllowedContentTypes(&NSArray::from_retained_slice(&types));
    }
    let purpose = request.purpose;
    let answered = panel.clone();
    let handler = RcBlock::new(move |response: NSModalResponse| {
        let path = (response == NSModalResponseOK)
            .then(|| answered.URL())
            .flatten()
            .and_then(|url| url.path())
            .map(|path| std::path::PathBuf::from(path.to_string()));
        post(UiEvent::FileChosen { purpose, path });
    });
    panel.beginSheetModalForWindow_completionHandler(parent, &handler);
}
