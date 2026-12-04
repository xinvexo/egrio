//! The editor's completion list: a native, accessible table in a child
//! panel that leaves the keyboard in the text view. `NSTableView.h`,
//! `NSPanel.h` and `NSWindow.h` are the SDK contracts.

use block2::RcBlock;
use std::cell::{Cell, RefCell};
use std::ptr::NonNull;

use objc2::rc::{Retained, Weak};
use objc2::runtime::{AnyObject, NSObjectProtocol, ProtocolObject};
use objc2::{define_class, msg_send, sel, DeclaredClass, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSAccessibility, NSBackingStoreType, NSBorderType, NSColor, NSControlTextEditingDelegate,
    NSEvent, NSEventMask, NSFont, NSPanel, NSScrollView, NSTableCellView, NSTableColumn,
    NSTableView, NSTableViewDataSource, NSTableViewDelegate, NSTableViewStyle, NSTextField, NSView,
    NSWindowOrderingMode, NSWindowStyleMask,
};
use objc2_foundation::{NSIndexSet, NSInteger, NSPoint, NSRect, NSSize, NSString};

use super::CodeTextView;
use crate::macos::widgets;
use egrio_ui::code::Suggest;

const ROWS: usize = 8;
const WIDTH: f64 = 320.0;
const PADDING: f64 = 8.0;

pub struct ControllerIvars {
    editor: Weak<CodeTextView>,
    labels: RefCell<Vec<String>>,
    width: Cell<f64>,
    measure: Retained<NSTextField>,
}

define_class!(
    #[unsafe(super(objc2_foundation::NSObject))]
    #[name = "EgrioCompletionController"]
    #[thread_kind = MainThreadOnly]
    #[ivars = ControllerIvars]
    struct Controller;

    unsafe impl NSObjectProtocol for Controller {}
    unsafe impl NSControlTextEditingDelegate for Controller {}
    unsafe impl NSTableViewDataSource for Controller {
        #[unsafe(method(numberOfRowsInTableView:))]
        fn number_of_rows(&self, _table: &NSTableView) -> NSInteger {
            self.ivars().labels.borrow().len() as NSInteger
        }
    }
    unsafe impl NSTableViewDelegate for Controller {
        #[unsafe(method_id(tableView:viewForTableColumn:row:))]
        fn view_for(&self, table: &NSTableView, _column: Option<&NSTableColumn>, row: NSInteger) -> Option<Retained<NSView>> {
            self.cell(table, row)
        }

        #[unsafe(method(tableView:heightOfRow:))]
        fn row_height(&self, _table: &NSTableView, row: NSInteger) -> f64 {
            self.height(row as usize)
        }
    }
    impl Controller {
        #[unsafe(method(choose:))]
        fn choose(&self, table: &NSTableView) {
            if let (Ok(row), Some(editor)) = (usize::try_from(table.clickedRow()), self.ivars().editor.load()) {
                editor.choose_completion(row);
            }
        }
    }
);

impl Controller {
    fn cell(&self, table: &NSTableView, row: NSInteger) -> Option<Retained<NSView>> {
        let label = self
            .ivars()
            .labels
            .borrow()
            .get(usize::try_from(row).ok()?)?
            .clone();
        let mtm = MainThreadMarker::from(self);
        let identifier = NSString::from_str("completion");
        let cell = unsafe { table.makeViewWithIdentifier_owner(&identifier, None) }
            .and_then(|view| view.downcast::<NSTableCellView>().ok())
            .unwrap_or_else(|| {
                let cell = NSTableCellView::new(mtm);
                use objc2_app_kit::NSUserInterfaceItemIdentification;
                cell.setIdentifier(Some(&identifier));
                let field = NSTextField::wrappingLabelWithString(&NSString::from_str(""), mtm);
                field.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(12.0, 0.0)));
                field.setTextColor(Some(&NSColor::labelColor()));
                widgets::pin(&field, &cell, 4.0);
                // The field is retained as a subview of the cell.
                unsafe { cell.setTextField(Some(&field)) };
                cell
            });
        if let Some(field) = unsafe { cell.textField() } {
            field.setStringValue(&NSString::from_str(&label));
        }
        cell.setAccessibilityLabel(Some(&NSString::from_str(&label)));
        Some(cell.into_super())
    }

    fn height(&self, row: usize) -> f64 {
        let ivars = self.ivars();
        let labels = ivars.labels.borrow();
        let Some(label) = labels.get(row) else {
            return 24.0;
        };
        ivars.measure.setStringValue(&NSString::from_str(label));
        ivars.measure.cell().map_or(24.0, |cell| {
            (cell
                .cellSizeForBounds(NSRect::new(
                    NSPoint::ZERO,
                    NSSize::new((ivars.width.get() - 2.0 * PADDING).max(1.0), 1.0e5),
                ))
                .height
                .ceil()
                + 8.0)
                .max(24.0)
        })
    }
}

define_class!(
    #[unsafe(super(NSTableView))]
    #[name = "EgrioCompletionTable"]
    #[thread_kind = MainThreadOnly]
    struct Table;
    unsafe impl NSObjectProtocol for Table {}
    impl Table {
        #[unsafe(method(acceptsFirstResponder))]
        fn accepts_first_responder(&self) -> bool { false }
        #[unsafe(method(acceptsFirstMouse:))]
        fn accepts_first_mouse(&self, _event: Option<&NSEvent>) -> bool { true }
        #[unsafe(method(needsPanelToBecomeKey))]
        fn needs_panel_to_become_key(&self) -> bool { false }
    }
);

define_class!(
    #[unsafe(super(NSPanel))]
    #[name = "EgrioCompletionPanel"]
    #[thread_kind = MainThreadOnly]
    struct Panel;
    unsafe impl NSObjectProtocol for Panel {}
    impl Panel {
        #[unsafe(method(canBecomeKeyWindow))]
        fn can_become_key_window(&self) -> bool { false }
        #[unsafe(method(canBecomeMainWindow))]
        fn can_become_main_window(&self) -> bool { false }
    }
);

pub struct CompletionPanel {
    window: Retained<Panel>,
    table: Retained<Table>,
    column: Retained<NSTableColumn>,
    controller: Retained<Controller>,
    monitor: RefCell<Option<Retained<AnyObject>>>,
}

impl CompletionPanel {
    pub fn new(editor: &CodeTextView) -> Self {
        let mtm = MainThreadMarker::from(editor);
        let window = Panel::alloc(mtm).set_ivars(());
        let window: Retained<Panel> = unsafe {
            msg_send![super(window), initWithContentRect: NSRect::ZERO,
                styleMask: NSWindowStyleMask::Borderless | NSWindowStyleMask::NonactivatingPanel,
                backing: NSBackingStoreType::Buffered, defer: true]
        };
        unsafe { window.setReleasedWhenClosed(false) };
        window.setHidesOnDeactivate(true);
        window.setHasShadow(true);
        let measure = NSTextField::wrappingLabelWithString(&NSString::from_str(""), mtm);
        measure.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(12.0, 0.0)));
        let controller = Controller::alloc(mtm).set_ivars(ControllerIvars {
            editor: Weak::new(editor),
            labels: RefCell::new(Vec::new()),
            width: Cell::new(WIDTH),
            measure,
        });
        let controller: Retained<Controller> = unsafe { msg_send![super(controller), init] };
        let table = Table::alloc(mtm).set_ivars(());
        let table: Retained<Table> =
            unsafe { msg_send![super(table), initWithFrame: NSRect::ZERO] };
        table.setStyle(NSTableViewStyle::Plain);
        table.setHeaderView(None);
        table.setRowHeight(24.0);
        table.setIntercellSpacing(NSSize::ZERO);
        table.setAllowsEmptySelection(false);
        table.setAllowsMultipleSelection(false);
        let column = NSTableColumn::initWithIdentifier(
            NSTableColumn::alloc(mtm),
            &NSString::from_str("completion"),
        );
        table.addTableColumn(&column);
        unsafe {
            table.setDataSource(Some(ProtocolObject::from_ref(&*controller)));
            table.setDelegate(Some(ProtocolObject::from_ref(&*controller)));
            table.setTarget(Some(&controller));
            table.setAction(Some(sel!(choose:)));
        }
        let scroll = NSScrollView::new(mtm);
        scroll.setBorderType(NSBorderType::NoBorder);
        scroll.setAutomaticallyAdjustsContentInsets(false);
        scroll.setHasVerticalScroller(true);
        scroll.setAutohidesScrollers(true);
        scroll.setDocumentView(Some(&table));
        window.setContentView(Some(&scroll));
        Self {
            window,
            table,
            column,
            controller,
            monitor: RefCell::new(None),
        }
    }

    pub fn show(&self, editor: &CodeTextView, suggest: &Suggest, anchor: NSRect) {
        let Some(parent) = editor.window() else {
            return;
        };
        let ivars = self.controller.ivars();
        let labels: Vec<String> = suggest
            .items()
            .iter()
            .map(|item| item.label.clone())
            .collect();
        let screen = parent.screen().map(|screen| screen.visibleFrame());
        let width = screen.map_or(WIDTH, |frame| frame.size.width.min(WIDTH));
        // Keep the popup's width stable as typing filters its rows.
        let changed = *ivars.labels.borrow() != labels || ivars.width.replace(width) != width;
        if changed {
            *ivars.labels.borrow_mut() = labels;
            ivars.width.set(width);
            self.column.setWidth(width);
            self.table.reloadData();
        }
        self.table.selectRowIndexes_byExtendingSelection(
            &NSIndexSet::indexSetWithIndex(suggest.chosen()),
            false,
        );
        let height: f64 = (0..suggest.items().len().min(ROWS))
            .map(|row| self.controller.height(row))
            .sum();
        let size = NSSize::new(
            width,
            height.min(screen.map_or(height, |frame| frame.size.height / 2.0)),
        );
        let mut origin = NSPoint::new(anchor.origin.x, anchor.origin.y - size.height - 2.0);
        if let Some(visible) = screen {
            origin.x = origin
                .x
                .min(visible.max().x - size.width)
                .max(visible.origin.x);
            if origin.y < visible.origin.y {
                origin.y = anchor.max().y + 2.0;
            }
            origin.y = origin
                .y
                .min(visible.max().y - size.height)
                .max(visible.origin.y);
        }
        self.window
            .setFrame_display(NSRect::new(origin, size), true);
        if self.window.parentWindow().is_none() {
            // The panel cannot take key status; input stays in the editor.
            unsafe { parent.addChildWindow_ordered(&self.window, NSWindowOrderingMode::Above) };
        }
        self.table.scrollRowToVisible(suggest.chosen() as NSInteger);
        self.window.orderFront(None);
        if self.monitor.borrow().is_none() {
            let editor = Weak::new(editor);
            let number = self.window.windowNumber();
            let handler = RcBlock::new(move |event: NonNull<NSEvent>| -> *mut NSEvent {
                // The list handles its own clicks. Every other click or scroll
                // closes it, including non-focusable surfaces in the editor.
                if unsafe { event.as_ref() }.windowNumber() != number {
                    if let Some(editor) = editor.load() {
                        editor.hide_completions();
                    }
                }
                event.as_ptr()
            });
            *self.monitor.borrow_mut() = unsafe {
                NSEvent::addLocalMonitorForEventsMatchingMask_handler(
                    NSEventMask::LeftMouseDown
                        | NSEventMask::RightMouseDown
                        | NSEventMask::OtherMouseDown
                        | NSEventMask::ScrollWheel,
                    &handler,
                )
            };
        }
    }

    pub fn hide(&self) {
        if let Some(monitor) = self.monitor.borrow_mut().take() {
            unsafe { NSEvent::removeMonitor(&monitor) };
        }
        if let Some(parent) = self.window.parentWindow() {
            parent.removeChildWindow(&self.window);
        }
        self.window.orderOut(None);
    }

    #[cfg(feature = "test-control")]
    pub fn window(&self) -> Retained<objc2_app_kit::NSWindow> {
        self.window.clone().into_super().into_super()
    }
}

impl Drop for CompletionPanel {
    fn drop(&mut self) {
        self.hide();
    }
}
