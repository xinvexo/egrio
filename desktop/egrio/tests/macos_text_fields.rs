#[cfg(target_os = "macos")]
#[allow(dead_code)]
#[path = "../src/driver.rs"]
mod driver;
#[cfg(target_os = "macos")]
#[allow(dead_code)]
#[path = "../src/image_cache.rs"]
mod image_cache;
#[cfg(target_os = "macos")]
#[allow(dead_code, unused_imports)]
#[path = "../src/macos/mod.rs"]
mod macos;

#[cfg(target_os = "macos")]
fn check_autofill_registration() {
    use objc2_foundation::{NSNumber, NSRegistrationDomain, NSString, NSUserDefaults};

    let registered = NSUserDefaults::standardUserDefaults()
        .volatileDomainForName(unsafe { NSRegistrationDomain });
    let off = NSNumber::new_bool(false);
    for key in [
        "NSAutoFillHeuristicsEnabled",
        "NSAutoFillPanelEnabled",
        "_NSEnableTextInputContextBasedAutoFill",
        "NSEnableTextInputContextBasedAutoFill",
        "NSAutoFillSystemInsertMenuEnabled",
        "_NSAutoFillOrSystemInsertMenuEnabled",
        "NSCreditCardAutoFillEnabled",
    ] {
        let value = registered
            .objectForKey(&NSString::from_str(key))
            .and_then(|value| value.downcast::<NSNumber>().ok());
        assert_eq!(value.as_deref(), Some(&*off), "registered value for {key}");
    }
}

#[cfg(target_os = "macos")]
fn main() {
    use egrio_ui::msg::Msg;
    use egrio_ui::node::{Handler, TextField};
    use macos::text;
    use objc2::{sel, MainThreadMarker, MainThreadOnly};
    use objc2_app_kit::{
        NSApplication, NSApplicationActivationPolicy, NSBackingStoreType, NSTextInputTraitType,
        NSTextView, NSWindow, NSWindowStyleMask, NSWritingToolsBehavior,
    };
    use objc2_foundation::{NSObjectProtocol, NSPoint, NSRange, NSRect, NSSize};

    let mtm = MainThreadMarker::new().expect("AppKit test runs on the main thread");
    text::register_autofill_defaults();
    check_autofill_registration();
    NSApplication::sharedApplication(mtm)
        .setActivationPolicy(NSApplicationActivationPolicy::Prohibited);
    let frame = NSRect::new(NSPoint::ZERO, NSSize::new(180.0, 24.0));
    let window = unsafe {
        NSWindow::initWithContentRect_styleMask_backing_defer(
            NSWindow::alloc(mtm),
            frame,
            NSWindowStyleMask::Titled,
            NSBackingStoreType::Buffered,
            false,
        )
    };
    let content = window.contentView().unwrap();
    let props = TextField {
        value: "abcdefgh".repeat(16),
        placeholder: String::new(),
        enabled: true,
        on_change: Some(Handler::new(|_| Msg::Tick(0))),
    };
    for (name, (field, _delegate)) in [
        ("text field", text::text_field(mtm, &props, |_| {}, 1)),
        ("search field", text::search_field(mtm, &props, |_| {}, 2)),
    ] {
        field.setFrame(frame);
        content.addSubview(&field);
        // Both controls reuse the window's editor. Give each a setting to undo.
        let shared = unsafe { window.fieldEditor_forObject(true, Some(&field)) }.unwrap();
        shared
            .downcast_ref::<NSTextView>()
            .unwrap()
            .setSmartInsertDeleteEnabled(true);

        assert!(window.makeFirstResponder(Some(&field)), "focus {name}");
        let editor = field
            .currentEditor()
            .unwrap()
            .downcast::<NSTextView>()
            .unwrap();
        assert!(
            !editor.smartInsertDeleteEnabled(),
            "{name} smart insert/delete"
        );
        if editor.respondsToSelector(sel!(inlinePredictionType)) {
            assert_eq!(
                editor.inlinePredictionType(),
                NSTextInputTraitType::No,
                "{name} inline predictions"
            );
        }
        if editor.respondsToSelector(sel!(mathExpressionCompletionType)) {
            assert_eq!(
                editor.mathExpressionCompletionType(),
                NSTextInputTraitType::No,
                "{name} math completion"
            );
        }
        if editor.respondsToSelector(sel!(writingToolsBehavior)) {
            assert_eq!(
                editor.writingToolsBehavior(),
                NSWritingToolsBehavior::None,
                "{name} Writing Tools"
            );
        }

        let layout = unsafe { editor.layoutManager() }.unwrap();
        let container = unsafe { editor.textContainer() }.unwrap();
        layout.ensureLayoutForTextContainer(&container);
        let used = layout.usedRectForTextContainer(&container).size;
        assert!(
            used.width > frame.size.width && used.height <= frame.size.height,
            "{name} long text must extend horizontally on one line: {used:?}"
        );
        editor.scrollRangeToVisible(NSRange::new(editor.string().length() - 1, 1));
        assert!(
            editor.visibleRect().origin.x > 0.0,
            "{name} must scroll to its last character"
        );
        assert!(window.makeFirstResponder(None));
        field.removeFromSuperview();
    }
    check_editor_escape(mtm, &window);
}

#[cfg(target_os = "macos")]
fn check_editor_escape(mtm: objc2::MainThreadMarker, window: &objc2_app_kit::NSWindow) {
    use egrio_ui::backend::{Event, UiEvent};
    use egrio_ui::msg::Msg;
    use egrio_ui::node::{self, Kind};
    use egrio_ui::text::Lang;
    use objc2::sel;
    use objc2_app_kit::NSTextInputClient;
    use objc2_foundation::{ns_string, NSNotFound, NSRange};
    use std::cell::RefCell;

    thread_local! { static CHANGES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) }; }
    // UTF-16 offsets 6..10 span a surrogate pair and two CJK characters.
    let original = "name: \u{1f642}\u{8282}\u{70b9}\n";
    let Kind::TextEditor(props) =
        node::text_editor(original.into(), 1, 0, Lang::En, true, |_| Msg::Tick(0)).kind
    else {
        unreachable!()
    };
    let (scroll, view) = macos::text_editor::text_editor(
        mtm,
        &props,
        |event| {
            if let UiEvent::Node {
                event: Event::Changed(value),
                ..
            } = event
            {
                CHANGES.with_borrow_mut(|changes| changes.push(value));
            }
        },
        1,
    );
    window.setContentView(Some(&scroll));
    assert!(window.makeFirstResponder(Some(&view)));
    let unspecified = NSRange::new(NSNotFound as usize, 0);
    for (selection, replacement) in [
        (NSRange::new(8, 0), unspecified),
        (NSRange::new(6, 4), unspecified),
        (NSRange::new(10, 0), NSRange::new(6, 4)),
    ] {
        view.setSelectedRange(selection);
        for (preedit, range) in [
            (ns_string!("ni"), replacement),
            (ns_string!("nihao"), unspecified),
        ] {
            unsafe {
                view.setMarkedText_selectedRange_replacementRange(
                    preedit,
                    NSRange::new(preedit.length(), 0),
                    range,
                )
            };
        }
        assert!(view.hasMarkedText());
        // Escape reaches this command when the input method passes it on.
        unsafe { NSTextInputClient::doCommandBySelector(&**view, sel!(cancelOperation:)) };
        assert!(!view.hasMarkedText());
        assert_eq!(view.string().to_string(), original);
        assert_eq!(view.selectedRange(), selection);
    }
    view.setSelectedRange(NSRange::new(10, 0));
    unsafe {
        view.setMarkedText_selectedRange_replacementRange(
            ns_string!("hao"),
            NSRange::new(3, 0),
            unspecified,
        );
        view.insertText_replacementRange(ns_string!("\u{597d}"), unspecified);
    }
    let committed = original.replace('\n', "\u{597d}\n");
    assert_eq!(view.string().to_string(), committed);
    assert_eq!(CHANGES.take(), [committed]);
}

#[cfg(not(target_os = "macos"))]
fn main() {}
