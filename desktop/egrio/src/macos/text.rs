//! Text the user edits: fields and search fields, which report each edit. A
//! field's value is written back only when the interface's value differs
//! from the one the field last reported, so an input method's composition
//! (marked text) is never replaced while the user types.
//!
//! Editable fields and the YAML code editor share [`configure_plain_text_view`]
//! so neither field editors (`NSTextFieldCell::setUpFieldEditorAttributes:`)
//! nor `CodeTextView` rewrite technical text with prose substitutions, spell
//! correction, inline predictions, math completions, or Writing Tools.

use std::cell::RefCell;

use objc2::rc::Retained;
use objc2::runtime::{AnyClass, NSObjectProtocol, ProtocolObject};
use objc2::{
    define_class, msg_send, sel, ClassType, DeclaredClass, MainThreadMarker, MainThreadOnly,
};
use objc2_app_kit::{
    NSActionCell, NSCell, NSControl, NSControlTextEditingDelegate, NSLayoutPriorityDefaultLow,
    NSResponder, NSSearchField, NSSearchFieldCell, NSSearchFieldDelegate, NSText, NSTextField,
    NSTextFieldCell, NSTextFieldDelegate, NSTextInputTraitType, NSTextView, NSView,
    NSWritingToolsBehavior,
};
use objc2_foundation::{
    ns_string, NSMutableDictionary, NSNotification, NSNumber, NSObject, NSString, NSUserDefaults,
};

use egrio_ui::backend::{Event, UiEvent};
use egrio_ui::node::TextField;
use egrio_ui::reconcile::NodeId;

use super::style;

/// A search field's width while its row has room, and the least it gives way
/// to when the row is tight.
const SEARCH_WIDTH: f64 = 240.0;
const SEARCH_MIN_WIDTH: f64 = 140.0;

/// Registers process-local defaults that disable AppKit's AutoFill helper,
/// popovers and Edit submenu. Explicit preferences take precedence. Call
/// before `NSApplication` initializes.
pub fn register_autofill_defaults() {
    let defaults = NSMutableDictionary::new();
    let off = NSNumber::new_bool(false);
    for key in [
        ns_string!("NSAutoFillHeuristicsEnabled"),
        ns_string!("NSAutoFillPanelEnabled"),
        ns_string!("_NSEnableTextInputContextBasedAutoFill"),
        ns_string!("NSEnableTextInputContextBasedAutoFill"),
        ns_string!("NSAutoFillSystemInsertMenuEnabled"),
        ns_string!("_NSAutoFillOrSystemInsertMenuEnabled"),
        ns_string!("NSCreditCardAutoFillEnabled"),
    ] {
        defaults.insert(key, off.as_ref());
    }
    unsafe { NSUserDefaults::standardUserDefaults().registerDefaults(&defaults) };
}

/// Turns off Writing Tools (`NSTextCheckingClient.h`, macOS 15.0+) on an
/// `NSTextView` when the running OS supports the selector.
pub fn disable_writing_tools_on_text_view(view: &NSTextView) {
    if view.respondsToSelector(sel!(setWritingToolsBehavior:)) {
        view.setWritingToolsBehavior(NSWritingToolsBehavior::None);
    }
}

/// Turns off Writing Tools (`NSTextField.h`, macOS 15.2+) on an `NSTextField`
/// when the running OS supports the selector.
pub fn disable_writing_tools_on_field(field: &NSTextField) {
    if field.respondsToSelector(sel!(setAllowsWritingTools:)) {
        field.setAllowsWritingTools(false);
    }
}

/// Configures an editable `NSTextView` (either a window's shared field editor
/// or `CodeTextView`) for literal technical input: no smart quotes/dashes,
/// text replacements, spell/grammar correction, link/data detection, smart
/// insert/delete, word completions, inline predictions, math completions, or
/// Writing Tools.
pub fn configure_plain_text_view(view: &NSTextView) {
    view.setAutomaticQuoteSubstitutionEnabled(false);
    view.setAutomaticDashSubstitutionEnabled(false);
    view.setAutomaticTextReplacementEnabled(false);
    view.setAutomaticSpellingCorrectionEnabled(false);
    view.setContinuousSpellCheckingEnabled(false);
    view.setGrammarCheckingEnabled(false);
    view.setAutomaticLinkDetectionEnabled(false);
    view.setAutomaticDataDetectionEnabled(false);
    view.setSmartInsertDeleteEnabled(false);
    view.setAutomaticTextCompletionEnabled(false);
    view.setAllowsCharacterPickerTouchBarItem(false);
    if view.respondsToSelector(sel!(setInlinePredictionType:)) {
        view.setInlinePredictionType(NSTextInputTraitType::No);
    }
    if view.respondsToSelector(sel!(setMathExpressionCompletionType:)) {
        view.setMathExpressionCompletionType(NSTextInputTraitType::No);
    }
    disable_writing_tools_on_text_view(view);
}

define_class!(
    #[unsafe(super(NSTextFieldCell, NSActionCell, NSCell, NSObject))]
    #[name = "EgrioTextFieldCell"]
    #[thread_kind = MainThreadOnly]
    struct EgrioTextFieldCell;

    unsafe impl NSObjectProtocol for EgrioTextFieldCell {}

    impl EgrioTextFieldCell {
        #[unsafe(method_id(setUpFieldEditorAttributes:))]
        fn set_up_field_editor(&self, text: &NSText) -> Retained<NSText> {
            let editor: Retained<NSText> =
                unsafe { msg_send![super(self), setUpFieldEditorAttributes: text] };
            if let Some(view) = editor.downcast_ref::<NSTextView>() {
                configure_plain_text_view(view);
            }
            editor
        }
    }
);

define_class!(
    #[unsafe(super(NSTextField, NSControl, NSView, NSResponder, NSObject))]
    #[name = "EgrioTextField"]
    #[thread_kind = MainThreadOnly]
    struct EgrioTextField;

    unsafe impl NSObjectProtocol for EgrioTextField {}

    impl EgrioTextField {
        #[unsafe(method(cellClass))]
        fn cell_class() -> Option<&'static AnyClass> {
            Some(EgrioTextFieldCell::class())
        }
    }
);

define_class!(
    #[unsafe(super(NSSearchFieldCell, NSTextFieldCell, NSActionCell, NSCell, NSObject))]
    #[name = "EgrioSearchFieldCell"]
    #[thread_kind = MainThreadOnly]
    struct EgrioSearchFieldCell;

    unsafe impl NSObjectProtocol for EgrioSearchFieldCell {}

    impl EgrioSearchFieldCell {
        #[unsafe(method_id(setUpFieldEditorAttributes:))]
        fn set_up_field_editor(&self, text: &NSText) -> Retained<NSText> {
            let editor: Retained<NSText> =
                unsafe { msg_send![super(self), setUpFieldEditorAttributes: text] };
            if let Some(view) = editor.downcast_ref::<NSTextView>() {
                configure_plain_text_view(view);
            }
            editor
        }
    }
);

define_class!(
    #[unsafe(super(NSSearchField, NSTextField, NSControl, NSView, NSResponder, NSObject))]
    #[name = "EgrioSearchField"]
    #[thread_kind = MainThreadOnly]
    struct EgrioSearchField;

    unsafe impl NSObjectProtocol for EgrioSearchField {}

    impl EgrioSearchField {
        #[unsafe(method(cellClass))]
        fn cell_class() -> Option<&'static AnyClass> {
            Some(EgrioSearchFieldCell::class())
        }
    }
);

pub struct TextIvars {
    post: fn(UiEvent),
    id: NodeId,
    /// The field's value as last reported.
    known: RefCell<String>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[name = "EgrioTextDelegate"]
    #[thread_kind = MainThreadOnly]
    #[ivars = TextIvars]
    pub struct TextDelegate;

    unsafe impl NSObjectProtocol for TextDelegate {}

    unsafe impl NSControlTextEditingDelegate for TextDelegate {
        #[unsafe(method(controlTextDidChange:))]
        fn did_change(&self, notification: &NSNotification) {
            let field = notification.object();
            if let Some(field) = field.and_then(|field| field.downcast::<NSTextField>().ok()) {
                self.report(&field);
            }
        }
    }

    unsafe impl NSTextFieldDelegate for TextDelegate {}

    unsafe impl NSSearchFieldDelegate for TextDelegate {}

    impl TextDelegate {
        /// A search field's action: its cancel button cleared it.
        #[unsafe(method(searched:))]
        fn searched(&self, field: &NSTextField) {
            self.report(field);
        }
    }
);

impl TextDelegate {
    /// Reports the field's value when it is not the one last reported.
    fn report(&self, field: &NSTextField) {
        let ivars = self.ivars();
        let value = field.stringValue().to_string();
        if *ivars.known.borrow() == value {
            return;
        }
        *ivars.known.borrow_mut() = value.clone();
        (ivars.post)(UiEvent::Node {
            id: ivars.id,
            event: Event::Changed(value),
        });
    }

    fn new(mtm: MainThreadMarker, post: fn(UiEvent), id: NodeId) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(TextIvars {
            post,
            id,
            known: RefCell::new(String::new()),
        });
        unsafe { msg_send![super(this), init] }
    }
}

/// A scrollable cell keeps long technical values on one line while editing.
fn configure_single_line_field(field: &NSTextField) {
    if let Some(cell) = field.cell() {
        cell.setScrollable(true);
    }
    field.setUsesSingleLineMode(true);
    field.setAutomaticTextCompletionEnabled(false);
    field.setAllowsCharacterPickerTouchBarItem(false);
    disable_writing_tools_on_field(field);
}

pub fn text_field(
    mtm: MainThreadMarker,
    props: &TextField,
    post: fn(UiEvent),
    id: NodeId,
) -> (Retained<NSTextField>, Retained<TextDelegate>) {
    let field: Retained<EgrioTextField> = unsafe { msg_send![EgrioTextField::alloc(mtm), init] };
    let field = Retained::into_super(field);
    field.setEditable(true);
    field.setSelectable(true);
    field.setBezeled(true);
    configure_single_line_field(&field);
    field.setFont(Some(&style::font(egrio_ui::node::TextStyle::Body)));
    let delegate = TextDelegate::new(mtm, post, id);
    // The delegate is weak; the realized node keeps it alive.
    unsafe { field.setDelegate(Some(ProtocolObject::from_ref(&*delegate))) };
    style_text_field(&field, &delegate, props);
    (field, delegate)
}

pub fn search_field(
    mtm: MainThreadMarker,
    props: &TextField,
    post: fn(UiEvent),
    id: NodeId,
) -> (Retained<NSTextField>, Retained<TextDelegate>) {
    let field: Retained<EgrioSearchField> =
        unsafe { msg_send![EgrioSearchField::alloc(mtm), init] };
    let field: Retained<NSSearchField> = Retained::into_super(field);
    configure_single_line_field(&field);
    let delegate = TextDelegate::new(mtm, post, id);
    // The delegate and the target are weak; the realized node keeps it alive.
    unsafe {
        field.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        field.setTarget(Some(&delegate));
        field.setAction(Some(sel!(searched:)));
    }
    let preferred = field.widthAnchor().constraintEqualToConstant(SEARCH_WIDTH);
    preferred.setPriority(NSLayoutPriorityDefaultLow);
    preferred.setActive(true);
    field
        .widthAnchor()
        .constraintGreaterThanOrEqualToConstant(SEARCH_MIN_WIDTH)
        .setActive(true);
    let field = Retained::into_super(field);
    style_text_field(&field, &delegate, props);
    (field, delegate)
}

pub fn style_text_field(field: &NSTextField, delegate: &TextDelegate, props: &TextField) {
    let known = &delegate.ivars().known;
    if *known.borrow() != props.value {
        field.setStringValue(&NSString::from_str(&props.value));
        *known.borrow_mut() = props.value.clone();
    }
    let placeholder = NSString::from_str(&props.placeholder);
    if field.placeholderString().as_deref() != Some(&*placeholder) {
        field.setPlaceholderString(Some(&placeholder));
    }
    let enabled = props.enabled && props.on_change.is_some();
    if field.isEnabled() != enabled {
        field.setEnabled(enabled);
    }
}
