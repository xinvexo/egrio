//! The profile editor's text view: an `NSTextView` in its scroll view,
//! monospaced and unwrapped, with every automatic substitution and check
//! off, so the text is exactly what the user typed. What it shows and offers
//! comes from `egrio_ui::code`; this file only carries it:
//!
//! - Colors are the layout manager's temporary attributes
//!   (`NSLayoutManager.h`), which change no text, so undo and an input
//!   method's composition never see them. Only the visible stretch is
//!   colored (`egrio_ui::code::Painted`), and an edit re-colors only what
//!   it changed.
//! - Line numbers and fold marks are the scroll view's vertical ruler
//!   (`ruler.rs`), which the scroll view keeps the document's first column
//!   beside (`scroll.rs`); indentation guides are drawn over the view's
//!   background (`drawViewBackgroundInRect:`, the override point
//!   `NSTextView.h` names).
//! - The regions the shared `Folding` holds folded do not show: the layout
//!   hides their text (`folding.rs`), and a mark after a folded line's
//!   text stands for it. Option-Cmd-Left and -Right fold and unfold at the
//!   caret, with Shift every region; a click on a mark in the ruler or
//!   after the text does it for that line. No end of a selection the keys
//!   or the pointer make lies in hidden text
//!   (`setSelectedRanges:affinity:stillSelecting:`, which `NSTextView.h`
//!   names as what every change of the selection goes through), and what
//!   anything else selects there shows.
//! - Completion is a child panel (`completion.rs`), driven by the
//!   shared `Suggest`. It shows after typing or on the completion command;
//!   arrow keys select without writing, Return/Tab accept, and Esc closes.
//! - Return, Tab and Shift-Tab (`insertNewline:`, `insertTab:`,
//!   `insertBacktab:` in `NSResponder.h`) and Cmd-/ make the edits of
//!   `egrio_ui::code`, through `shouldChangeTextInRange:replacementString:`
//!   and `didChangeText`, so each is one step of undo.
//! - The meaning of what is under the pointer shows as hover help.
//!
//! The view uses TextKit 1: asking for its layout manager makes it so
//! (`NSTextView.h`, `layoutManager`). It does not wrap, set up as the Text
//! System User Interface Layer Programming Guide describes for a text view
//! with a horizontal scroller.
//!
//! It reports every change of its text, whoever made it, and takes the
//! interface's text only for another document and when the interface says
//! it put one in (`TextEditor::replaced`): rendering never writes back a
//! text the view has typed past.

mod completion;
mod folding;
mod layout;
mod ruler;
mod scroll;

use std::cell::{Cell, RefCell};
use std::ops::Range;
use std::sync::Arc;

use objc2::rc::{Retained, Weak};
use objc2::runtime::{AnyObject, NSObjectProtocol, Sel};
use objc2::{
    define_class, msg_send, sel, AllocAnyThread, DeclaredClass, MainThreadMarker, MainThreadOnly,
};
use objc2_app_kit::{
    NSAutoresizingMaskOptions, NSBorderType, NSEvent, NSEventModifierFlags, NSScrollView,
    NSSelectionAffinity, NSTextInputClient, NSTextView, NSTrackingArea, NSTrackingAreaOptions,
    NSViewBoundsDidChangeNotification, NSWindow, NSWindowDidResignKeyNotification,
};
use objc2_foundation::{
    NSArray, NSNotification, NSNotificationCenter, NSPoint, NSRange, NSRect, NSSize, NSString,
    NSValue,
};

use egrio_ui::backend::{Event, UiEvent};
use egrio_ui::code::{self, FoldAction, Folding, Painted, ParsedCode, Step, Suggest, Unit};
use egrio_ui::editor::{EditorRevision, TextUpdate};
use egrio_ui::node::{TextEditor, TextStyle};
use egrio_ui::reconcile::NodeId;
use egrio_ui::text::{Lang, Text};

use self::{
    completion::CompletionPanel, folding::HiddenText, ruler::LineRuler, scroll::EditorScroll,
};
use super::{hover_help, style};

const UNIT: Unit = Unit::Utf16;
/// The space around the text inside the view.
const INSET: NSSize = NSSize {
    width: 2.0,
    height: 8.0,
};
/// A dimension without a limit, as the programming guide sets it.
const UNLIMITED: f64 = f32::MAX as f64;
pub struct Ivars {
    post: fn(UiEvent),
    id: NodeId,
    /// Cached syntax, schema and UTF-16 offset analysis of the last read text.
    parsed: RefCell<ParsedCode>,
    /// Native selection before the input method first replaced it with marked text.
    selection_before_composition: Cell<NSRange>,
    painted: RefCell<Painted>,
    /// The regions folded, of the text as last read.
    folding: RefCell<Folding>,
    /// The glyphs hidden in the native text storage.
    hidden: Retained<HiddenText>,
    /// What is moving the selection: a key's command or the pointer.
    moving: Cell<Option<Step>>,
    revision: EditorRevision,
    lang: Cell<Lang>,
    suggest: RefCell<Option<Suggest>>,
    panel: RefCell<Option<CompletionPanel>>,
    /// Text and selection callbacks settle once, after the native edit.
    scheduled: Cell<bool>,
    offer: Cell<bool>,
    applying: Cell<bool>,
    /// The stretch last hovered and what it means.
    hovered: RefCell<Option<(Range<usize>, Option<String>)>>,
    ruler: RefCell<Weak<LineRuler>>,
    /// The width of one character of the monospaced font.
    cell: f64,
}

define_class!(
    #[unsafe(super(NSTextView))]
    #[name = "EgrioCodeTextView"]
    #[thread_kind = MainThreadOnly]
    #[ivars = Ivars]
    pub struct CodeTextView;

    unsafe impl NSObjectProtocol for CodeTextView {}

    impl CodeTextView {
        #[unsafe(method(validateMenuItem:))]
        fn validate_menu_item(&self, item: &objc2_app_kit::NSMenuItem) -> bool {
            if item.action() == Some(sel!(cut:)) {
                self.isEditable() && self.string().length() > 0
            } else {
                unsafe { msg_send![super(self), validateMenuItem: item] }
            }
        }

        #[unsafe(method(cut:))]
        fn cut(&self, sender: Option<&AnyObject>) {
            if !self.hasMarkedText() && self.selectedRange().length == 0 && self.isEditable() {
                let ivars = self.ivars();
                let line = ivars
                    .parsed
                    .borrow()
                    .cut_line(self.selectedRange().location, &ivars.hidden.hidden());
                self.setSelectedRange(NSRange::new(line.start, line.len()));
            }
            let _: () = unsafe { msg_send![super(self), cut: sender] };
        }

        #[unsafe(method(keyDown:))]
        fn key_down(&self, event: &NSEvent) {
            if self.hasMarkedText() {
                self.hide_completions();
            }
            let _: () = unsafe { msg_send![super(self), keyDown: event] };
        }

        #[unsafe(method(setMarkedText:selectedRange:replacementRange:))]
        fn set_marked_text(&self, string: &AnyObject, selected: NSRange, replacement: NSRange) {
            if !self.hasMarkedText() {
                self.ivars().selection_before_composition.set(self.selectedRange());
            }
            self.hide_completions();
            let _: () = unsafe {
                msg_send![
                    super(self),
                    setMarkedText: string,
                    selectedRange: selected,
                    replacementRange: replacement
                ]
            };
        }

        #[unsafe(method(didChangeText))]
        fn did_change_text(&self) {
            let _: () = unsafe { msg_send![super(self), didChangeText] };
            self.sync();
        }

        #[unsafe(method(insertNewline:))]
        fn insert_newline(&self, sender: Option<&AnyObject>) {
            if self.hasMarkedText() {
                let _: () = unsafe { msg_send![super(self), insertNewline: sender] };
                return;
            }
            if self.accept_completion() { return; }
            let edit = code::newline(self.ivars().parsed.borrow().text(), self.selection(), UNIT);
            self.apply(&edit);
        }

        #[unsafe(method(insertTab:))]
        fn insert_tab(&self, sender: Option<&AnyObject>) {
            if self.hasMarkedText() {
                let _: () = unsafe { msg_send![super(self), insertTab: sender] };
                return;
            }
            if self.accept_completion() { return; }
            let edit = code::indent(self.ivars().parsed.borrow().text(), self.selection(), UNIT);
            if let Some(edit) = edit {
                self.apply(&edit);
            }
        }

        #[unsafe(method(insertBacktab:))]
        fn insert_backtab(&self, sender: Option<&AnyObject>) {
            if self.hasMarkedText() {
                let _: () = unsafe { msg_send![super(self), insertBacktab: sender] };
                return;
            }
            self.hide_completions();
            let edit = code::outdent(self.ivars().parsed.borrow().text(), self.selection(), UNIT);
            if let Some(edit) = edit {
                self.apply(&edit);
            }
        }

        /// Cmd-/ comments the selected lines; Option-Cmd-Left and -Right
        /// fold and unfold at the caret, and with Shift every region.
        #[unsafe(method(performKeyEquivalent:))]
        fn perform_key_equivalent(&self, event: &NSEvent) -> bool {
            if self.hasMarkedText() {
                return unsafe { msg_send![super(self), performKeyEquivalent: event] };
            }
            let modifiers = event.modifierFlags()
                & NSEventModifierFlags::DeviceIndependentFlagsMask
                & !NSEventModifierFlags::NumericPad
                & !NSEventModifierFlags::Function;
            let key = event
                .charactersIgnoringModifiers()
                .map(|characters| characters.to_string())
                .unwrap_or_default();
            if self.has_keyboard() && self.key_command(&key, modifiers) {
                true
            } else {
                unsafe { msg_send![super(self), performKeyEquivalent: event] }
            }
        }

        /// The commands of keys (`NSResponder.h`): the ones that step the
        /// caret say which way it goes.
        #[unsafe(method(doCommandBySelector:))]
        fn do_command_by_selector(&self, command: Sel) {
            let moving = self.ivars().moving.replace(step_of(command));
            let _: () = unsafe { msg_send![super(self), doCommandBySelector: command] };
            self.ivars().moving.set(moving);
        }

        #[unsafe(method(drawRect:))]
        fn draw_rect(&self, rect: NSRect) {
            self.paint_visible();
            let _: () = unsafe { msg_send![super(self), drawRect: rect] };
            self.draw_folded(rect);
        }

        #[unsafe(method(viewDidMoveToWindow))]
        fn view_did_move_to_window(&self) {
            let _: () = unsafe { msg_send![super(self), viewDidMoveToWindow] };
            if let Some(window) = self.window() {
                window.makeFirstResponder(Some(self));
            }
        }

        #[unsafe(method(viewDidChangeEffectiveAppearance))]
        fn appearance_changed(&self) {
            let _: () = unsafe { msg_send![super(self), viewDidChangeEffectiveAppearance] };
            // NSTextView resets its foreground attributes with its appearance.
            // Reapply the display layer from the cached analysis for what shows.
            let ivars = self.ivars();
            self.clear_colors(0..ivars.parsed.borrow().highlight().length);
            ivars.painted.borrow_mut().clear();
            self.paint_visible();
            self.setNeedsDisplay(true);
            if let Some(ruler) = ivars.ruler.borrow().load() { ruler.setNeedsDisplay(true); }
        }

        #[unsafe(method(drawViewBackgroundInRect:))]
        fn draw_view_background(&self, rect: NSRect) {
            let _: () = unsafe { msg_send![super(self), drawViewBackgroundInRect: rect] };
            self.draw_guides(rect);
        }

        #[unsafe(method(mouseMoved:))]
        fn mouse_moved(&self, event: &NSEvent) {
            let _: () = unsafe { msg_send![super(self), mouseMoved: event] };
            self.hover(event);
        }

        #[unsafe(method(egrioSettleCompletion:))]
        fn settle_completion(&self, _sender: Option<&AnyObject>) {
            self.ivars().scheduled.set(false);
            let offer = self.ivars().offer.replace(false);
            if offer || self.ivars().suggest.borrow().is_some() {
                let asked = self.ivars().suggest.borrow().as_ref().is_some_and(Suggest::asked);
                self.refresh_completions(asked);
            }
        }

        #[unsafe(method(complete:))]
        fn complete(&self, sender: Option<&AnyObject>) {
            if self.hasMarkedText() {
                let _: () = unsafe { msg_send![super(self), complete: sender] };
                return;
            }
            self.refresh_completions(true);
        }

        #[unsafe(method(cancelOperation:))]
        fn cancel_operation(&self, _sender: Option<&AnyObject>) {
            if self.hasMarkedText() {
                self.hide_completions();
                self.cancel_composition();
            } else if self.ivars().suggest.borrow().is_some() {
                self.hide_completions();
            } else {
                self.refresh_completions(true);
            }
        }

        #[unsafe(method(moveUp:))]
        fn move_up(&self, sender: Option<&AnyObject>) {
            if self.hasMarkedText() || !self.step_completion(-1) {
                let _: () = unsafe { msg_send![super(self), moveUp: sender] };
            }
        }

        #[unsafe(method(moveDown:))]
        fn move_down(&self, sender: Option<&AnyObject>) {
            if self.hasMarkedText() || !self.step_completion(1) {
                let _: () = unsafe { msg_send![super(self), moveDown: sender] };
            }
        }

        #[unsafe(method(setSelectedRanges:affinity:stillSelecting:))]
        fn set_selected_ranges(&self, ranges: &NSArray<NSValue>, affinity: NSSelectionAffinity, selecting: bool) {
            let shown = if self.hasMarkedText() {
                None
            } else {
                self.selection_shown(ranges)
            };
            let ranges = shown.as_deref().unwrap_or(ranges);
            let _: () = unsafe { msg_send![super(self), setSelectedRanges: ranges, affinity: affinity, stillSelecting: selecting] };
            if !self.hasMarkedText() && self.ivars().suggest.borrow().is_some() && !self.ivars().applying.get() {
                self.schedule_completions(false);
            }
        }

        #[unsafe(method(mouseDown:))]
        fn mouse_down(&self, event: &NSEvent) {
            self.hide_completions();
            let point = self.convertPoint_fromView(event.locationInWindow(), None);
            if let Some(line) = self.folded_mark_at(point) {
                return self.toggle_fold(line);
            }
            // The view tracks the pointer until the button is up.
            let moving = self.ivars().moving.replace(Some(Step::Point));
            let _: () = unsafe { msg_send![super(self), mouseDown: event] };
            self.ivars().moving.set(moving);
        }

        #[unsafe(method(scrollWheel:))]
        fn scroll_wheel(&self, event: &NSEvent) {
            self.hide_completions();
            let _: () = unsafe { msg_send![super(self), scrollWheel: event] };
        }

        #[unsafe(method(egrioDismissCompletion:))]
        fn dismiss_completion(&self, _notification: &NSNotification) {
            self.hide_completions();
        }

        #[unsafe(method(egrioEditorScrolled:))]
        fn editor_scrolled(&self, _notification: &NSNotification) {
            // An edit can scroll its caret before its deferred completion.
            // Keep that request; a list already on screen closes on a scroll.
            let offer = self.ivars().offer.get();
            self.hide_completions();
            self.ivars().offer.set(offer);
            self.paint_visible();
        }

        #[unsafe(method(viewWillMoveToWindow:))]
        fn will_move_to_window(&self, window: Option<&NSWindow>) {
            self.hide_completions();
            let _: () = unsafe { msg_send![super(self), viewWillMoveToWindow: window] };
        }

        #[unsafe(method(resignFirstResponder))]
        fn resign_first_responder(&self) -> bool {
            self.hide_completions();
            unsafe { msg_send![super(self), resignFirstResponder] }
        }

    }
);

impl CodeTextView {
    fn cancel_composition(&self) {
        // sync() leaves the committed YAML intact during composition. Only
        // the marked span differs, even when the IME replaced a selection.
        let marked = self.markedRange();
        let selection = self.ivars().selection_before_composition.get();
        let suffix_len = self.string().length() - marked.end();
        let original = {
            let parsed = self.ivars().parsed.borrow();
            let end = parsed.highlight().length.saturating_sub(suffix_len);
            NSString::from_str(parsed.slice(&(marked.location..end)))
        };
        unsafe { self.insertText_replacementRange(&original, marked) };
        if let Some(context) = self.inputContext() {
            context.discardMarkedText();
        }
        self.setSelectedRange(selection);
    }

    fn text(&self) -> Text {
        Text(self.ivars().lang.get())
    }

    fn selection(&self) -> Range<usize> {
        let range = self.selectedRange();
        range.location..range.location + range.length
    }

    /// The view takes its window's keys.
    fn has_keyboard(&self) -> bool {
        self.window()
            .filter(|window| window.isKeyWindow())
            .and_then(|window| window.firstResponder())
            .is_some_and(|responder| {
                std::ptr::eq(
                    Retained::as_ptr(&responder).cast::<AnyObject>(),
                    std::ptr::from_ref(self).cast::<AnyObject>(),
                )
            })
    }

    /// Makes `edit` as a change of the user's: undo takes it back in one
    /// step, and it is reported like typing.
    fn apply(&self, edit: &code::Edit) {
        let range = NSRange::new(edit.start, edit.end - edit.start);
        let text = NSString::from_str(&edit.text);
        if !self.shouldChangeTextInRange_replacementString(range, Some(&text)) {
            return;
        }
        self.ivars().applying.set(true);
        self.replaceCharactersInRange_withString(range, &text);
        let select = NSRange::new(edit.select.start, edit.select.end - edit.select.start);
        self.setSelectedRange(select);
        self.didChangeText();
        self.ivars().applying.set(false);
        self.scrollRangeToVisible(select);
    }

    /// Takes the view's text as the known one: colors what changed and
    /// reports it.
    fn sync(&self) {
        if self.hasMarkedText() {
            self.hide_completions();
            return;
        }
        let ivars = self.ivars();
        let text = self.string().to_string();
        ivars.hidden.read();
        let Some(edit) = code::replacement(ivars.parsed.borrow().text(), &text, UNIT) else {
            return;
        };
        let shared: Arc<str> = text.clone().into();
        self.analyze(shared, Some(&edit));
        (ivars.post)(UiEvent::Node {
            id: ivars.id,
            event: Event::Changed(text),
        });
        // Changes from native typing settle after the caret and composition.
        let typed = !edit.text.is_empty() && !edit.text.contains('\n');
        let undoing = self
            .undoManager()
            .is_some_and(|undo| undo.isUndoing() || undo.isRedoing());
        if !ivars.applying.get() && !undoing {
            if typed || ivars.suggest.borrow().is_some() {
                self.schedule_completions(typed);
            }
        } else if undoing {
            self.hide_completions();
        }
    }

    /// Updates the cached analysis and its display for the text `edit` made
    /// of the known one, or for another document's. A new document starts
    /// from an empty highlight: setString discards every temporary color,
    /// even where its text is identical to the preceding document's.
    fn analyze(&self, text: Arc<str>, edit: Option<&code::Edit>) {
        let ivars = self.ivars();
        let next = ParsedCode::new(text, UNIT);
        let lines = next.highlight().line_starts.len();
        {
            let prev = ivars.parsed.borrow();
            let old = prev.highlight();
            let new = next.highlight();
            let mut folding = ivars.folding.borrow_mut();
            let mut painted = ivars.painted.borrow_mut();
            match edit {
                Some(edit) => {
                    folding.edit(old, edit, new);
                    let inserted = edit.text.encode_utf16().count();
                    let changed = old.changed(new, edit.start..edit.start + inserted);
                    self.clear_colors(changed.clone());
                    painted.edit(edit.start..edit.end, inserted, changed);
                }
                None => {
                    folding.unfold_all();
                    painted.clear();
                }
            }
        }
        *ivars.parsed.borrow_mut() = next;
        ivars.hidden.read();
        self.refold();
        self.paint_visible();
        *ivars.hovered.borrow_mut() = None;
        hover_help::point(self, None);
        self.setNeedsDisplay(true);
        if let Some(ruler) = ivars.ruler.borrow().load() {
            ruler.fit(lines);
            ruler.setNeedsDisplay(true);
        }
    }

    /// Hides the text of the folded regions and shows the rest, after a
    /// change of the regions or of the text they are of.
    fn refold(&self) {
        let ivars = self.ivars();
        let Some(layout) = (unsafe { self.layoutManager() }) else {
            return;
        };
        let folded = ivars
            .folding
            .borrow()
            .hidden(ivars.parsed.borrow().highlight());
        if !ivars.hidden.update(folded, &layout) {
            return;
        }
        self.paint_visible();
        self.setNeedsDisplay(true);
        if let Some(ruler) = ivars.ruler.borrow().load() {
            ruler.setNeedsDisplay(true);
        }
    }

    /// Makes the command of a key held with Command. False when the key
    /// names none.
    fn key_command(&self, key: &str, modifiers: NSEventModifierFlags) -> bool {
        let command = NSEventModifierFlags::Command;
        let fold = command | NSEventModifierFlags::Option;
        let all = fold | NSEventModifierFlags::Shift;
        // `NSLeftArrowFunctionKey` and `NSRightArrowFunctionKey`
        // (`NSEvent.h`).
        let fold = match (key, modifiers) {
            ("/", held) if held == command => {
                self.hide_completions();
                let edit = code::toggle_comment(
                    self.ivars().parsed.borrow().text(),
                    self.selection(),
                    UNIT,
                );
                if let Some(edit) = edit {
                    self.apply(&edit);
                }
                return true;
            }
            ("\u{f702}", held) if held == fold => FoldAction::Fold,
            ("\u{f703}", held) if held == fold => FoldAction::Unfold,
            ("\u{f702}", held) if held == all => FoldAction::FoldAll,
            ("\u{f703}", held) if held == all => FoldAction::UnfoldAll,
            _ => return false,
        };
        self.fold_by_key(fold);
        true
    }

    /// Folds or unfolds at the caret's line, or everywhere, and keeps the
    /// caret in view.
    fn fold_by_key(&self, key: FoldAction) {
        self.hide_completions();
        let ivars = self.ivars();
        let changed = {
            let parsed = ivars.parsed.borrow();
            let highlight = parsed.highlight();
            let mut folding = ivars.folding.borrow_mut();
            let line = highlight.line_of(self.selection().start);
            folding.apply(key, highlight, line)
        };
        if changed {
            self.refold();
            self.show_selection();
            self.scrollRangeToVisible(self.selectedRange());
        }
    }

    /// Folds the region `line` starts, or unfolds it: a click on its mark.
    pub(super) fn toggle_fold(&self, line: usize) {
        self.hide_completions();
        let ivars = self.ivars();
        let changed = ivars
            .folding
            .borrow_mut()
            .toggle(ivars.parsed.borrow().highlight(), line);
        if changed {
            self.refold();
            self.show_selection();
        }
    }

    /// Whether `line` starts a region, and whether that one is folded.
    pub(super) fn folds_at(&self, line: usize) -> Option<bool> {
        let ivars = self.ivars();
        if ivars.folding.borrow().folded(line) {
            return Some(true);
        }
        ivars
            .parsed
            .borrow()
            .highlight()
            .fold_at(line)
            .map(|_| false)
    }

    /// Takes the selection out of the text a fold has just hidden.
    fn show_selection(&self) {
        let hidden = &self.ivars().hidden;
        let selection = self.selection();
        let shown = hidden
            .hidden()
            .select(selection.clone(), Step::Back, self.string().length());
        if shown != selection {
            self.setSelectedRange(NSRange::new(shown.start, shown.end - shown.start));
        }
    }

    /// The selection to make in place of `ranges` when a key's command or
    /// the pointer puts an end of it in hidden text. What anything else
    /// selects there shows: the regions that hide it unfold.
    fn selection_shown(&self, ranges: &NSArray<NSValue>) -> Option<Retained<NSArray<NSValue>>> {
        let ivars = self.ivars();
        let hidden = &ivars.hidden;
        // Several ranges are a selection by columns, of text that shows.
        if hidden.hidden().is_empty() || ranges.count() != 1 {
            return None;
        }
        let range = ranges.objectAtIndex(0).get_range()?;
        let range = range.location..range.location + range.length;
        match ivars.moving.get() {
            Some(step) => {
                let shown = hidden
                    .hidden()
                    .select(range.clone(), step, self.string().length());
                (shown != range).then(|| {
                    let shown = NSRange::new(shown.start, shown.end - shown.start);
                    NSArray::from_retained_slice(&[NSValue::new(shown)])
                })
            }
            // Between a change of the text and its reading the folded
            // regions are of other lines: the change itself unfolds what it
            // reaches.
            None if !hidden.edited() && hidden.hidden().cuts(&range) => {
                let revealed = {
                    let parsed = ivars.parsed.borrow();
                    let highlight = parsed.highlight();
                    let mut folding = ivars.folding.borrow_mut();
                    let start = folding.reveal(highlight.line_of(range.start));
                    let end = folding.reveal(highlight.line_of(range.end));
                    start || end
                };
                if revealed {
                    self.refold();
                }
                None
            }
            None => None,
        }
    }

    fn schedule_completions(&self, offer: bool) {
        let ivars = self.ivars();
        ivars.offer.set(ivars.offer.get() || offer);
        if !ivars.scheduled.replace(true) {
            let _: () = unsafe {
                msg_send![self, performSelector: sel!(egrioSettleCompletion:), withObject: None::<&AnyObject>, afterDelay: 0.0f64]
            };
        }
    }

    fn refresh_completions(&self, asked: bool) {
        let selection = self.selection();
        if self.hasMarkedText()
            || !self.has_keyboard()
            || !selection.is_empty()
            || !self.isEditable()
        {
            return self.hide_completions();
        }
        let found = self
            .ivars()
            .parsed
            .borrow()
            .complete(selection.start, asked);
        let Some(found) = found else {
            return self.hide_completions();
        };
        {
            let mut held = self.ivars().suggest.borrow_mut();
            match held.as_mut() {
                Some(list) => list.update(found),
                None => *held = Some(Suggest::new(found, asked)),
            }
        }
        self.show_completions();
    }

    fn show_completions(&self) {
        let held = self.ivars().suggest.borrow();
        let Some(list) = held.as_ref() else { return };
        let anchor = unsafe {
            self.firstRectForCharacterRange_actualRange(
                NSRange::new(list.start(), 0),
                std::ptr::null_mut(),
            )
        };
        let mut panel = self.ivars().panel.borrow_mut();
        panel
            .get_or_insert_with(|| CompletionPanel::new(self))
            .show(self, list, anchor);
        hover_help::point(self, None);
    }

    pub(super) fn hide_completions(&self) {
        self.ivars().offer.set(false);
        self.ivars().suggest.borrow_mut().take();
        if let Some(panel) = self.ivars().panel.borrow().as_ref() {
            panel.hide();
        }
    }

    pub(super) fn step_completion(&self, by: isize) -> bool {
        {
            let mut held = self.ivars().suggest.borrow_mut();
            let Some(list) = held.as_mut() else {
                return false;
            };
            list.step(by);
        }
        self.show_completions();
        true
    }

    pub(super) fn choose_completion(&self, index: usize) {
        if let Some(list) = self.ivars().suggest.borrow_mut().as_mut() {
            list.choose(index);
        }
        self.accept_completion();
    }

    fn accept_completion(&self) -> bool {
        if self.ivars().scheduled.get()
            && (self.ivars().offer.get() || self.ivars().suggest.borrow().is_some())
        {
            let asked = self
                .ivars()
                .suggest
                .borrow()
                .as_ref()
                .is_some_and(Suggest::asked);
            self.refresh_completions(asked);
        }
        let accept = self
            .ivars()
            .suggest
            .borrow()
            .as_ref()
            .and_then(|list| list.accept_parsed(&self.ivars().parsed.borrow()));
        self.hide_completions();
        let Some(accept) = accept else { return false };
        self.breakUndoCoalescing();
        self.apply(&accept.edit);
        self.breakUndoCoalescing();
        if accept.more {
            self.schedule_completions(true);
        }
        true
    }

    #[cfg(feature = "test-control")]
    pub fn completion_window(&self) -> Option<Retained<objc2_app_kit::NSWindow>> {
        self.ivars()
            .panel
            .borrow()
            .as_ref()
            .map(CompletionPanel::window)
            .filter(|window| window.isVisible())
    }

    #[cfg(feature = "test-control")]
    pub fn suggestions(&self) -> String {
        self.ivars()
            .suggest
            .borrow()
            .as_ref()
            .map_or_else(|| "none".into(), Suggest::describe)
    }

    /// The regions, the folded ones' hidden lines and text, and what the
    /// layout hides.
    #[cfg(feature = "test-control")]
    pub fn folds(&self) -> String {
        let ivars = self.ivars();
        ivars.folding.borrow().describe(
            ivars.parsed.borrow().highlight(),
            ivars.hidden.hidden().stretches(),
        )
    }

    /// The lines that show in the visible part of the view, each with the
    /// top and the height of its line fragment in the view.
    #[cfg(feature = "test-control")]
    pub fn lines(&self) -> String {
        self.lines_in(self.visibleRect())
            .into_iter()
            .map(|(line, fragment)| {
                format!("{line}@{}+{}", fragment.origin.y, fragment.size.height)
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn hover(&self, event: &NSEvent) {
        let ivars = self.ivars();
        if self.hasMarkedText() || ivars.suggest.borrow().is_some() {
            return;
        }
        let point = self.convertPoint_fromView(event.locationInWindow(), None);
        let Some(place) = self.place_at(point) else {
            *ivars.hovered.borrow_mut() = None;
            return hover_help::point(self, None);
        };
        let mut hovered = ivars.hovered.borrow_mut();
        if !hovered
            .as_ref()
            .is_some_and(|(range, _)| range.contains(&place))
        {
            let span = ivars.parsed.borrow().hover_span(place, self.text());
            *hovered = Some((span.range, span.text));
        }
        let said = hovered.as_ref().and_then(|(_, said)| said.clone());
        drop(hovered);
        hover_help::point(self, said.as_deref());
    }

    /// Shows the interface's state, and its text where the view is to take
    /// it.
    pub fn style(&self, props: &TextEditor) {
        let ivars = self.ivars();
        ivars.lang.set(props.lang);
        match ivars.revision.update(props) {
            TextUpdate::Load => {
                // Another document: its text as it is, with a history of its
                // own. `setString:` is no change of the user's and reports
                // nothing.
                self.hide_completions();
                self.setString(&NSString::from_str(&props.text));
                self.setSelectedRange(NSRange::new(0, 0));
                *ivars.parsed.borrow_mut() = ParsedCode::empty(UNIT);
                self.analyze(props.text.clone(), None);
                if let Some(undo) = self.undoManager() {
                    undo.removeAllActions();
                }
                scroll::to_start(self);
            }
            TextUpdate::Replace => {
                // The interface's text for the same document (formatted,
                // reverted, read again): what differs from the view's own text
                // becomes one change, which undo takes back and the view
                // reports like any other.
                self.hide_completions();
                let text = self.string().to_string();
                if let Some(edit) = code::replacement(&text, &props.text, UNIT) {
                    self.setEditable(true);
                    self.breakUndoCoalescing();
                    self.apply(&edit);
                    self.breakUndoCoalescing();
                }
            }
            TextUpdate::Keep => {}
        }
        self.setEditable(props.enabled);
    }
}

/// What a key's command moves the selection by; none for a command that is
/// no step of the caret.
fn step_of(command: Sel) -> Option<Step> {
    /// The commands of `NSResponder.h` that step towards the text's end,
    /// each with its form that modifies the selection.
    const FORWARD: [&str; 5] = [
        "moveRight",
        "moveForward",
        "moveWordRight",
        "moveWordForward",
        "moveParagraphForward",
    ];
    let name = command.name().to_str().ok()?;
    if !(name.starts_with("move") || name.starts_with("page")) {
        return None;
    }
    let forward = FORWARD.iter().any(|command| {
        name.strip_prefix(command)
            .is_some_and(|rest| !rest.starts_with(char::is_lowercase))
    });
    Some(if forward { Step::Forward } else { Step::Back })
}

pub fn text_editor(
    mtm: MainThreadMarker,
    props: &TextEditor,
    post: fn(UiEvent),
    id: NodeId,
) -> (Retained<NSScrollView>, Retained<CodeTextView>) {
    let scroll = Retained::into_super(EditorScroll::new(mtm));
    scroll.setBorderType(NSBorderType::NoBorder);
    scroll.setHasVerticalScroller(true);
    scroll.setHasHorizontalScroller(true);
    scroll.setAutohidesScrollers(true);
    let font = style::font(TextStyle::Mono);
    let view = CodeTextView::alloc(mtm).set_ivars(Ivars {
        post,
        id,
        parsed: RefCell::new(ParsedCode::empty(UNIT)),
        selection_before_composition: Cell::default(),
        painted: RefCell::new(Painted::default()),
        folding: RefCell::new(Folding::default()),
        hidden: HiddenText::new(),
        moving: Cell::new(None),
        revision: EditorRevision::default(),
        lang: Cell::new(props.lang),
        suggest: RefCell::new(None),
        panel: RefCell::new(None),
        scheduled: Cell::new(false),
        offer: Cell::new(false),
        applying: Cell::new(false),
        hovered: RefCell::new(None),
        ruler: RefCell::new(Weak::default()),
        cell: font.maximumAdvancement().width,
    });
    let content = scroll.contentSize();
    let frame = NSRect::new(NSPoint::new(0.0, 0.0), content);
    let view: Retained<CodeTextView> = unsafe { msg_send![super(view), initWithFrame: frame] };
    // TextKit 1 from the start, with what its layout hides.
    if let (Some(layout), Some(storage)) = unsafe { (view.layoutManager(), view.textStorage()) } {
        view.ivars().hidden.attach(&layout, &storage);
    }
    // Unwrapped: the view grows both ways and its container has no width
    // to wrap at.
    view.setMinSize(NSSize::new(0.0, content.height));
    view.setMaxSize(NSSize::new(UNLIMITED, UNLIMITED));
    view.setVerticallyResizable(true);
    view.setHorizontallyResizable(true);
    view.setAutoresizingMask(
        NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewHeightSizable,
    );
    if let Some(container) = unsafe { view.textContainer() } {
        // Tracking off first: a container that tracks its view takes the
        // view's width back.
        container.setWidthTracksTextView(false);
        container.setHeightTracksTextView(false);
        container.setSize(NSSize::new(UNLIMITED, UNLIMITED));
    }
    view.setRichText(false);
    view.setImportsGraphics(false);
    view.setUsesFontPanel(false);
    view.setAllowsUndo(true);
    view.setUsesFindBar(true);
    view.setIncrementalSearchingEnabled(true);
    // YAML is written as typed: no smart quotes, dashes, replacements,
    // corrections, links, completions, predictions, math or Writing Tools.
    super::text::configure_plain_text_view(&view);
    view.setFont(Some(&font));
    view.setTextContainerInset(INSET);
    view.setClipsToBounds(true);
    // The pointer's moves over the text, for what it rests on.
    let moves = unsafe {
        NSTrackingArea::initWithRect_options_owner_userInfo(
            NSTrackingArea::alloc(),
            NSRect::ZERO,
            NSTrackingAreaOptions::MouseMoved
                | NSTrackingAreaOptions::ActiveInKeyWindow
                | NSTrackingAreaOptions::InVisibleRect,
            Some(&view),
            None,
        )
    };
    view.addTrackingArea(&moves);
    scroll.setDocumentView(Some(&view));

    let ruler = LineRuler::new(mtm, &scroll, &view);
    scroll.setVerticalRulerView(Some(&ruler));
    scroll.setHasVerticalRuler(true);
    scroll.setRulersVisible(true);
    *view.ivars().ruler.borrow_mut() = Weak::new(&ruler);

    unsafe {
        NSNotificationCenter::defaultCenter().addObserver_selector_name_object(
            &view,
            sel!(egrioDismissCompletion:),
            Some(NSWindowDidResignKeyNotification),
            None,
        );
        let clip = scroll.contentView();
        clip.setPostsBoundsChangedNotifications(true);
        NSNotificationCenter::defaultCenter().addObserver_selector_name_object(
            &view,
            sel!(egrioEditorScrolled:),
            Some(NSViewBoundsDidChangeNotification),
            Some(clip.as_ref()),
        );
    }
    view.style(props);
    (scroll, view)
}
