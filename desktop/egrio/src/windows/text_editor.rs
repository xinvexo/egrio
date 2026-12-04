//! The profile's native code view. RichEdit owns input, selection and
//! scrolling; egrio_ui::code owns the language and editing semantics.
//!
//! Content and selection callbacks settle together on the UI queue, outside
//! TextChanging (where XAML tree changes are forbidden). An IME composition
//! settles only after it ends. The document's text is read only after
//! TextChanging said its content changed: a moved caret and scrolling read
//! no text. Only text that shows receives character colors, once
//! (`code::Painted`): scrolling colors the lines it brings into view and
//! an edit the stretch whose colors it changed, before their decorations
//! are drawn. RichEdit's formatting undo is disabled; History records text
//! changes.
//!
//! The view reports every change of its text, whoever made it, and takes
//! the interface's text only for another document and when the interface
//! says it put one in (`TextEditor::replaced`): rendering never writes back
//! a text the view has typed past.

mod folding;

use std::cell::{Cell, RefCell};
use std::ops::Range;
use std::rc::Rc;
use std::sync::Arc;

use windows_core::{EventRevoker, Interface, Result};

use egrio_ui::backend::Event;
use egrio_ui::code::{
    self, FoldAction, Folding, Hidden, Highlight, History, Painted, ParsedCode, Step, Suggest, Unit,
};
use egrio_ui::editor::{EditorRevision, TextUpdate};
use egrio_ui::node::TextEditor;
use egrio_ui::text::{Lang, Text};

use super::bindings::{
    ColumnDefinition, DependencyObject, DispatcherQueueTimer, ElementTheme, FocusState,
    FrameworkElement, Grid, IControl, IScrollViewer, IUIElement, MapVirtualKeyW, Point,
    PointerRoutedEventArgs, Rect, RichEditBox, RoutedEvent, ScrollBarVisibility, ScrollViewer,
    SolidColorBrush, TextWrapping, UIElement, VirtualKey, VisualTreeHelper, MAPVK_VK_TO_CHAR,
};
use super::code_completion::CompletionPanel;
use super::code_gutter::{Gutter, View};
use super::code_hover::Help;
use super::code_menu::Action;
use super::rich_edit::Document;
use super::routed_pointer::Listener;
use super::surface::check;
use super::xaml::{self, Element};

const UNIT: Unit = Unit::Utf16;
const FONT: f64 = 13.0;
const INSET: (f64, f64) = (2.0, 8.0);

pub struct CodeEditor(Rc<Editor>);

struct Editor {
    root: Grid,
    field: RichEditBox,
    document: Document,
    gutter: Gutter,
    scroll: RefCell<Option<IScrollViewer>>,
    /// The document's text as last read from it or written to it, with its
    /// precomputed highlight, schema model and UTF-16 offset checkpoints.
    parsed: RefCell<ParsedCode>,
    folding: RefCell<Folding>,
    hidden: RefCell<Hidden>,
    motion: Cell<Option<Step>>,
    /// The text that has the highlight's colors in the document.
    painted: RefCell<Painted>,
    history: RefCell<History>,
    /// The selection as last read, which a step of history starts from.
    selection: RefCell<Range<usize>>,
    revision: EditorRevision,
    lang: Cell<Lang>,
    enabled: Cell<bool>,
    focused: Cell<bool>,
    /// The view itself is changing the document, its text or its colors:
    /// the document's events are not the user's.
    muted: Cell<bool>,
    /// The user changed the document's text since it was last read.
    edited: Cell<bool>,
    composing: Cell<bool>,
    scheduled: Cell<bool>,
    /// The change read next is the user's typing, which joins the typing
    /// before it and offers completion. A cut, a paste, a deleted word and
    /// an input method's text are steps of their own.
    typing: Cell<bool>,
    /// What was last typed or accepted offers completion once it settles.
    offer: Cell<bool>,
    suggest: RefCell<Option<Suggest>>,
    panel: CompletionPanel,
    help: Help,
    hover_timer: DispatcherQueueTimer,
    /// Last pointer position in the text box, stationary while the text scrolls.
    pointer: Cell<Option<Point>>,
    scrolling: Cell<bool>,
    /// The view a fold left with the caret out of it (`Editor::pin`).
    pinned: RefCell<Option<Pin>>,
    hovered: RefCell<Option<Hovered>>,
    node_event: Box<dyn Fn(Event)>,
    events: RefCell<Vec<EventRevoker>>,
    pointer_events: RefCell<Vec<Listener>>,
}

/// Where a fold left the view, and the selection it left out of it.
struct Pin {
    offset: (f64, f64),
    selection: Range<usize>,
}

/// The text under the pointer that means one thing.
struct Hovered {
    range: Range<usize>,
    /// What it means, where the schema says.
    help: Option<String>,
    /// Where the character under the pointer lies in the editor.
    anchor: Rect,
}

/// Resets a reentrancy flag even when a native call fails.
struct Guard<'a>(&'a Cell<bool>, bool);
impl<'a> Guard<'a> {
    fn set(flag: &'a Cell<bool>) -> Self {
        Self(flag, flag.replace(true))
    }
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.0.set(self.1);
    }
}

impl CodeEditor {
    pub fn new(props: &TextEditor, node_event: impl Fn(Event) + 'static) -> Result<Self> {
        let editor = Rc::new(Editor::build(props, Box::new(node_event))?);
        editor.listen()?;
        editor.style(props)?;
        Ok(Self(editor))
    }

    pub fn element(&self) -> Result<FrameworkElement> {
        xaml::as_element(&self.0.root)
    }

    pub fn style(&self, props: &TextEditor) -> Result<()> {
        self.0.style(props)
    }
}

impl Editor {
    /// The text box beside its line numbers, over its guides and under its
    /// popups, with no text yet.
    fn build(props: &TextEditor, node_event: Box<dyn Fn(Event)>) -> Result<Self> {
        // The box draws no surface and no frame of its own, in any state:
        // the text lies on the surface the editor is put on. Its template
        // paints the pointer's and the focus's states from theme resources,
        // which the box's own resources replace ("XAML styles", lightweight
        // styling; the keys are in `RichEditBox_themeresources.xaml`).
        let field = xaml::chromeless_rich_edit(
            FONT,
            &format!("{},{}", INSET.0, INSET.1),
            TextWrapping::NoWrap,
            &[],
        )?;
        ScrollViewer::SetHorizontalScrollBarVisibility(&field, ScrollBarVisibility::Auto)?;
        ScrollViewer::SetVerticalScrollBarVisibility(&field, ScrollBarVisibility::Auto)?;
        let document = Document::of(&field)?;
        let gutter = Gutter::new(FONT)?;
        let root = Grid::new()?;
        for width in [xaml::auto(), xaml::star()] {
            let column = ColumnDefinition::new()?;
            column.SetWidth(width)?;
            root.ColumnDefinitions()?.Append(&column)?;
        }
        // The guides lie under the box, which draws its caret by inverting
        // what is under it (`editor.rs`): a guide over the box would cover
        // the caret wherever a line starts at the guide's column.
        let text = Grid::new()?;
        Grid::SetColumn(&text, 1)?;
        text.panel()
            .Children()?
            .Append(&gutter.guides()?.cast::<UIElement>()?)?;
        text.panel()
            .Children()?
            .Append(&field.cast::<UIElement>()?)?;
        text.panel().Children()?.Append(&gutter.overlay()?)?;
        root.panel()
            .Children()?
            .Append(&gutter.column()?.cast::<UIElement>()?)?;
        root.panel()
            .Children()?
            .Append(&text.cast::<UIElement>()?)?;
        let help = Help::new(&text)?;
        let panel = CompletionPanel::new(&text)?;
        let hover_timer = super::QUEUE.get().expect("the UI queue").CreateTimer()?;
        hover_timer.SetIsRepeating(false)?;
        hover_timer.SetInterval(windows_time::TimeSpan {
            duration: 5_000_000,
        })?;
        Ok(Self {
            root,
            field,
            document,
            gutter,
            scroll: RefCell::new(None),
            parsed: RefCell::new(ParsedCode::empty(UNIT)),
            folding: RefCell::new(Folding::default()),
            hidden: RefCell::new(Hidden::default()),
            motion: Cell::new(None),
            painted: RefCell::new(Painted::default()),
            history: RefCell::new(History::default()),
            selection: RefCell::new(0..0),
            revision: EditorRevision::default(),
            lang: Cell::new(props.lang),
            enabled: Cell::new(props.enabled),
            focused: Cell::new(false),
            muted: Cell::new(false),
            edited: Cell::new(false),
            composing: Cell::new(false),
            scheduled: Cell::new(false),
            typing: Cell::new(true),
            offer: Cell::new(false),
            suggest: RefCell::new(None),
            panel,
            help,
            hover_timer,
            pointer: Cell::new(None),
            scrolling: Cell::new(false),
            pinned: RefCell::new(None),
            hovered: RefCell::new(None),
            node_event,
            events: RefCell::new(Vec::new()),
            pointer_events: RefCell::new(Vec::new()),
        })
    }

    /// Follows the text box. Every handler holds a weak reference:
    /// destroying the component revokes its events and closes its popups
    /// without retaining the view.
    fn listen(self: &Rc<Self>) -> Result<()> {
        let editor = self;
        macro_rules! listen {
            ($source:expr, $event:ident, |$this:ident, $args:ident| $body:block) => {{
                let weak = Rc::downgrade(editor);
                let event = $source.$event(move |_, $args| {
                    if let Some($this) = weak.upgrade() {
                        $body
                    }
                })?;
                editor.events.borrow_mut().push(event);
            }};
        }
        listen!(editor.field, TextChanging, |this, args| {
            if !this.muted.get()
                && args
                    .ok()
                    .and_then(|args| args.IsContentChanging())
                    .unwrap_or(false)
            {
                this.edited.set(true);
                this.schedule();
            }
        });
        listen!(editor.field, SelectionChanged, |this, _args| {
            if !this.muted.get() {
                this.schedule();
            }
        });
        listen!(editor.field, TextCompositionStarted, |this, _args| {
            check(this.sync(), "settle input before composition");
            this.history.borrow_mut().seal();
            this.composing.set(true);
            this.schedule();
        });
        listen!(editor.field, TextCompositionEnded, |this, _args| {
            this.composing.set(false);
            this.typing.set(false);
            this.schedule();
        });
        listen!(editor.field, Paste, |this, args| {
            if let Ok(args) = args.ok() {
                let _ = args.SetHandled(true);
            }
            let weak = Rc::downgrade(&this);
            super::later(move || {
                if let Some(this) = weak.upgrade() {
                    check(this.command(Action::Paste), "paste plain text");
                }
            });
        });
        listen!(editor.field.ui(), PreviewKeyDown, |this, args| {
            let Ok(args) = args.ok() else { return };
            let Ok(key) = args.Key() else { return };
            this.unpin();
            let (control, shift, alt) = (
                xaml::held(VirtualKey::Control),
                xaml::held(VirtualKey::Shift),
                xaml::held(VirtualKey::Menu),
            );
            match this.key(key, control, shift, alt) {
                Ok(true) => check(args.SetHandled(true), "handle the editor's key"),
                Ok(false) => {}
                Err(error) => log::warn!("the editor's key: {error}"),
            }
        });
        listen!(editor.field.ui(), GotFocus, |this, _args| {
            this.focused.set(true);
        });
        // A press on something in the window that takes no focus, its title
        // bar or the line numbers, gives the focus to the scroll viewer the
        // window puts around its content (`ScrollViewer::OnPointerReleased`
        // in WinUI's source). The keyboard stays with the text, and the
        // press closes what a press on the text closes.
        listen!(editor.field.ui(), LosingFocus, |this, args| {
            let Ok(args) = args.ok() else { return };
            let around = args.FocusState() == Ok(FocusState::Pointer)
                && args
                    .NewFocusedElement()
                    .is_ok_and(|taker| this.within(&taker));
            if around {
                check(
                    args.TryCancel().map(|_| ()),
                    "keep the keyboard with the text",
                );
                this.dismiss();
            }
        });
        // Another control or another window has the keyboard.
        listen!(editor.field.ui(), LostFocus, |this, _args| {
            this.focused.set(false);
            this.history.borrow_mut().seal();
            this.dismiss();
        });
        editor.observe(UIElement::PointerPressedEvent()?, |this, _| {
            this.motion.set(Some(Step::Point));
            this.unpin();
            this.dismiss();
        })?;
        let weak = Rc::downgrade(editor);
        let column = editor.gutter.column()?.cast::<IUIElement>()?;
        let press = Listener::new(&column, UIElement::PointerPressedEvent()?, move |args| {
            if let Some(editor) = weak.upgrade() {
                check(editor.gutter_press(args), "fold the clicked line");
            }
        })?;
        editor.pointer_events.borrow_mut().push(press);
        let gutter = editor.gutter.column()?.cast::<IUIElement>()?;
        listen!(gutter, PointerEntered, |this, _args| {
            check(this.gutter.hover(true), "show fold arrows");
        });
        listen!(gutter, PointerExited, |this, _args| {
            check(this.gutter.hover(false), "hide expanded fold arrows");
        });
        let weak = Rc::downgrade(editor);
        let overlay = editor.gutter.overlay()?.cast::<IUIElement>()?;
        let press = Listener::new(&overlay, UIElement::PointerPressedEvent()?, move |args| {
            if let Some(editor) = weak.upgrade() {
                let clicked = || -> Result<()> {
                    let point = args.GetCurrentPoint(&editor.field)?.Position()?;
                    if let Some(line) = editor.gutter.marker_at(point) {
                        editor.fold(FoldAction::Unfold, Some(line))?;
                        editor.field.ui().Focus(FocusState::Programmatic)?;
                        args.SetHandled(true)?;
                    }
                    Ok(())
                };
                check(clicked(), "unfold the line at its end marker");
            }
        })?;
        editor.pointer_events.borrow_mut().push(press);
        editor.observe(UIElement::PointerWheelChangedEvent()?, |this, args| {
            this.dismiss();
            check(this.pointed(args), "track the pointer while scrolling");
        })?;
        editor.observe(UIElement::PointerExitedEvent()?, |this, _| {
            this.hide_hover()
        })?;
        editor.observe(UIElement::PointerMovedEvent()?, |this, args| {
            check(this.pointed(args), "read the text under the pointer");
        })?;
        listen!(editor.field.fe(), Loaded, |this, _args| {
            check(this.loaded(), "attach the editor's scrolling");
        });
        listen!(editor.field.fe(), SizeChanged, |this, _args| {
            this.dismiss();
            this.schedule();
        });
        listen!(editor.field.fe(), ActualThemeChanged, |this, _args| {
            this.painted.borrow_mut().clear();
            this.dismiss();
            this.schedule();
        });
        listen!(editor.hover_timer, Tick, |this, _args| {
            check(this.show_hover(), "show the field's meaning");
        });
        let weak = Rc::downgrade(editor);
        let chosen = editor.panel.on_choose(move |index| {
            if let Some(this) = weak.upgrade() {
                if let Some(list) = this.suggest.borrow_mut().as_mut() {
                    list.choose(index);
                }
                check(
                    this.accept_completion().map(|_| ()),
                    "accept the completion",
                );
            }
        })?;
        editor.events.borrow_mut().push(chosen);
        let can = Rc::downgrade(editor);
        let execute = Rc::downgrade(editor);
        let menu_events = super::code_menu::attach(
            &editor.field,
            move |action| can.upgrade().map_or(Ok(false), |editor| editor.can(action)),
            move |action| {
                execute
                    .upgrade()
                    .map_or(Ok(()), |editor| editor.command(action))
            },
        )?;
        editor.events.borrow_mut().extend(menu_events);
        Ok(())
    }

    /// Whether the text box is inside `container`.
    fn within(&self, container: &DependencyObject) -> bool {
        let mut parent = self
            .field
            .cast::<DependencyObject>()
            .and_then(|field| VisualTreeHelper::GetParent(&field));
        while let Ok(element) = parent {
            if element == *container {
                return true;
            }
            parent = VisualTreeHelper::GetParent(&element);
        }
        false
    }

    fn observe(
        self: &Rc<Self>,
        event: RoutedEvent,
        work: impl Fn(&Rc<Self>, &PointerRoutedEventArgs) + 'static,
    ) -> Result<()> {
        let weak = Rc::downgrade(self);
        let listener = Listener::new(&self.field.ui(), event, move |args| {
            if let Some(editor) = weak.upgrade() {
                work(&editor, args);
            }
        })?;
        self.pointer_events.borrow_mut().push(listener);
        Ok(())
    }

    /// Lets go of a pinned view (`Editor::pin`) before the user scrolls
    /// it. The wheel scrolls when it reaches the scroll viewer
    /// (`ScrollViewer::OnPointerWheelChanged` in WinUI's source) and a
    /// press scrolls in the scroll bar's own buttons, both before the box
    /// hears of them: the wheel is heard inside the scroll viewer, and a
    /// press by the pointer coming over a scroll bar.
    fn release(self: &Rc<Self>, scroll: &DependencyObject) -> Result<()> {
        let mut heard = vec![(
            VisualTreeHelper::GetChild(scroll, 0)?.cast::<IUIElement>()?,
            UIElement::PointerWheelChangedEvent()?,
        )];
        let mut bars = Vec::new();
        xaml::scroll_bars(scroll, &mut bars);
        for bar in bars {
            heard.push((bar, UIElement::PointerMovedEvent()?));
        }
        for (element, event) in heard {
            let weak = Rc::downgrade(self);
            let listener = Listener::new(&element, event, move |_| {
                if let Some(this) = weak.upgrade() {
                    this.unpin();
                }
            })?;
            self.pointer_events.borrow_mut().push(listener);
        }
        Ok(())
    }

    fn loaded(self: &Rc<Self>) -> Result<()> {
        if self.scroll.borrow().is_none() {
            if let Some(scroll) = xaml::scroll_viewer(&self.field) {
                let weak = Rc::downgrade(self);
                let changed = scroll.ViewChanged(move |_, args| {
                    if let Some(this) = weak.upgrade() {
                        check(
                            args.ok()
                                .and_then(|args| this.scrolled(args.IsIntermediate()?)),
                            "follow the text under the pointer",
                        );
                        this.schedule();
                    }
                })?;
                self.events.borrow_mut().push(changed);
                self.release(&scroll.cast()?)?;
                *self.scroll.borrow_mut() = Some(scroll);
                // The text is what its window is for: it has the keyboard
                // when the window opens.
                self.focused
                    .set(self.field.ui().Focus(FocusState::Programmatic)?);
            }
        }
        self.schedule();
        Ok(())
    }

    fn schedule(self: &Rc<Self>) {
        if !self.scheduled.replace(true) {
            let weak = Rc::downgrade(self);
            super::later(move || {
                if let Some(this) = weak.upgrade() {
                    this.scheduled.set(false);
                    check(this.settle(), "update the code view");
                }
            });
        }
    }

    fn settle(self: &Rc<Self>) -> Result<()> {
        if self.composing.get() {
            // The composition's text is read once it ends. Until then only
            // the numbers and the guides follow the scrolling.
            self.dismiss();
            return self.draw();
        }
        self.sync()?;
        self.draw()?;
        if self.offer.replace(false) || self.suggest.borrow().is_some() {
            let asked = self.suggest.borrow().as_ref().is_some_and(Suggest::asked);
            self.complete(asked)?;
        }
        Ok(())
    }

    /// Reads what the user did to the document since it was last read: its
    /// text when that changed, as a step of history, and the selection.
    fn sync(&self) -> Result<()> {
        if self.composing.get() {
            return Ok(());
        }
        let typing = self.typing.replace(true);
        let mut selection = self.document.selection()?;
        let motion = self.motion.take();
        let change = if self.edited.replace(false) {
            let text = self.document.text()?;
            code::replacement(self.parsed.borrow().text(), &text, UNIT).map(|edit| (edit, text))
        } else {
            None
        };
        if let Some((edit, text)) = change {
            self.history.borrow_mut().record(
                self.parsed.borrow().text(),
                &edit,
                self.selection.borrow().clone(),
                selection.clone(),
                typing,
                UNIT,
            );
            self.analyze(Arc::from(text.as_str()), Some(&edit))?;
            (self.node_event)(Event::Changed(text));
            // What the user typed on a line offers what may be written there.
            self.offer
                .set(typing && !edit.text.is_empty() && !edit.text.contains('\n'));
        } else if *self.selection.borrow() != selection {
            selection = self.visible_selection(selection, motion)?;
            self.history.borrow_mut().seal();
            // Moving the caret closes the list, rather than moving it to
            // an unrelated word. Selection changes from typing arrive above.
            self.hide_completions();
            self.hide_hover();
        }
        *self.selection.borrow_mut() = selection;
        Ok(())
    }

    /// Takes `text` as the document's: what `edit` made of the known text,
    /// or another document's. The colors an edit left in place stay.
    fn analyze(&self, text: Arc<str>, edit: Option<&code::Edit>) -> Result<()> {
        let parsed = ParsedCode::new(text, UNIT);
        let highlight = parsed.highlight();
        let had_folds = !self.hidden.borrow().is_empty();
        match edit {
            Some(edit) => {
                let old_parsed = self.parsed.borrow();
                let old = old_parsed.highlight();
                self.folding.borrow_mut().edit(old, edit, highlight);
                let inserted = edit.text.encode_utf16().count();
                self.hidden
                    .borrow_mut()
                    .replace(edit.start..edit.end, inserted);
                let changed = old.changed(highlight, edit.start..edit.start + inserted);
                self.painted
                    .borrow_mut()
                    .edit(edit.start..edit.end, inserted, changed);
            }
            None => {
                self.folding.borrow_mut().unfold_all();
                *self.hidden.borrow_mut() = Hidden::default();
                self.painted.borrow_mut().clear();
            }
        }
        *self.parsed.borrow_mut() = parsed;
        self.hide_hover();
        let inserted = edit
            .filter(|_| had_folds)
            .map(|edit| edit.start..edit.start + edit.text.encode_utf16().count());
        self.refold(inserted)
    }

    /// Makes an edit of the view's own in the document, whose text is the
    /// known one: the user's changes are read before.
    fn apply(self: &Rc<Self>, edit: &code::Edit, record: bool, report: bool) -> Result<()> {
        self.dismiss();
        self.unpin();
        let before = self.document.selection()?;
        {
            // Not as a batch of display updates: the caret would stay
            // where it was (`Document::batch`).
            let _guard = Guard::set(&self.muted);
            self.document.replace(edit.start..edit.end, &edit.text)?;
            self.document.select(edit.select.clone())?;
        }
        let text = self.document.text()?;
        if record {
            self.history.borrow_mut().record(
                self.parsed.borrow().text(),
                edit,
                before,
                edit.select.clone(),
                false,
                UNIT,
            );
        }
        self.analyze(Arc::from(text.as_str()), Some(edit))?;
        *self.selection.borrow_mut() = self.document.selection()?;
        if report {
            (self.node_event)(Event::Changed(text));
        }
        self.schedule();
        Ok(())
    }

    fn style(self: &Rc<Self>, props: &TextEditor) -> Result<()> {
        self.lang.set(props.lang);
        self.enabled.set(props.enabled);
        self.field.SetIsReadOnly(!props.enabled)?;
        match self.revision.update(props) {
            TextUpdate::Load => {
                // Another document: its text as it is, with a history of its
                // own, and nothing to report.
                self.dismiss();
                self.unpin();
                self.composing.set(false);
                {
                    let _guard = Guard::set(&self.muted);
                    self.document.set_text(&props.text)?;
                    self.document.select(0..0)?;
                }
                self.history.borrow_mut().clear();
                *self.selection.borrow_mut() = 0..0;
                self.analyze(props.text.clone(), None)?;
            }
            TextUpdate::Replace => {
                // The interface's text for the same document (formatted,
                // reverted, read again): what differs from the document's own
                // text, read now, becomes one step of history, reported like
                // any other change.
                self.sync()?;
                let edit = code::replacement(self.parsed.borrow().text(), &props.text, UNIT);
                if let Some(edit) = edit {
                    self.apply(&edit, true, true)?;
                }
            }
            TextUpdate::Keep => {}
        }
        if !props.enabled {
            self.dismiss();
        }
        self.schedule();
        Ok(())
    }

    /// The text viewport in the box and its offset into the document.
    fn view(&self) -> Result<Option<View>> {
        let scroll = self.scroll.borrow();
        let Some(scroll) = scroll.as_ref() else {
            return Ok(None);
        };
        let bounds = scroll
            .cast::<IUIElement>()?
            .TransformToVisual(&self.field.cast::<UIElement>()?)?
            .TransformBounds(Rect::default())?;
        Ok(Some(View {
            origin: (f64::from(bounds.x) + INSET.0, f64::from(bounds.y) + INSET.1),
            offset: (scroll.HorizontalOffset()?, scroll.VerticalOffset()?),
            size: (
                (scroll.ViewportWidth()? - 2.0 * INSET.0).max(0.0),
                (scroll.ViewportHeight()? - 2.0 * INSET.1).max(0.0),
            ),
        }))
    }

    /// Shows the text as its highlight has it: its colors, then the line
    /// numbers and the guides beside the lines that show.
    fn draw(&self) -> Result<()> {
        let Some(view) = self.view()? else {
            return Ok(());
        };
        let dark = self.field.fe().ActualTheme()? == ElementTheme::Dark;
        let parsed = self.parsed.borrow();
        let highlight = parsed.highlight();
        let (first, count) = view.lines();
        let folding = self.folding.borrow();
        let lines = folding.visible_lines(highlight.line_starts.len(), first..first + count);
        if !self.composing.get() {
            self.paint(&lines, highlight, dark)?;
        }
        let scale = self.field.ui().XamlRoot()?.RasterizationScale()?;
        self.gutter
            .show(&view, highlight, &folding, &lines, scale, dark)?;
        self.gutter
            .markers(&view, &lines, highlight, &folding, &self.document)
    }

    /// Colors contiguous runs of displayed source lines. A large folded section is skipped.
    fn paint(&self, lines: &[usize], highlight: &Highlight, dark: bool) -> Result<()> {
        let pieces = self
            .painted
            .borrow_mut()
            .show_lines(lines.iter().copied(), highlight);
        if pieces.is_empty() {
            return Ok(());
        }
        let _guard = Guard::set(&self.muted);
        let _batch = self.document.batch();
        let foreground = self
            .field
            .cast::<IControl>()?
            .Foreground()?
            .cast::<SolidColorBrush>()?
            .Color()?;
        let base = code::Rgb(foreground.r, foreground.g, foreground.b);
        for piece in pieces {
            self.document.color(piece.clone(), base)?;
            for span in highlight.spans_in(piece.clone()) {
                self.document.color(
                    span.start.max(piece.start)..span.end.min(piece.end),
                    code::color(span.class, dark),
                )?;
            }
        }
        Ok(())
    }

    fn can(&self, action: Action) -> Result<bool> {
        if self.composing.get() {
            return Ok(false);
        }
        let selected = !self.document.selection()?.is_empty();
        Ok(match action {
            Action::Undo => self.enabled.get() && self.history.borrow().can_undo(),
            Action::Redo => self.enabled.get() && self.history.borrow().can_redo(),
            Action::Copy => selected,
            Action::Cut => self.enabled.get() && !self.parsed.borrow().text().is_empty(),
            Action::Paste => self.enabled.get() && self.document.can_paste()?,
            Action::SelectAll => self.parsed.borrow().highlight().length > 0,
        })
    }

    fn command(self: &Rc<Self>, action: Action) -> Result<()> {
        self.sync()?;
        self.dismiss();
        self.history.borrow_mut().seal();
        if !self.can(action)? {
            return Ok(());
        }
        match action {
            Action::Undo | Action::Redo => {
                let edit = match action {
                    Action::Undo => self.history.borrow_mut().undo(UNIT),
                    _ => self.history.borrow_mut().redo(UNIT),
                };
                if let Some(edit) = edit {
                    self.apply(&edit, false, true)?;
                }
            }
            Action::Copy | Action::Cut => {
                let selected = self.document.selection()?;
                let range = {
                    let parsed = self.parsed.borrow();
                    let range = if selected.is_empty() && matches!(action, Action::Cut) {
                        parsed.cut_line(selected.start, &self.hidden.borrow())
                    } else {
                        selected
                    };
                    super::rich_edit::copy_text(parsed.slice(&range))?;
                    range
                };
                if matches!(action, Action::Cut) {
                    let edit = code::Edit {
                        start: range.start,
                        end: range.end,
                        text: String::new(),
                        select: range.start..range.start,
                    };
                    self.apply(&edit, true, true)?;
                }
            }
            Action::Paste => {
                let text = super::rich_edit::clipboard_text()?;
                let selection = self.document.selection()?;
                let caret = selection.start + text.encode_utf16().count();
                let edit = code::Edit {
                    start: selection.start,
                    end: selection.end,
                    text,
                    select: caret..caret,
                };
                self.apply(&edit, true, true)?;
            }
            Action::SelectAll => {
                self.document
                    .select(0..self.parsed.borrow().highlight().length)?;
            }
        }
        self.focused
            .set(self.field.ui().Focus(FocusState::Programmatic)?);
        self.schedule();
        Ok(())
    }

    fn key(
        self: &Rc<Self>,
        key: VirtualKey,
        control: bool,
        shift: bool,
        alt: bool,
    ) -> Result<bool> {
        if self.composing.get() {
            return Ok(false);
        }
        if control && alt && matches!(key, VirtualKey::Left | VirtualKey::Right) {
            let action = match (key, shift) {
                (VirtualKey::Left, false) => FoldAction::Fold,
                (VirtualKey::Left, true) => FoldAction::FoldAll,
                (_, false) => FoldAction::Unfold,
                (_, true) => FoldAction::UnfoldAll,
            };
            self.fold(action, None)?;
            return Ok(true);
        }
        if alt {
            // The menu's keys, and the characters AltGr writes.
            self.dismiss();
            return Ok(false);
        }
        let action = match (key, control, shift) {
            (VirtualKey::Z, true, true) | (VirtualKey::Y, true, _) => Some(Action::Redo),
            (VirtualKey::Z, true, false) => Some(Action::Undo),
            (VirtualKey::C | VirtualKey::Insert, true, _) => Some(Action::Copy),
            (VirtualKey::X, true, _) | (VirtualKey::Delete, false, true) => Some(Action::Cut),
            (VirtualKey::V, true, _) | (VirtualKey::Insert, false, true) => Some(Action::Paste),
            (VirtualKey::A, true, _) => Some(Action::SelectAll),
            _ => None,
        };
        if let Some(action) = action {
            self.command(action)?;
            return Ok(true);
        }
        self.sync()?;
        if !self.enabled.get() {
            return Ok(false);
        }
        self.motion.set(match key {
            VirtualKey::Right => Some(Step::Forward),
            VirtualKey::Left
            | VirtualKey::Home
            | VirtualKey::End
            | VirtualKey::PageUp
            | VirtualKey::PageDown
            | VirtualKey::Up
            | VirtualKey::Down => Some(Step::Back),
            _ => None,
        });
        if control {
            // The key that writes a slash on the user's keyboard layout.
            let slash = unsafe { MapVirtualKeyW(key.0 as u32, MAPVK_VK_TO_CHAR as u32) } & 0xffff
                == u32::from(b'/');
            if slash {
                let selection = self.document.selection()?;
                let edit = code::toggle_comment(self.parsed.borrow().text(), selection, UNIT);
                if let Some(edit) = edit {
                    self.apply(&edit, true, true)?;
                }
                return Ok(true);
            }
            if key == VirtualKey::Space {
                self.complete(true)?;
                return Ok(true);
            }
            // The text box's own: the caret by words, a deleted word.
            if [VirtualKey::Back, VirtualKey::Delete].contains(&key) {
                self.history.borrow_mut().seal();
                self.typing.set(false);
            }
            self.dismiss();
            return Ok(false);
        }
        match key {
            VirtualKey::F5 => {
                self.complete(true)?;
                Ok(true)
            }
            VirtualKey::Escape => {
                if self.suggest.borrow().is_some() {
                    self.dismiss();
                } else {
                    self.complete(true)?;
                }
                Ok(true)
            }
            VirtualKey::Up | VirtualKey::Down if self.suggest.borrow().is_some() => {
                self.suggest
                    .borrow_mut()
                    .as_mut()
                    .unwrap()
                    .step(if key == VirtualKey::Up { -1 } else { 1 });
                self.show_completions()?;
                Ok(true)
            }
            VirtualKey::Enter | VirtualKey::Tab => {
                if !shift && self.accept_completion()? {
                    return Ok(true);
                }
                let selection = self.document.selection()?;
                let edit = {
                    let parsed = self.parsed.borrow();
                    let text = parsed.text();
                    match key {
                        VirtualKey::Enter => Some(code::newline(text, selection, UNIT)),
                        _ if shift => code::outdent(text, selection, UNIT),
                        _ => code::indent(text, selection, UNIT),
                    }
                };
                if let Some(edit) = edit {
                    self.apply(&edit, true, true)?;
                }
                Ok(true)
            }
            VirtualKey::Left
            | VirtualKey::Right
            | VirtualKey::Home
            | VirtualKey::End
            | VirtualKey::PageUp
            | VirtualKey::PageDown
            | VirtualKey::Up
            | VirtualKey::Down => {
                self.history.borrow_mut().seal();
                self.dismiss();
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    fn complete(self: &Rc<Self>, asked: bool) -> Result<()> {
        if self.composing.get() || !self.focused.get() || !self.enabled.get() {
            self.hide_completions();
            return Ok(());
        }
        let selection = self.document.selection()?;
        if !selection.is_empty() {
            self.hide_completions();
            return Ok(());
        }
        let Some(found) = self.parsed.borrow().complete(selection.start, asked) else {
            self.hide_completions();
            return Ok(());
        };
        {
            let mut held = self.suggest.borrow_mut();
            match held.as_mut() {
                Some(list) => list.update(found),
                None => *held = Some(Suggest::new(found, asked)),
            }
        }
        self.show_completions()
    }

    fn show_completions(self: &Rc<Self>) -> Result<()> {
        self.hide_hover();
        let Some(view) = self.view()? else {
            return Ok(());
        };
        let suggest = self.suggest.borrow();
        let Some(list) = suggest.as_ref() else {
            return Ok(());
        };
        let anchor = view.field_rect(self.document.rect(list.start()..list.start())?);
        self.panel.show(&self.field, list, anchor)
    }

    /// Closes the list, and offers none for what was typed before.
    fn hide_completions(&self) {
        self.offer.set(false);
        self.suggest.borrow_mut().take();
        self.panel.hide();
    }

    fn accept_completion(self: &Rc<Self>) -> Result<bool> {
        let accept = self
            .suggest
            .borrow()
            .as_ref()
            .and_then(|list| list.accept_parsed(&self.parsed.borrow()));
        self.hide_completions();
        let Some(accept) = accept else {
            return Ok(false);
        };
        self.apply(&accept.edit, true, true)?;
        // A key written: its values are offered once the edit settles.
        self.offer.set(accept.more);
        Ok(true)
    }

    fn clear_hover(&self) {
        let _ = self.hover_timer.Stop();
        self.hovered.borrow_mut().take();
        self.help.hide();
    }

    fn hide_hover(&self) {
        self.pointer.set(None);
        self.clear_hover();
    }

    fn dismiss(&self) {
        self.hide_completions();
        self.hide_hover();
    }

    fn pointed(&self, args: &PointerRoutedEventArgs) -> Result<()> {
        let point = args.GetCurrentPoint(&self.field)?;
        if point.IsInContact()? {
            self.hide_hover();
            return Ok(());
        }
        self.hover(point.Position()?)
    }

    fn scrolled(&self, intermediate: bool) -> Result<()> {
        self.repin(intermediate)?;
        self.scrolling.set(intermediate);
        self.clear_hover();
        if !intermediate {
            if let Some(point) = self.pointer.get() {
                self.hover(point)?;
            }
        }
        Ok(())
    }

    fn hover(&self, point: Point) -> Result<()> {
        self.pointer.set(Some(point));
        if self.scrolling.get()
            || self.composing.get()
            || self.suggest.borrow().is_some()
            || !self.focused.get()
        {
            return Ok(());
        }
        let Some(view) = self.view()? else {
            return Ok(());
        };
        let Some((place, rect)) = self.document.character_at(view.document_point(point))? else {
            self.clear_hover();
            return Ok(());
        };
        if self
            .hovered
            .borrow()
            .as_ref()
            .is_some_and(|hovered| hovered.range.contains(&place))
        {
            return Ok(());
        }
        self.clear_hover();
        let span = self
            .parsed
            .borrow()
            .hover_span(place, Text(self.lang.get()));
        if span.text.is_some() {
            self.hover_timer.Start()?;
        }
        *self.hovered.borrow_mut() = Some(Hovered {
            range: span.range,
            help: span.text,
            anchor: view.field_rect(rect),
        });
        Ok(())
    }

    /// The pointer rested on text that means something.
    fn show_hover(&self) -> Result<()> {
        let hovered = self.hovered.borrow();
        let Some(Hovered {
            help: Some(help),
            anchor,
            ..
        }) = hovered.as_ref()
        else {
            return Ok(());
        };
        self.help.show(&self.field, help, *anchor)
    }
}

impl Drop for Editor {
    fn drop(&mut self) {
        self.dismiss();
    }
}

#[cfg(feature = "test-control")]
impl CodeEditor {
    pub fn text(&self) -> Result<String> {
        self.0.document.text()
    }

    pub fn edit_text(&self, append: bool, text: &str) -> Result<()> {
        let this = &self.0;
        this.sync()?;
        this.focused
            .set(this.field.ui().Focus(FocusState::Programmatic)?);
        let text = egrio_ui::editor::lines(text.to_owned());
        let end = this.parsed.borrow().highlight().length;
        let start = if append { end } else { 0 };
        let caret = start + text.encode_utf16().count();
        this.apply(
            &code::Edit {
                start,
                end,
                text,
                select: caret..caret,
            },
            true,
            true,
        )
    }

    pub fn select(&self, range: Range<usize>) -> Result<()> {
        self.0.document.select(range)?;
        self.0
            .focused
            .set(self.0.field.ui().Focus(FocusState::Programmatic)?);
        self.0.sync()
    }

    pub fn key(&self, key: VirtualKey, control: bool, shift: bool, alt: bool) -> Result<bool> {
        self.0.key(key, control, shift, alt)
    }

    pub fn details(&self) -> Result<String> {
        let this = &self.0;
        let suggest = this.suggest.borrow();
        Ok(format!(
            "selection={:?} focused={} composing={} popup={} suggestions={:?} view={:?} hover={:?} hover_open={} painted={:?} hidden={:?}",
            this.document.selection()?,
            this.focused.get(),
            this.composing.get(),
            this.panel.is_open(),
            suggest.as_ref().map(|list| (
                list.chosen(),
                list.items()
                    .iter()
                    .map(|item| &item.label)
                    .collect::<Vec<_>>()
            )),
            this.view()?,
            this.hovered
                .borrow()
                .as_ref()
                .map(|hovered| (hovered.range.clone(), hovered.help.clone())),
            this.help.is_open()?,
            this.painted.borrow(),
            this.hidden.borrow().stretches(),
        ))
    }

    pub fn point(&self, place: usize) -> Result<String> {
        let rect = self.0.document.rect(place..place)?;
        Ok(format!(
            "{} {} {} {}",
            rect.x, rect.y, rect.width, rect.height
        ))
    }

    pub fn hover_text(&self, place: usize) -> Result<()> {
        let view = self.0.view()?.expect("the loaded editor");
        let rect = view.field_rect(self.0.document.rect(place..place + 1)?);
        self.0.hover(Point {
            x: rect.x + rect.width / 2.0,
            y: rect.y + rect.height / 2.0,
        })
    }

    pub fn scroll_to(&self, x: f64, y: f64) -> Result<()> {
        if let Some(scroll) = self.0.scroll.borrow().as_ref() {
            self.0.unpin();
            scroll.ChangeViewWithOptionalAnimation(Some(x), Some(y), None, true)?;
        }
        Ok(())
    }
}
