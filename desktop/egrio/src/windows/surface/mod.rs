//! Realizes component trees as WinUI elements and applies the reconciler's
//! patches to them. A surface (the page, the drawer, a dialog, the editor's
//! content) owns the elements of one tree; every realized node keeps its
//! element, its children's ids and the event registrations its controls need.
//!
//! Container track relayouts and yielding-text width measurements are queued
//! across a tree build or patch slice and flushed once per affected container
//! at the end of the batch (`layout.rs`). Changes the interface makes to a
//! control (a new selection, a switch set back) are applied quietly so they do
//! not echo back as events.

mod controls;
mod details;
mod layout;

use std::cell::Cell;
use std::collections::HashMap;
use std::rc::Rc;

use windows_core::{EventRevoker, IInspectable, Interface, Result};

use egrio_ui::backend::{Event, UiEvent};
use egrio_ui::node::{Attrs, Axis, ButtonKey, CrossAlign, Kind, Segmented, Select, Switch, Text};
use egrio_ui::reconcile::{Mounted, NodeId, Patch};

#[cfg(feature = "test-control")]
use crate::windows::bindings::TextBox;
use crate::windows::bindings::{
    AutomationProperties, Border, ComboBox, FontIcon, FrameworkElement, Grid, IButtonBase,
    ISelector, ProgressRing, ScrollViewer, SelectorBar, StackPanel, TextBlock, ToggleSwitch,
    ToolTipService,
};
use crate::windows::chart::ChartView;
use crate::windows::log_view::LogView;
use crate::windows::table::TableHost;
use crate::windows::tiles::TilesHost;
use crate::windows::xaml::{self, Element};

pub use controls::{
    badge_view, label, style_badge, style_text, style_text_input, ButtonParts, TextInput,
};
pub use layout::natural_width;

use controls::{
    apply_text, button_view, container, flag_view, group_view, search_box, segmented_bar,
    selected_index, setting_row_view, style_button, style_card, style_flag, style_group,
    style_segmented, style_select, style_setting_row, style_switch, style_symbol,
    sync_segmented_items, text_input, FlagParts, SWITCH_TEXT_GAP,
};
use details::{fill_facts, fill_fields, fill_placeholder, FactsParts, FieldsParts};
use layout::DirtyLayout;

pub type Post = fn(UiEvent);

pub(super) struct Native {
    pub(super) element: FrameworkElement,
    pub(super) parent: Option<NodeId>,
    pub(super) children: Vec<NodeId>,
    pub(super) attrs: Attrs,
    part: Part,
    /// Whether it gives way along its parent's axis: one line of text is
    /// cut with an ellipsis instead of pushing what follows it out of the
    /// line (see [`Surface::relayout`]).
    pub(super) yields: bool,
    _events: Vec<EventRevoker>,
}

/// How a container lays out its children.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Layout {
    Stack,
    /// Two panes: the first `leading` wide, the second takes the rest.
    Split(f64),
    /// A setting group's rows, a line between each two.
    Rows,
}

enum Part {
    Container {
        grid: Grid,
        axis: Axis,
        align: CrossAlign,
        layout: Layout,
        decor: Decor,
    },
    /// Shows its one child: a scroll view or a popover's panel.
    Single(SingleHost),
    Leaf,
    Text {
        block: TextBlock,
        shown: Text,
        /// Whether `Attrs::tooltip` owns the tooltip so trimmed-text expansion
        /// leaves it alone.
        explicit_tooltip: Rc<Cell<bool>>,
    },
    Badge {
        surface: Border,
        label: TextBlock,
    },
    Symbol(FontIcon),
    Flag(FlagParts),
    Button(ButtonParts),
    Segmented {
        bar: SelectorBar,
        props: Segmented,
        quiet: Rc<Cell<bool>>,
    },
    Switch {
        toggle: ToggleSwitch,
        props: Switch,
        quiet: Rc<Cell<bool>>,
    },
    Select {
        combo: ComboBox,
        props: Select,
        quiet: Rc<Cell<bool>>,
    },
    TextInput(TextInput),
    /// The profile editor's text view.
    Editor(crate::windows::text_editor::CodeEditor),
    /// The facts' labels, updated in place while their shape stays.
    Facts(FactsParts),
    /// The fields' labels, updated in place while their shape stays.
    Fields(FieldsParts),
    /// Rebuilt whole on each update: placeholders.
    Composite {
        /// The placeholder's button registration, which a rebuild replaces.
        events: Vec<EventRevoker>,
    },
    Table(TableHost),
    Log(LogView),
    Tiles(TilesHost),
    Chart(ChartView),
}

pub(super) enum SingleHost {
    Scroll(ScrollViewer),
    Popover(crate::windows::popover::PopoverParts),
}

/// What a container shows besides its children.
pub(super) enum Decor {
    None,
    Group {
        title: TextBlock,
        note: TextBlock,
    },
    /// A setting row's name and explanation, and the line above it, which
    /// its group hides on the first row.
    Row {
        label: TextBlock,
        description: TextBlock,
        surface: Border,
    },
}

pub struct Surface {
    host: Border,
    root: Option<NodeId>,
    pub(super) nodes: HashMap<NodeId, Native>,
    post: Post,
}

/// What the test control channel sees of a realized node: the control it
/// is, with what driving it needs. The channel acts on these the way a
/// click or a key reaches them, so it drives the same controls a user does
/// (see [`crate::windows::test_control`]).
#[cfg(feature = "test-control")]
pub enum Control<'a> {
    Button {
        id: NodeId,
        /// Its label, or the tooltip that names an icon-only button.
        name: Option<&'a str>,
        enabled: bool,
    },
    Switch(&'a ToggleSwitch, &'a Switch),
    Select(&'a ComboBox, &'a Select),
    Segmented(&'a SelectorBar, &'a Segmented),
    /// A one-line field.
    Text(&'a TextBox),
    Editor(&'a crate::windows::text_editor::CodeEditor),
    Scroll(&'a ScrollViewer),
    Table(&'a TableHost),
    Log(&'a LogView),
    Tiles(&'a TilesHost),
    Label(&'a TextBlock),
    /// A part that names what it holds: a setting group, a setting row.
    Named(&'static str, &'a TextBlock),
    /// A part the interface rebuilds whole -- facts, fields, a placeholder
    /// and the button it offers. What it shows is in elements of its own,
    /// which the channel reads from the visual tree, and a press on its
    /// button is a press on the part.
    Composite {
        id: NodeId,
        element: &'a FrameworkElement,
    },
    Other(&'static str),
}

#[cfg(feature = "test-control")]
impl Surface {
    /// Every realized node in view order, with its depth and the control it
    /// is.
    pub fn controls(&self) -> Vec<(usize, Control<'_>)> {
        let mut found = Vec::new();
        if let Some(root) = self.root {
            self.walk(root, 0, &mut found);
        }
        found
    }

    fn walk<'a>(&'a self, id: NodeId, depth: usize, found: &mut Vec<(usize, Control<'a>)>) {
        let Some(native) = self.nodes.get(&id) else {
            return;
        };
        let control = match &native.part {
            Part::Button(parts) => Control::Button {
                id,
                name: parts.title.as_deref().or(native.attrs.tooltip.as_deref()),
                enabled: parts.enabled.get(),
            },
            Part::Switch { toggle, props, .. } => Control::Switch(toggle, props),
            Part::Select { combo, props, .. } => Control::Select(combo, props),
            Part::Segmented { bar, props, .. } => Control::Segmented(bar, props),
            Part::TextInput(input) => Control::Text(&input.field),
            Part::Editor(editor) => Control::Editor(editor),
            Part::Single(SingleHost::Scroll(scroll)) => Control::Scroll(scroll),
            Part::Table(table) => Control::Table(table),
            Part::Log(log) => Control::Log(log),
            Part::Tiles(tiles) => Control::Tiles(tiles),
            Part::Text { block, .. } => Control::Label(block),
            Part::Container { decor, .. } => match decor {
                Decor::Group { title, .. } => Control::Named("Group", title),
                Decor::Row { label, .. } => Control::Named("Row", label),
                Decor::None => Control::Other("Container"),
            },
            Part::Single(SingleHost::Popover(_)) => Control::Other("Popover"),
            Part::Badge { .. } => Control::Other("Badge"),
            Part::Symbol(_) => Control::Other("Symbol"),
            Part::Flag(_) => Control::Other("Flag"),
            Part::Composite { .. } | Part::Facts(_) | Part::Fields(_) => Control::Composite {
                id,
                element: &native.element,
            },
            Part::Chart(_) => Control::Other("Chart"),
            Part::Leaf => Control::Other("Leaf"),
        };
        found.push((depth, control));
        for child in &native.children {
            self.walk(*child, depth + 1, found);
        }
    }

    /// Where the surface's root is, for a snapshot of it.
    pub fn host(&self) -> &Border {
        &self.host
    }
}

/// Shows what a cut text says in full, and takes the tooltip back when it
/// fits again. A tooltip the interface gave the text is left alone: only
/// the text's own is managed here.
pub(super) fn tell_trimmed_text(block: &TextBlock, explicit_tooltip: bool) -> Result<()> {
    if explicit_tooltip {
        return Ok(());
    }
    if block.IsTextTrimmed()? {
        let text = block.Text()?;
        ToolTipService::SetToolTip(block, &xaml::boxed(&text)?)?;
    } else {
        ToolTipService::SetToolTip(block, None::<&IInspectable>)?;
    }
    Ok(())
}

/// Whether a node gives way along its parent's axis: one line of text,
/// which is cut with an ellipsis. Everything else keeps the width it asks
/// for.
fn yields(kind: &Kind) -> bool {
    matches!(kind, Kind::Text(text) if !text.wraps)
}

/// Logs a failed WinUI call; the interface goes on with what it has.
pub fn check(result: Result<()>, what: &str) {
    if let Err(error) = result {
        log::warn!("WinUI {what}: {error}");
    }
}

/// Runs a change the interface makes, so the control's events stay silent.
pub(super) fn quietly(quiet: &Cell<bool>, change: impl FnOnce() -> Result<()>) -> Result<()> {
    let previous = quiet.replace(true);
    let result = change();
    quiet.set(previous);
    result
}

fn apply_attrs(native: &mut Native, attrs: &Attrs) -> Result<()> {
    if native.attrs.width != attrs.width {
        native.element.SetWidth(attrs.width.unwrap_or(f64::NAN))?;
    }
    if native.attrs.height != attrs.height {
        native.element.SetHeight(attrs.height.unwrap_or(f64::NAN))?;
    }
    if native.attrs.tooltip != attrs.tooltip {
        if let Part::Text {
            explicit_tooltip, ..
        } = &native.part
        {
            explicit_tooltip.set(attrs.tooltip.is_some());
        }
        match &attrs.tooltip {
            Some(tooltip) => ToolTipService::SetToolTip(&native.element, &xaml::boxed(tooltip)?)?,
            None => {
                ToolTipService::SetToolTip(&native.element, None::<&IInspectable>)?;
                if let Part::Text { block, .. } = &native.part {
                    tell_trimmed_text(block, false)?;
                }
            }
        }
    }
    native.attrs = attrs.clone();
    Ok(())
}

/// Content that is not a string gives a button no name of its own
/// ("Basic accessibility information": accessible name).
fn name_button(native: &Native) -> Result<()> {
    let Part::Button(parts) = &native.part else {
        return Ok(());
    };
    let name = parts.title.as_deref().or(native.attrs.tooltip.as_deref());
    AutomationProperties::SetName(&parts.button, name.unwrap_or(""))
}

impl Surface {
    /// A surface whose root fills `host`.
    pub fn new(host: Border, post: Post) -> Self {
        Self {
            host,
            root: None,
            nodes: HashMap::new(),
            post,
        }
    }

    /// Realizes `root` as the whole content, replacing what was there.
    pub fn set_root(&mut self, root: &Mounted) {
        if let Some(old) = self.root.take() {
            self.remove(old);
        }
        let mut dirty = DirtyLayout::default();
        match self.build_into(root, &mut dirty) {
            Ok(element) => check(self.host.SetChild(&element), "set the root"),
            Err(error) => log::warn!("WinUI build the root: {error}"),
        }
        self.root = Some(root.id);
        self.flush_layout(dirty);
    }

    pub fn apply(&mut self, patches: &[Patch]) {
        let mut dirty = DirtyLayout::default();
        for patch in patches {
            let result = match patch {
                Patch::Update { id, attrs, kind } => {
                    self.update(*id, attrs.as_ref(), kind.as_ref(), &mut dirty)
                }
                Patch::Insert {
                    parent,
                    index,
                    node,
                } => self
                    .build_into(node, &mut dirty)
                    .and_then(|_| self.insert_child(*parent, *index, node.id, &mut dirty)),
                Patch::Remove { parent, id } => {
                    let detached = self.detach_child(*parent, *id, &mut dirty);
                    self.remove(*id);
                    detached
                }
                Patch::Move { parent, id, index } => self
                    .detach_child(*parent, *id, &mut dirty)
                    .and_then(|()| self.insert_child(*parent, *index, *id, &mut dirty)),
                Patch::Replace { old, node } => self.replace(*old, node, &mut dirty),
            };
            check(result, "apply a patch");
        }
        self.flush_layout(dirty);
    }

    /// Shows each switch, segmented control and pop-up its interface value
    /// again: after the user moved one, the interface may have refused
    /// the change.
    pub fn settle(&self) {
        for native in self.nodes.values() {
            let result = match &native.part {
                Part::Segmented { bar, props, quiet } => {
                    quietly(quiet, || style_segmented(bar, props))
                }
                Part::Switch {
                    toggle,
                    props,
                    quiet,
                } => quietly(quiet, || style_switch(toggle, props)),
                Part::Select {
                    combo,
                    props,
                    quiet,
                } => quietly(quiet, || style_select(combo, props)),
                _ => Ok(()),
            };
            check(result, "settle a control");
        }
    }

    /// The button a key presses, such as a dialog's cancel button for Esc.
    pub fn button_with_key(&self, key: ButtonKey) -> Option<NodeId> {
        self.nodes
            .iter()
            .find_map(|(id, native)| match &native.part {
                Part::Button(parts) if parts.key == Some(key) && parts.enabled.get() => Some(*id),
                _ => None,
            })
    }

    fn build_into(
        &mut self,
        mounted: &Mounted,
        dirty: &mut DirtyLayout,
    ) -> Result<FrameworkElement> {
        let (element, part, events) = self.realize(mounted.id, &mounted.kind)?;
        let mut native = Native {
            element: element.clone(),
            parent: None,
            children: Vec::new(),
            attrs: Attrs::default(),
            part,
            yields: yields(&mounted.kind),
            _events: events,
        };
        apply_attrs(&mut native, &mounted.attrs)?;
        name_button(&native)?;
        self.nodes.insert(mounted.id, native);
        for (index, child) in mounted.children.iter().enumerate() {
            self.build_into(child, dirty)?;
            self.insert_child(mounted.id, index, child.id, dirty)?;
        }
        Ok(element)
    }

    fn realize(
        &self,
        id: NodeId,
        kind: &Kind,
    ) -> Result<(FrameworkElement, Part, Vec<EventRevoker>)> {
        let post = self.post;
        let node_event = move |event: Event| post(UiEvent::Node { id, event });
        fn leaf<T: Interface>(
            element: &T,
            part: Part,
        ) -> Result<(FrameworkElement, Part, Vec<EventRevoker>)> {
            Ok((xaml::as_element(element)?, part, Vec::new()))
        }
        Ok(match kind {
            Kind::Stack(stack) => {
                let grid = Grid::new()?;
                grid.SetRowSpacing(if stack.axis == Axis::Vertical {
                    stack.spacing
                } else {
                    0.0
                })?;
                grid.SetColumnSpacing(if stack.axis == Axis::Horizontal {
                    stack.spacing
                } else {
                    0.0
                })?;
                grid.SetPadding(xaml::thickness(
                    stack.padding.horizontal,
                    stack.padding.vertical,
                ))?;
                let part = container(&grid, stack.axis, stack.align, Layout::Stack, Decor::None);
                leaf(&grid, part)?
            }
            Kind::Card(card) => {
                let surface = Border::new()?;
                let inner = Grid::new()?;
                inner.SetRowSpacing(card.spacing)?;
                inner.SetPadding(xaml::uniform(card.padding))?;
                surface.SetChild(&inner)?;
                style_card(&surface)?;
                let part = container(
                    &inner,
                    Axis::Vertical,
                    CrossAlign::Fill,
                    Layout::Stack,
                    Decor::None,
                );
                leaf(&surface, part)?
            }
            Kind::Split(split) => {
                let grid = Grid::new()?;
                grid.SetColumnSpacing(12.0)?;
                let part = container(
                    &grid,
                    Axis::Horizontal,
                    CrossAlign::Fill,
                    Layout::Split(split.leading),
                    Decor::None,
                );
                leaf(&grid, part)?
            }
            Kind::Spacer => leaf(&Border::new()?, Part::Leaf)?,
            Kind::Separator => {
                let line = Border::new()?;
                line.fe().SetStyle(&xaml::style(
                    "Border",
                    None,
                    &[("Background", xaml::theme("DividerStrokeColorDefaultBrush"))],
                )?)?;
                line.fe().SetHeight(1.0)?;
                leaf(&line, Part::Leaf)?
            }
            Kind::Text(text) => {
                let block = TextBlock::new()?;
                let explicit_tooltip = Rc::new(Cell::new(false));
                style_text(&block, text)?;
                // Text cut to fit tells the rest in a tooltip, as a label
                // too narrow for its text does on macOS.
                let explicit = explicit_tooltip.clone();
                let trimmed = block.IsTextTrimmedChanged(move |block, _| {
                    if let Ok(block) = block.ok() {
                        check(
                            tell_trimmed_text(block, explicit.get()),
                            "a cut text's tooltip",
                        );
                    }
                })?;
                (
                    xaml::as_element(&block)?,
                    Part::Text {
                        block,
                        shown: text.clone(),
                        explicit_tooltip,
                    },
                    vec![trimmed],
                )
            }
            Kind::Badge(badge) => {
                let (surface, label) = badge_view(badge)?;
                leaf(&surface.clone(), Part::Badge { surface, label })?
            }
            Kind::Symbol(symbol) => {
                let icon = FontIcon::new()?;
                style_symbol(&icon, symbol)?;
                leaf(&icon, Part::Symbol(icon.clone()))?
            }
            Kind::Flag(flag) => {
                let parts = flag_view(flag)?;
                leaf(&parts.root.clone(), Part::Flag(parts))?
            }
            Kind::Button(button) => {
                let parts = button_view(button)?;
                let click = parts
                    .button
                    .cast::<IButtonBase>()?
                    .Click(move |_, _| node_event(Event::Press))?;
                if let Some(key) = button.key {
                    crate::windows::keys::accelerator(&parts.button, key)?;
                }
                (
                    xaml::as_element(&parts.button)?,
                    Part::Button(parts),
                    vec![click],
                )
            }
            Kind::Segmented(segmented) => {
                let bar = segmented_bar(&segmented.options)?;
                let quiet = Rc::new(Cell::new(false));
                quietly(&quiet, || style_segmented(&bar, segmented))?;
                let changed = {
                    let quiet = quiet.clone();
                    bar.SelectionChanged(move |sender, _| {
                        if quiet.get() {
                            return;
                        }
                        if let Some(index) = sender
                            .ok()
                            .ok()
                            .and_then(|bar| selected_index(bar).ok().flatten())
                        {
                            node_event(Event::Select(index));
                        }
                    })?
                };
                let part = Part::Segmented {
                    bar: bar.clone(),
                    props: segmented.clone(),
                    quiet,
                };
                (xaml::as_element(&bar)?, part, vec![changed])
            }
            Kind::Switch(switch) => {
                let toggle = ToggleSwitch::new()?;
                toggle.SetOnContent(None::<&IInspectable>)?;
                toggle.SetOffContent(None::<&IInspectable>)?;
                let framework = xaml::framework(&toggle)?;
                framework.SetMinWidth(0.0)?;
                // The switch's place in a line ends where the switch does,
                // not after the gap its template keeps for the text.
                framework.SetMargin(crate::windows::bindings::Thickness {
                    left: 0.0,
                    top: 0.0,
                    right: -SWITCH_TEXT_GAP,
                    bottom: 0.0,
                })?;
                let quiet = Rc::new(Cell::new(false));
                quietly(&quiet, || style_switch(&toggle, switch))?;
                let toggled = {
                    let quiet = quiet.clone();
                    let control = toggle.clone();
                    toggle.Toggled(move |_, _| {
                        if !quiet.get() {
                            if let Ok(on) = control.IsOn() {
                                node_event(Event::Toggle(on));
                            }
                        }
                    })?
                };
                let part = Part::Switch {
                    toggle: toggle.clone(),
                    props: switch.clone(),
                    quiet,
                };
                (xaml::as_element(&toggle)?, part, vec![toggled])
            }
            Kind::Select(select) => {
                let combo = ComboBox::new()?;
                let quiet = Rc::new(Cell::new(false));
                quietly(&quiet, || style_select(&combo, select))?;
                let changed = {
                    let quiet = quiet.clone();
                    let control = combo.clone();
                    combo.cast::<ISelector>()?.SelectionChanged(move |_, _| {
                        if quiet.get() {
                            return;
                        }
                        let index = control
                            .cast::<ISelector>()
                            .and_then(|selector| selector.SelectedIndex());
                        if let Ok(index) = index {
                            if index >= 0 {
                                node_event(Event::Select(index as usize));
                            }
                        }
                    })?
                };
                let part = Part::Select {
                    combo: combo.clone(),
                    props: select.clone(),
                    quiet,
                };
                (xaml::as_element(&combo)?, part, vec![changed])
            }
            Kind::TextField(props) | Kind::SearchField(props) => {
                let search = matches!(kind, Kind::SearchField(_));
                let (input, events) = text_input(props, search, node_event)?;
                let element = if search {
                    xaml::as_element(&search_box(&input.field)?)?
                } else {
                    xaml::as_element(&input.field)?
                };
                (element, Part::TextInput(input), events)
            }
            Kind::TextEditor(props) => {
                let editor = crate::windows::text_editor::CodeEditor::new(props, node_event)?;
                (editor.element()?, Part::Editor(editor), Vec::new())
            }
            Kind::Group(group) => {
                let (element, rows, decor) = group_view(group)?;
                let part = container(&rows, Axis::Vertical, CrossAlign::Fill, Layout::Rows, decor);
                (xaml::as_element(&element)?, part, Vec::new())
            }
            Kind::SettingRow(row) => {
                let (surface, controls, decor) = setting_row_view(row)?;
                let part = container(
                    &controls,
                    Axis::Horizontal,
                    CrossAlign::Center,
                    Layout::Stack,
                    decor,
                );
                (xaml::as_element(&surface)?, part, Vec::new())
            }
            Kind::Facts(facts) => {
                let panel = StackPanel::new()?;
                let items = fill_facts(&panel, facts)?;
                leaf(&panel.clone(), Part::Facts(FactsParts { panel, items }))?
            }
            Kind::Fields(fields) => {
                let grid = Grid::new()?;
                let items = fill_fields(&grid, fields)?;
                leaf(
                    &grid.clone(),
                    Part::Fields(FieldsParts {
                        grid,
                        columns: fields.columns.max(1),
                        items,
                    }),
                )?
            }
            Kind::Placeholder(placeholder) => {
                // A host the stack may stretch, the placeholder centered in it.
                let host = Border::new()?;
                let panel = StackPanel::new()?;
                host.SetChild(&panel)?;
                let events = fill_placeholder(&panel, placeholder, node_event)?;
                leaf(&host, Part::Composite { events })?
            }
            Kind::Table(table) => {
                let host = TableHost::new(id, table, post)?;
                (host.element(), Part::Table(host), Vec::new())
            }
            Kind::Log(log) => {
                let view = LogView::new(log)?;
                (view.element()?, Part::Log(view), Vec::new())
            }
            Kind::Tiles(tiles) => {
                let host = TilesHost::new(id, tiles, post)?;
                (host.element(), Part::Tiles(host), Vec::new())
            }
            Kind::Chart(chart) => {
                let view = ChartView::new(chart.clone())?;
                (view.element(), Part::Chart(view), Vec::new())
            }
            Kind::Spinner => {
                let ring = ProgressRing::new()?;
                ring.SetIsActive(true)?;
                let element = xaml::framework(&ring)?;
                element.SetWidth(16.0)?;
                element.SetHeight(16.0)?;
                leaf(&ring, Part::Leaf)?
            }
            Kind::Scroll => {
                let scroll = xaml::vertical_scroll()?;
                leaf(&scroll, Part::Single(SingleHost::Scroll(scroll.clone())))?
            }
            Kind::Popover(props) => {
                let parts = crate::windows::popover::PopoverParts::new(props)?;
                let element = xaml::as_element(&parts.button)?;
                (
                    element,
                    Part::Single(SingleHost::Popover(parts)),
                    Vec::new(),
                )
            }
        })
    }

    fn update(
        &mut self,
        id: NodeId,
        attrs: Option<&Attrs>,
        kind: Option<&Kind>,
        dirty: &mut DirtyLayout,
    ) -> Result<()> {
        let post = self.post;
        let Some(native) = self.nodes.get_mut(&id) else {
            return Ok(());
        };
        let attrs_changed = attrs.is_some_and(|attrs| native.attrs != *attrs);
        if let Some(attrs) = attrs {
            apply_attrs(native, attrs)?;
        }
        let mut yields_changed = false;
        let mut text_width_changed = false;
        // A change to how a container lays its children out, which only it
        // knows: a split pane's leading width.
        let mut relayout = false;
        if let Some(kind) = kind {
            let next_yields = yields(kind);
            yields_changed = native.yields != next_yields;
            native.yields = next_yields;
            match (&mut native.part, kind) {
                (Part::Container { grid, .. }, Kind::Stack(props)) => {
                    grid.SetRowSpacing(if props.axis == Axis::Vertical {
                        props.spacing
                    } else {
                        0.0
                    })?;
                    grid.SetColumnSpacing(if props.axis == Axis::Horizontal {
                        props.spacing
                    } else {
                        0.0
                    })?;
                    grid.SetPadding(xaml::thickness(
                        props.padding.horizontal,
                        props.padding.vertical,
                    ))?;
                }
                (Part::Container { grid, .. }, Kind::Card(card)) => {
                    grid.SetRowSpacing(card.spacing)?;
                    grid.SetPadding(xaml::uniform(card.padding))?;
                }
                (
                    Part::Container {
                        decor: Decor::Group { title, note },
                        ..
                    },
                    Kind::Group(group),
                ) => style_group(title, note, group)?,
                (
                    Part::Container {
                        decor:
                            Decor::Row {
                                label, description, ..
                            },
                        ..
                    },
                    Kind::SettingRow(row),
                ) => style_setting_row(label, description, row)?,
                (
                    Part::Container {
                        layout: layout @ Layout::Split(_),
                        ..
                    },
                    Kind::Split(split),
                ) => {
                    if *layout != Layout::Split(split.leading) {
                        *layout = Layout::Split(split.leading);
                        relayout = true;
                    }
                }
                (
                    Part::Text {
                        block,
                        shown,
                        explicit_tooltip,
                    },
                    Kind::Text(text),
                ) => {
                    text_width_changed = shown.text != text.text
                        || shown.style != text.style
                        || shown.wraps != text.wraps;
                    apply_text(block, Some(shown), text)?;
                    *shown = text.clone();
                    tell_trimmed_text(block, explicit_tooltip.get())?;
                }
                (Part::Badge { surface, label }, Kind::Badge(badge)) => {
                    style_badge(surface, label, badge)?
                }
                (Part::Symbol(icon), Kind::Symbol(symbol)) => style_symbol(icon, symbol)?,
                (Part::Flag(parts), Kind::Flag(flag)) => style_flag(parts, flag)?,
                (Part::Button(parts), Kind::Button(button)) => {
                    style_button(parts, button)?;
                    if parts.key != button.key {
                        parts.button.ui().KeyboardAccelerators()?.Clear()?;
                        if let Some(key) = button.key {
                            crate::windows::keys::accelerator(&parts.button, key)?;
                        }
                    }
                    parts.key = button.key;
                    parts.title = button.label.clone();
                }
                (Part::Segmented { bar, props, quiet }, Kind::Segmented(new)) => {
                    if props.options != new.options {
                        quietly(quiet, || sync_segmented_items(bar, &new.options))?;
                    }
                    quietly(quiet, || style_segmented(bar, new))?;
                    *props = new.clone();
                }
                (
                    Part::Switch {
                        toggle,
                        props,
                        quiet,
                    },
                    Kind::Switch(new),
                ) => {
                    quietly(quiet, || style_switch(toggle, new))?;
                    *props = new.clone();
                }
                (
                    Part::Select {
                        combo,
                        props,
                        quiet,
                    },
                    Kind::Select(new),
                ) => {
                    quietly(quiet, || style_select(combo, new))?;
                    *props = new.clone();
                }
                (Part::TextInput(input), Kind::TextField(props) | Kind::SearchField(props)) => {
                    style_text_input(input, &props.value, &props.placeholder, props.enabled)?
                }
                (Part::Editor(editor), Kind::TextEditor(props)) => editor.style(props)?,
                (Part::Facts(parts), Kind::Facts(facts)) => parts.show(facts)?,
                (Part::Fields(parts), Kind::Fields(fields)) => parts.show(fields)?,
                (Part::Composite { events }, Kind::Placeholder(placeholder)) => {
                    let node_event = move |event: Event| post(UiEvent::Node { id, event });
                    let host: Border = native.element.cast()?;
                    *events = fill_placeholder(&host.Child()?.cast()?, placeholder, node_event)?;
                }
                (Part::Table(host), Kind::Table(table)) => host.update(table)?,
                (Part::Log(view), Kind::Log(log)) => view.show(log)?,
                (Part::Tiles(host), Kind::Tiles(tiles)) => host.update(tiles)?,
                (Part::Chart(view), Kind::Chart(chart)) => view.set_chart(chart.clone())?,
                (Part::Single(SingleHost::Popover(parts)), Kind::Popover(props)) => {
                    parts.update(props)?
                }
                _ => {}
            }
        }
        name_button(native)?;
        let parent = native.parent;
        let gives_way_width = text_width_changed && native.yields && !native.attrs.grow;
        if relayout {
            dirty.mark_container(id);
        }
        // A child that starts or stops growing/yielding changes its parent's
        // tracks; a yielding text whose content changed only updates its own
        // column cap inside a horizontal stack.
        if let Some(parent) = parent {
            if attrs_changed || yields_changed {
                dirty.mark_container(parent);
            } else if gives_way_width {
                dirty.mark_yielding(parent, id);
            }
        }
        Ok(())
    }

    fn parent_of(&self, id: NodeId) -> Option<NodeId> {
        self.nodes.get(&id).and_then(|native| native.parent)
    }

    fn replace(&mut self, old: NodeId, node: &Mounted, dirty: &mut DirtyLayout) -> Result<()> {
        match self.parent_of(old) {
            Some(parent) => {
                let index = self.nodes[&parent]
                    .children
                    .iter()
                    .position(|child| *child == old)
                    .unwrap_or(0);
                self.detach_child(parent, old, dirty)?;
                self.remove(old);
                self.build_into(node, dirty)?;
                self.insert_child(parent, index, node.id, dirty)
            }
            None => {
                // The root changed component: realize the new root in its place.
                if let Some(old_root) = self.root.take() {
                    self.remove(old_root);
                }
                let element = self.build_into(node, dirty)?;
                self.host.SetChild(&element)?;
                self.root = Some(node.id);
                Ok(())
            }
        }
    }

    /// Forgets a node and everything under it.
    fn remove(&mut self, id: NodeId) {
        if let Some(native) = self.nodes.remove(&id) {
            for child in native.children {
                self.remove(child);
            }
        }
    }
}
