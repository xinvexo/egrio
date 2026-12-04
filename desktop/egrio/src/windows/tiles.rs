//! The tile grid as a `GridView` whose wrapping panel lays tiles in rows: as
//! many to a row as fit at their least width, stretched to share the row.
//! The grid view builds containers only for the tiles it shows and fills a
//! container when it comes into view, like the table; a changed tile on
//! screen takes its new content in place. A tile is drawn like a card and
//! acts as a button when it is pressable. The selected tile has the accent
//! edge, and a check mark after its title where the grid checks its
//! selection. A tile with the grid's buttons ends its second line in them,
//! subtle buttons that take their own clicks and report their own presses
//! instead of the tile's; the last shows the tile's value in place of its
//! symbol. Tiles that
//! can move are dragged into another order by the grid view itself
//! (`items.rs`), all but the leading ones the grid fixes: no drag starts on
//! those, and a tile dropped before them goes after them.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::{Rc, Weak};

use windows_core::{EventRevoker, IInspectable, IUnknown, Interface, Result};

use egrio_ui::backend::{Event, UiEvent};
use egrio_ui::node::{
    Badge, Icon, KeyedChanges, TextStyle, Tile, TileButton, TileValue, Tiles, Tone,
};
use egrio_ui::reconcile::NodeId;

use super::bindings::{
    AutomationProperties, Border, Button, ColumnDefinition, DependencyObject, FontIcon,
    FrameworkElement, Grid, GridView, HorizontalAlignment, IButtonBase, IContentControl, IControl,
    IItemContainerMapping, IItemsControl, IItemsWrapGrid, IListViewBase, IPanel,
    ListViewItemPresenter, ListViewSelectionMode, Orientation, ProgressRing, RowDefinition,
    StackPanel, TextBlock, Thickness, ToolTipService, UIElement, VerticalAlignment, Visibility,
    VisualTreeHelper,
};
use super::items;
use super::surface::{check, label, Post};
use super::xaml::{self, Element};

/// Space between tiles, across and down.
const SPACING: f64 = 10.0;
/// Space inside a tile's edges.
const INSET: f64 = 14.0;
/// The edge of a tile, and of the selected one.
const EDGE: f64 = 1.0;
const SELECTED_EDGE: f64 = 2.0;
/// A tile's corners, and those of the outline its item draws around it.
const RADIUS: f64 = 8.0;
/// Space around a tile button's content, which its highlight covers.
const BUTTON_PADDING: f64 = 4.0;
/// The width a scroll viewer keeps for its vertical scroll bar.
const SCROLL_BAR: f64 = 16.0;

fn identity(object: &impl Interface) -> Result<usize> {
    Ok(object.cast::<IUnknown>()?.as_raw() as usize)
}

struct State {
    id: NodeId,
    post: Post,
    tiles: RefCell<Tiles>,
    /// Realized `GridViewItem` template roots keyed by canonical `IUnknown`
    /// identity, updated in place across virtualized recycling and latency updates.
    parts: RefCell<HashMap<usize, Rc<TileParts>>>,
}

impl State {
    fn send(&self, event: Event) {
        (self.post)(UiEvent::Node { id: self.id, event });
    }

    /// Whether one of these tiles is among the leading ones that keep their
    /// places.
    fn keeps_place(&self, dragged: &[String]) -> bool {
        let tiles = self.tiles.borrow();
        let mut leading = tiles.tiles.iter().take(tiles.fixed);
        leading.any(|tile| dragged.contains(&tile.key))
    }

    /// Tiles the grid view put in another order itself: the interface is
    /// told the move, and its order is the one shown from then on, so the
    /// same order from the interface changes nothing on screen (and a
    /// refused move puts the tiles back). A tile dropped before those that
    /// keep their places goes after them, which the view is then given.
    fn tiles_moved(&self, grid: &GridView, dragged: &[String], after: &[String]) -> Result<()> {
        let mut tiles = self.tiles.borrow_mut();
        let before: Vec<String> = tiles.tiles.iter().map(|tile| tile.key.clone()).collect();
        let Some(mut moved) = items::moved(&before, after, dragged) else {
            return Ok(());
        };
        moved.to = moved.to.max(tiles.fixed);
        let order = moved.reorder(&before);
        tiles.tiles = Rc::new(items::in_order(&tiles.tiles, |tile| &tile.key, &order));
        // The view fills its containers from the tiles.
        drop(tiles);
        if order != after {
            items::set(grid, &order)?;
        }
        if order != before {
            self.send(Event::Moved(moved));
        }
        Ok(())
    }

    fn fill_container(
        self: &Rc<Self>,
        container: &DependencyObject,
        root: &Grid,
        tile: &Tile,
        grid: &Tiles,
    ) -> Result<()> {
        let key = identity(root)?;
        let empty = root.cast::<IPanel>()?.Children()?.Size()? == 0;
        let known = self.parts.borrow().get(&key).cloned();
        let parts = match known {
            Some(parts) if !empty => parts,
            _ => {
                let parts = TileParts::new(root)?;
                self.parts.borrow_mut().insert(key, parts.clone());
                parts
            }
        };
        if parts.pressable.replace(Some(tile.pressable)) != Some(tile.pressable) {
            style_pointer(container, tile.pressable)?;
        }
        parts.show(tile, grid, &Rc::downgrade(self))
    }
}

pub struct TilesHost {
    root: Grid,
    grid: GridView,
    empty: TextBlock,
    state: Rc<State>,
    _events: Vec<EventRevoker>,
}

#[cfg(feature = "test-control")]
/// What the test control channel drives a tile grid by: its tiles as
/// shown, a press on one of them and a drag's drop.
impl TilesHost {
    /// Each tile as it reads: its title, what it holds and its value, with
    /// a check on the one in use.
    pub(super) fn shown(&self) -> Vec<String> {
        self.state
            .tiles
            .borrow()
            .tiles
            .iter()
            .map(|tile| {
                let mut text = tile.title.clone();
                if let Some(detail) = &tile.detail {
                    text.push_str(&format!(" · {detail}"));
                }
                if let egrio_ui::node::TileValue::Text { text: value, .. } = &tile.value {
                    text.push_str(&format!(" · {value}"));
                }
                if tile.selected {
                    text.push_str(" ✓");
                }
                if !tile.pressable {
                    text.push_str(" (not pressable)");
                }
                text
            })
            .collect()
    }

    pub(super) fn tiles(&self) -> Vec<String> {
        self.state
            .tiles
            .borrow()
            .tiles
            .iter()
            .map(|tile| tile.key.clone())
            .collect()
    }

    pub(super) fn press(&self, key: String) {
        self.state.send(Event::TilePressed(key));
    }

    pub(super) fn moves(&self) -> bool {
        self.state.tiles.borrow().on_move.is_some()
    }

    /// Drops the `from`th tile before the `to`th, as a drag that ends there
    /// does; none starts on a tile that keeps its place.
    pub(super) fn drop_item(&self, from: usize, to: usize) -> std::result::Result<(), String> {
        let key = self
            .tiles()
            .get(from)
            .cloned()
            .ok_or_else(|| format!("no tile {from}"))?;
        if self.state.keeps_place(&[key]) {
            return Err("the tile keeps its place".into());
        }
        items::drop_item(&self.grid, from, to)
            .and_then(|(dragged, after)| self.state.tiles_moved(&self.grid, &dragged, &after))
            .map_err(|error| error.message())
    }
}

impl TilesHost {
    pub fn new(id: NodeId, props: &Tiles, post: Post) -> Result<Self> {
        let state = Rc::new(State {
            id,
            post,
            tiles: RefCell::new(props.clone()),
            parts: RefCell::new(HashMap::new()),
        });
        let root = Grid::new()?;
        // Under the pointer a grid view's item outlines itself, with the
        // corners its template takes from `GridViewItemCornerRadius`, 4
        // where a tile's are wider; the grid's own resources replace the
        // theme's ("XAML styles", lightweight styling; the template is
        // `DefaultGridViewItemStyle` in `generic.xaml`).
        let grid: GridView = xaml::load(
            "GridView",
            "",
            &format!(
                "<GridView.Resources>\
                 <CornerRadius x:Key='GridViewItemCornerRadius'>{RADIUS}</CornerRadius>\
                 </GridView.Resources>"
            ),
        )?;
        let items = grid.cast::<IItemsControl>()?;
        items.SetItemTemplate(&xaml::empty_template("Grid")?)?;
        items.SetItemsPanel(&xaml::load::<super::bindings::ItemsPanelTemplate>(
            "ItemsPanelTemplate",
            "",
            "<ItemsWrapGrid Orientation='Horizontal'/>",
        )?)?;
        items.SetItemContainerStyle(&xaml::style(
            "GridViewItem",
            Some("DefaultGridViewItemStyle"),
            &[
                ("Margin", format!("0,0,{SPACING},{SPACING}")),
                ("HorizontalContentAlignment", "Stretch".into()),
                ("VerticalContentAlignment", "Stretch".into()),
            ],
        )?)?;
        // Each tile's slot ends in the spacing after it, which the last tile
        // of a row puts beyond the page's edge, with the width the scroll
        // viewer keeps for its scroll bar.
        grid.fe().SetMargin(Thickness {
            left: 0.0,
            top: 0.0,
            right: -(SPACING + SCROLL_BAR),
            bottom: 0.0,
        })?;
        let list = grid.cast::<IListViewBase>()?;
        list.SetSelectionMode(ListViewSelectionMode::None)?;
        list.SetIsItemClickEnabled(true)?;
        let empty = label("", TextStyle::Caption, Tone::Muted)?;
        empty
            .fe()
            .SetHorizontalAlignment(HorizontalAlignment::Center)?;
        empty.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
        empty.ui().SetIsHitTestVisible(false)?;
        let children = root.cast::<IPanel>()?.Children()?;
        children.Append(&grid.cast::<UIElement>()?)?;
        children.Append(&empty.cast::<UIElement>()?)?;

        let fill = {
            let state = state.clone();
            list.ContainerContentChanging(move |_, args| {
                let Ok(args) = args.ok() else { return };
                if args.InRecycleQueue().unwrap_or(true) {
                    return;
                }
                let tiles = state.tiles.borrow();
                if let (Some(tile), Ok(container)) = (
                    items::shown(&tiles.tiles, |tile| &tile.key, &args),
                    args.ItemContainer(),
                ) {
                    if let Ok(root) = container
                        .cast::<IContentControl>()
                        .and_then(|content| content.ContentTemplateRoot())
                        .and_then(|root| root.cast::<Grid>())
                    {
                        check(
                            container.cast::<DependencyObject>().and_then(|container| {
                                state.fill_container(&container, &root, tile, &tiles)
                            }),
                            "fill a tile",
                        );
                    }
                }
                let _ = args.SetHandled(true);
            })?
        };
        let clicked = {
            let state = state.clone();
            list.ItemClick(move |_, args| {
                let key = args
                    .ok()
                    .ok()
                    .and_then(|args| args.ClickedItem().ok())
                    .and_then(|item| xaml::unboxed(&item));
                let Some(key) = key else { return };
                let pressable = state
                    .tiles
                    .borrow()
                    .tiles
                    .iter()
                    .any(|tile| tile.key == key && tile.pressable);
                if pressable {
                    state.send(Event::TilePressed(key));
                }
            })?
        };
        // No drag starts on the leading tiles that keep their places.
        let fixed = {
            let state = state.clone();
            list.DragItemsStarting(move |_, args| {
                let Ok(args) = args.ok() else { return };
                let dragged = args.Items().map(items::keys).unwrap_or_default();
                if state.keeps_place(&dragged) {
                    check(args.SetCancel(true), "keep a tile in its place");
                }
            })?
        };
        let moved = {
            let state = state.clone();
            let control = grid.clone();
            items::on_dropped(&grid, move |dragged, after| {
                check(state.tiles_moved(&control, dragged, after), "move a tile");
            })?
        };
        let kept = items::without_key_moves(&grid)?;
        // Tiles share each row's width: as many as fit at their least width.
        let resized = {
            let state = state.clone();
            let control = grid.clone();
            grid.fe().SizeChanged(move |_, args| {
                if let Some(size) = args.ok().ok().and_then(|args| args.NewSize().ok()) {
                    check(
                        size_tiles(&control, &state.tiles.borrow(), f64::from(size.width)),
                        "size the tiles",
                    );
                }
            })?
        };
        let host = Self {
            root,
            grid,
            empty,
            state,
            _events: vec![fill, clicked, fixed, moved, kept, resized],
        };
        if props.on_move.is_some() {
            items::set_movable(&host.grid, true)?;
        }
        host.reload(props)?;
        host.show_empty(props, None)?;
        Ok(host)
    }

    pub fn element(&self) -> FrameworkElement {
        self.root.cast().expect("a grid is a framework element")
    }

    pub fn update(&self, props: &Tiles) -> Result<()> {
        let old = self.state.tiles.replace(props.clone());
        if old.min_width != props.min_width || old.height != props.height {
            size_tiles(&self.grid, props, self.grid.fe().ActualWidth()?)?;
        }
        if old.on_move.is_some() != props.on_move.is_some() {
            items::set_movable(&self.grid, props.on_move.is_some())?;
        }
        let items = self.grid.cast::<IItemsControl>()?.Items()?;
        let changes = if old.check != props.check
            || old.buttons != props.buttons
            || old.buttons_below != props.buttons_below
        {
            KeyedChanges::Reload
        } else {
            props.tile_changes(&old)
        };
        match changes {
            KeyedChanges::None => {}
            KeyedChanges::Edit {
                removed,
                inserted,
                changed,
            } => {
                for index in removed.iter().rev() {
                    items.RemoveAt(*index as u32)?;
                }
                for index in &inserted {
                    items.InsertAt(*index as u32, &xaml::boxed(&props.tiles[*index].key)?)?;
                }
                let mapping = self.grid.cast::<IItemContainerMapping>()?;
                for index in changed {
                    let Ok(container) = mapping.ContainerFromIndex(index as i32) else {
                        continue;
                    };
                    if let Ok(root) = container
                        .cast::<IContentControl>()
                        .and_then(|content| content.ContentTemplateRoot())
                        .and_then(|root| root.cast::<Grid>())
                    {
                        self.state
                            .fill_container(&container, &root, &props.tiles[index], props)?;
                    }
                }
            }
            KeyedChanges::Reload => self.reload(props)?,
        }
        self.show_empty(props, Some(&old))
    }

    fn reload(&self, props: &Tiles) -> Result<()> {
        items::set(&self.grid, props.tiles.iter().map(|tile| &tile.key))
    }

    fn show_empty(&self, props: &Tiles, old: Option<&Tiles>) -> Result<()> {
        let empty = props.tiles.is_empty();
        if old.is_none_or(|old| old.tiles.is_empty() != empty || old.empty != props.empty) {
            self.empty.SetText(if empty {
                props.empty.as_deref().unwrap_or("")
            } else {
                ""
            })?;
            self.empty.ui().SetVisibility(if empty {
                Visibility::Visible
            } else {
                Visibility::Collapsed
            })?;
        }
        Ok(())
    }
}

/// The default GridViewItem template's root is its ListViewItemPresenter.
/// Keep the container enabled so the tile's own buttons still work.
fn style_pointer(container: &impl Element, pressable: bool) -> Result<()> {
    let presenter: ListViewItemPresenter =
        VisualTreeHelper::GetChild(&xaml::as_element(container)?, 0)?.cast()?;
    for property in [
        ListViewItemPresenter::PointerOverBackgroundProperty()?,
        ListViewItemPresenter::PointerOverBorderBrushProperty()?,
        ListViewItemPresenter::PressedBackgroundProperty()?,
    ] {
        // Template-local brush values take precedence over a per-item style.
        presenter
            .cast::<super::bindings::DependencyObject>()?
            .ClearValue(&property)?;
    }
    let brush = |name| {
        if pressable {
            xaml::theme(name)
        } else {
            "Transparent".into()
        }
    };
    presenter.fe().SetStyle(&xaml::style(
        "ListViewItemPresenter",
        None,
        &[
            (
                "PointerOverBackground",
                brush("GridViewItemBackgroundPointerOver"),
            ),
            (
                "PointerOverBorderBrush",
                brush("GridViewItemPointerOverBorderBrush"),
            ),
            ("PressedBackground", brush("GridViewItemBackgroundPressed")),
        ],
    )?)?;
    Ok(())
}

fn size_tiles(grid: &GridView, tiles: &Tiles, width: f64) -> Result<()> {
    let Ok(panel) = grid
        .cast::<IItemsControl>()?
        .ItemsPanelRoot()
        .and_then(|panel| panel.cast::<IItemsWrapGrid>())
    else {
        return Ok(());
    };
    if width <= 0.0 {
        return Ok(());
    }
    // Each tile's slot includes the spacing after it, which the grid's
    // width takes in beyond the page's edge. The grid view's scroll viewer
    // keeps its vertical scroll bar's width from the panel.
    let width = width - SCROLL_BAR;
    let slot = tiles.min_width + SPACING;
    let across = (width / slot).floor().max(1.0);
    // The row's tiles share its whole width, so the last one ends at the
    // page's edge; the hair less keeps a rounded width from adding up to
    // more than the row and wrapping its last tile.
    panel.SetItemWidth(width / across - 0.01)?;
    panel.SetItemHeight(tiles.height + SPACING)
}

struct ValueSlot {
    host: Grid,
    label: TextBlock,
    ring: ProgressRing,
    shown: RefCell<TileValue>,
    tone: Cell<Option<Tone>>,
}

impl ValueSlot {
    fn new() -> Result<Self> {
        let host = Grid::new()?;
        host.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
        host.ui().SetVisibility(Visibility::Collapsed)?;
        let text = label("", TextStyle::Caption, Tone::Muted)?;
        xaml::tabular_figures(&text)?;
        text.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
        text.ui().SetVisibility(Visibility::Collapsed)?;
        let ring = ProgressRing::new()?;
        ring.SetIsActive(false)?;
        ring.fe().SetWidth(12.0)?;
        ring.fe().SetHeight(12.0)?;
        ring.fe().SetMinWidth(12.0)?;
        ring.fe().SetMinHeight(12.0)?;
        ring.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
        ring.ui().SetVisibility(Visibility::Collapsed)?;
        let children = host.cast::<IPanel>()?.Children()?;
        children.Append(&text.cast::<UIElement>()?)?;
        children.Append(&ring.cast::<UIElement>()?)?;
        Ok(Self {
            host,
            label: text,
            ring,
            shown: RefCell::new(TileValue::None),
            tone: Cell::new(Some(Tone::Muted)),
        })
    }

    fn show(&self, value: &TileValue) -> Result<bool> {
        if *self.shown.borrow() == *value {
            return Ok(!matches!(value, TileValue::None));
        }
        match value {
            TileValue::None => {
                self.ring.SetIsActive(false)?;
                self.ring.ui().SetVisibility(Visibility::Collapsed)?;
                self.label.ui().SetVisibility(Visibility::Collapsed)?;
                self.host.ui().SetVisibility(Visibility::Collapsed)?;
            }
            TileValue::Text { text, tone } => {
                self.ring.SetIsActive(false)?;
                self.ring.ui().SetVisibility(Visibility::Collapsed)?;
                if self.tone.get() != Some(*tone) {
                    self.label
                        .fe()
                        .SetStyle(&xaml::text_style(TextStyle::Caption, *tone)?)?;
                    self.tone.set(Some(*tone));
                }
                self.label.SetText(text)?;
                self.label.ui().SetVisibility(Visibility::Visible)?;
                self.host.ui().SetVisibility(Visibility::Visible)?;
            }
            TileValue::Progress => {
                self.label.ui().SetVisibility(Visibility::Collapsed)?;
                self.ring.SetIsActive(true)?;
                self.ring.ui().SetVisibility(Visibility::Visible)?;
                self.host.ui().SetVisibility(Visibility::Visible)?;
            }
        }
        *self.shown.borrow_mut() = value.clone();
        Ok(!matches!(value, TileValue::None))
    }
}

struct LastButtonParts {
    icon: FontIcon,
    value: ValueSlot,
    showing_value: Cell<bool>,
}

struct TileButtons {
    panel: StackPanel,
    visible: Cell<bool>,
    spec: RefCell<Vec<(Icon, String)>>,
    last: RefCell<Option<LastButtonParts>>,
    events: RefCell<Vec<EventRevoker>>,
}

impl TileButtons {
    fn new() -> Result<Self> {
        let panel = StackPanel::new()?;
        panel.SetOrientation(Orientation::Horizontal)?;
        panel.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
        panel.fe().SetMargin(Thickness {
            left: 0.0,
            top: -2.0,
            right: -BUTTON_PADDING,
            bottom: -2.0,
        })?;
        panel.ui().SetVisibility(Visibility::Collapsed)?;
        Ok(Self {
            panel,
            visible: Cell::new(false),
            spec: RefCell::new(Vec::new()),
            last: RefCell::new(None),
            events: RefCell::new(Vec::new()),
        })
    }

    fn show(
        &self,
        buttons: &[TileButton],
        shown: bool,
        value: &TileValue,
        key: &Rc<RefCell<String>>,
        state: &Weak<State>,
    ) -> Result<()> {
        if !shown || buttons.is_empty() {
            if self.visible.replace(false) {
                if let Some(last) = self.last.borrow().as_ref() {
                    last.value.show(&TileValue::None)?;
                }
                self.panel.ui().SetVisibility(Visibility::Collapsed)?;
            }
            return Ok(());
        }
        let same_spec = {
            let spec = self.spec.borrow();
            spec.len() == buttons.len()
                && spec
                    .iter()
                    .zip(buttons)
                    .all(|((icon, label), button)| *icon == button.icon && *label == button.label)
        };
        if !same_spec {
            self.rebuild(buttons, key, state)?;
        }
        if let Some(last) = self.last.borrow().as_ref() {
            let has_value = last.value.show(value)?;
            if last.showing_value.replace(has_value) != has_value {
                last.icon.ui().SetVisibility(if has_value {
                    Visibility::Collapsed
                } else {
                    Visibility::Visible
                })?;
            }
        }
        if !self.visible.replace(true) {
            self.panel.ui().SetVisibility(Visibility::Visible)?;
        }
        Ok(())
    }

    fn rebuild(
        &self,
        buttons: &[TileButton],
        key: &Rc<RefCell<String>>,
        state: &Weak<State>,
    ) -> Result<()> {
        self.events.borrow_mut().clear();
        *self.last.borrow_mut() = None;
        let children = self.panel.cast::<IPanel>()?.Children()?;
        children.Clear()?;
        let last_index = buttons.len().saturating_sub(1);
        let mut events = Vec::with_capacity(buttons.len());
        let mut spec = Vec::with_capacity(buttons.len());
        for (index, shown) in buttons.iter().enumerate() {
            let button = Button::new()?;
            button
                .fe()
                .SetStyle(&xaml::resource::<super::bindings::Style>(
                    "SubtleButtonStyle",
                )?)?;
            let control = button.cast::<IControl>()?;
            control.SetPadding(xaml::thickness(BUTTON_PADDING, 1.0))?;
            control.SetCornerRadius(xaml::corners(4.0))?;
            button.fe().SetMinWidth(0.0)?;
            button.fe().SetMinHeight(0.0)?;
            button
                .fe()
                .SetVerticalAlignment(VerticalAlignment::Center)?;
            let icon = mark_icon(shown.icon)?;
            if index == last_index {
                let slot = Grid::new()?;
                let value = ValueSlot::new()?;
                let slot_children = slot.cast::<IPanel>()?.Children()?;
                slot_children.Append(&icon.cast::<UIElement>()?)?;
                slot_children.Append(&value.host.cast::<UIElement>()?)?;
                button.cast::<IContentControl>()?.SetContent(&slot)?;
                *self.last.borrow_mut() = Some(LastButtonParts {
                    icon,
                    value,
                    showing_value: Cell::new(false),
                });
            } else {
                button.cast::<IContentControl>()?.SetContent(&icon)?;
            }
            ToolTipService::SetToolTip(&button, &xaml::boxed(&shown.label)?)?;
            AutomationProperties::SetName(&button, &shown.label)?;
            let (state, key) = (state.clone(), key.clone());
            events.push(button.cast::<IButtonBase>()?.Click(move |_, _| {
                if let Some(state) = state.upgrade() {
                    state.send(Event::TileButton {
                        key: key.borrow().clone(),
                        index,
                    });
                }
            })?);
            children.Append(&button.cast::<UIElement>()?)?;
            spec.push((shown.icon, shown.label.clone()));
        }
        *self.events.borrow_mut() = events;
        *self.spec.borrow_mut() = spec;
        Ok(())
    }
}

/// Persistent visual elements of one realized tile container: its title (with
/// the check mark of the selected one) over a line of what it is, a detail, a
/// mark and its end (the grid's buttons or the tile's standalone value).
struct TileParts {
    root: Grid,
    head: Grid,
    line: Grid,
    key: Rc<RefCell<String>>,
    pressable: Cell<Option<bool>>,
    selected: Cell<Option<bool>>,
    height: Cell<f64>,
    dimmed: Cell<Option<bool>>,
    title: TextBlock,
    shown_title: RefCell<String>,
    shown_tooltip: RefCell<Option<String>>,
    applied_tooltip: RefCell<Option<String>>,
    title_cut: Cell<bool>,
    check_mark: FontIcon,
    check_shown: Cell<bool>,
    kind: TextBlock,
    shown_kind: RefCell<String>,
    shown_detail: RefCell<Option<String>>,
    badges_panel: StackPanel,
    badge_views: RefCell<Vec<(Border, TextBlock)>>,
    shown_badges: RefCell<Vec<Badge>>,
    standalone_value: ValueSlot,
    buttons_below: Cell<bool>,
    buttons: TileButtons,
    _events: RefCell<Vec<EventRevoker>>,
}

impl TileParts {
    fn new(root: &Grid) -> Result<Rc<Self>> {
        root.SetCornerRadius(xaml::corners(RADIUS))?;
        root.SetRowSpacing(4.0)?;
        let rows = root.RowDefinitions()?;
        if rows.Size()? == 0 {
            for length in [xaml::star(), xaml::auto()] {
                let row = RowDefinition::new()?;
                row.SetHeight(length)?;
                rows.Append(&row)?;
            }
        }
        let children = root.cast::<IPanel>()?.Children()?;
        children.Clear()?;

        let head = Grid::new()?;
        let line = Grid::new()?;
        let metadata = Grid::new()?;
        for grid in [&head, &line, &metadata] {
            grid.SetColumnSpacing(6.0)?;
            for length in [xaml::star(), xaml::auto()] {
                let column = ColumnDefinition::new()?;
                column.SetWidth(length)?;
                grid.ColumnDefinitions()?.Append(&column)?;
            }
        }
        head.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
        let title_pair = Grid::new()?;
        title_pair.SetColumnSpacing(6.0)?;
        title_pair
            .fe()
            .SetHorizontalAlignment(HorizontalAlignment::Left)?;
        title_pair
            .fe()
            .SetVerticalAlignment(VerticalAlignment::Center)?;
        for length in [xaml::star(), xaml::auto()] {
            let column = ColumnDefinition::new()?;
            column.SetWidth(length)?;
            title_pair.ColumnDefinitions()?.Append(&column)?;
        }
        let title = label("", TextStyle::Heading, Tone::Default)?;
        title.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
        let check_mark = FontIcon::new()?;
        check_mark
            .fe()
            .SetStyle(&xaml::icon_style(Tone::Accent, 12.0)?)?;
        check_mark.SetGlyph(xaml::glyph(Icon::Check))?;
        check_mark
            .fe()
            .SetVerticalAlignment(VerticalAlignment::Center)?;
        check_mark.ui().SetVisibility(Visibility::Collapsed)?;
        Grid::SetColumn(&check_mark, 1)?;
        let pair_children = title_pair.cast::<IPanel>()?.Children()?;
        pair_children.Append(&title.cast::<UIElement>()?)?;
        pair_children.Append(&check_mark.cast::<UIElement>()?)?;
        let standalone_value = ValueSlot::new()?;
        Grid::SetColumn(&standalone_value.host, 1)?;
        let buttons = TileButtons::new()?;
        Grid::SetColumn(&buttons.panel, 1)?;
        let head_children = head.cast::<IPanel>()?.Children()?;
        head_children.Append(&title_pair.cast::<UIElement>()?)?;
        head_children.Append(&standalone_value.host.cast::<UIElement>()?)?;
        head_children.Append(&buttons.panel.cast::<UIElement>()?)?;
        children.Append(&head.cast::<UIElement>()?)?;

        Grid::SetRow(&line, 1)?;
        metadata
            .fe()
            .SetHorizontalAlignment(HorizontalAlignment::Left)?;
        let kind = label("", TextStyle::Caption, Tone::Muted)?;
        kind.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
        let badges_panel = StackPanel::new()?;
        badges_panel.SetOrientation(Orientation::Horizontal)?;
        badges_panel.SetSpacing(4.0)?;
        badges_panel
            .fe()
            .SetVerticalAlignment(VerticalAlignment::Center)?;
        badges_panel.ui().SetVisibility(Visibility::Collapsed)?;
        Grid::SetColumn(&badges_panel, 1)?;

        let metadata_children = metadata.cast::<IPanel>()?.Children()?;
        metadata_children.Append(&kind.cast::<UIElement>()?)?;
        metadata_children.Append(&badges_panel.cast::<UIElement>()?)?;
        line.cast::<IPanel>()?
            .Children()?
            .Append(&metadata.cast::<UIElement>()?)?;
        children.Append(&line.cast::<UIElement>()?)?;

        let parts = Rc::new(Self {
            root: root.clone(),
            head,
            line,
            key: Rc::new(RefCell::new(String::new())),
            pressable: Cell::new(None),
            selected: Cell::new(None),
            height: Cell::new(f64::NAN),
            dimmed: Cell::new(None),
            title,
            shown_title: RefCell::new(String::new()),
            shown_tooltip: RefCell::new(None),
            applied_tooltip: RefCell::new(None),
            title_cut: Cell::new(false),
            check_mark,
            check_shown: Cell::new(false),
            kind,
            shown_kind: RefCell::new(String::new()),
            shown_detail: RefCell::new(None),
            badges_panel,
            badge_views: RefCell::new(Vec::new()),
            shown_badges: RefCell::new(Vec::new()),
            standalone_value,
            buttons_below: Cell::new(false),
            buttons,
            _events: RefCell::new(Vec::new()),
        });
        let weak = Rc::downgrade(&parts);
        let trimmed = parts.title.IsTextTrimmedChanged(move |block, _| {
            let Some(parts) = weak.upgrade() else {
                return;
            };
            let cut = block
                .ok()
                .ok()
                .and_then(|block| block.IsTextTrimmed().ok())
                .unwrap_or(false);
            parts.title_cut.set(cut);
            check(parts.refresh_tooltip(), "a tile's tooltip");
        })?;
        parts._events.borrow_mut().push(trimmed);
        Ok(parts)
    }

    fn show(&self, tile: &Tile, grid: &Tiles, state: &Weak<State>) -> Result<()> {
        *self.key.borrow_mut() = tile.key.clone();
        if self.selected.replace(Some(tile.selected)) != Some(tile.selected) {
            let edge = if tile.selected { SELECTED_EDGE } else { EDGE };
            self.root.fe().SetStyle(&xaml::style(
                "Grid",
                None,
                &[
                    (
                        "Background",
                        xaml::theme("CardBackgroundFillColorDefaultBrush"),
                    ),
                    (
                        "BorderBrush",
                        xaml::theme(if tile.selected {
                            "AccentFillColorDefaultBrush"
                        } else {
                            "CardStrokeColorDefaultBrush"
                        }),
                    ),
                ],
            )?)?;
            self.root.SetBorderThickness(xaml::uniform(edge))?;
            // The wider edge takes from the padding, so the content stays put.
            self.root
                .SetPadding(xaml::thickness(INSET - edge + EDGE, 10.0 - edge + EDGE))?;
        }
        if self.height.replace(grid.height) != grid.height {
            self.root.fe().SetHeight(grid.height)?;
        }
        if self.dimmed.replace(Some(tile.dimmed)) != Some(tile.dimmed) {
            self.root
                .ui()
                .SetOpacity(if tile.dimmed { 0.55 } else { 1.0 })?;
        }
        let mut tooltip_dirty = false;
        if *self.shown_title.borrow() != tile.title {
            self.title.SetText(&tile.title)?;
            *self.shown_title.borrow_mut() = tile.title.clone();
            self.title_cut
                .set(self.title.IsTextTrimmed().unwrap_or(false));
            tooltip_dirty = true;
        }
        if *self.shown_tooltip.borrow() != tile.tooltip {
            *self.shown_tooltip.borrow_mut() = tile.tooltip.clone();
            tooltip_dirty = true;
        }
        if tooltip_dirty {
            self.refresh_tooltip()?;
        }

        let show_check = tile.selected && grid.check;
        if self.check_shown.replace(show_check) != show_check {
            self.check_mark.ui().SetVisibility(if show_check {
                Visibility::Visible
            } else {
                Visibility::Collapsed
            })?;
        }
        if *self.shown_kind.borrow() != tile.kind || *self.shown_detail.borrow() != tile.detail {
            if let Some(detail) = tile.formatted_detail() {
                self.kind.SetText(&format!("{} {detail}", tile.kind))?;
            } else {
                self.kind.SetText(&tile.kind)?;
            }
            *self.shown_kind.borrow_mut() = tile.kind.clone();
            *self.shown_detail.borrow_mut() = tile.detail.clone();
        }
        if *self.shown_badges.borrow() != tile.badges {
            let panel_children = self.badges_panel.cast::<IPanel>()?.Children()?;
            let mut pool = self.badge_views.borrow_mut();
            while pool.len() < tile.badges.len() {
                let item = new_tile_badge()?;
                panel_children.Append(&item.0.cast::<UIElement>()?)?;
                pool.push(item);
            }
            for (idx, (pill, text)) in pool.iter().enumerate() {
                if let Some(badge) = tile.badges.get(idx) {
                    pill.fe().SetStyle(&xaml::tone_surface(badge.tone)?)?;
                    text.fe()
                        .SetStyle(&xaml::text_style(TextStyle::Caption, badge.tone)?)?;
                    text.SetText(&badge.text)?;
                    pill.ui().SetVisibility(Visibility::Visible)?;
                } else {
                    pill.ui().SetVisibility(Visibility::Collapsed)?;
                }
            }
            self.badges_panel
                .ui()
                .SetVisibility(if tile.badges.is_empty() {
                    Visibility::Collapsed
                } else {
                    Visibility::Visible
                })?;
            *self.shown_badges.borrow_mut() = tile.badges.clone();
        }
        if self.buttons_below.replace(grid.buttons_below) != grid.buttons_below {
            let elem = self.buttons.panel.cast::<UIElement>()?;
            let (from, to) = if grid.buttons_below {
                (&self.head, &self.line)
            } else {
                (&self.line, &self.head)
            };
            let from_children = from.cast::<IPanel>()?.Children()?;
            let mut idx = 0;
            if from_children.IndexOf(&elem, &mut idx)? {
                from_children.RemoveAt(idx)?;
            }
            to.cast::<IPanel>()?.Children()?.Append(&elem)?;
        }
        if tile.buttons {
            self.standalone_value.show(&TileValue::None)?;
            self.buttons
                .show(&grid.buttons, true, &tile.value, &self.key, state)?;
        } else {
            self.buttons
                .show(&grid.buttons, false, &TileValue::None, &self.key, state)?;
            self.standalone_value.show(&tile.value)?;
        }
        Ok(())
    }

    /// What a tile tells about itself: its title while the title is cut, then
    /// what the interface gave it.
    fn refresh_tooltip(&self) -> Result<()> {
        let shown_title = self.shown_title.borrow();
        let shown_tooltip = self.shown_tooltip.borrow();
        let combined =
            Tile::combine_tooltip(&shown_title, self.title_cut.get(), shown_tooltip.as_deref());
        if *self.applied_tooltip.borrow() == combined {
            return Ok(());
        }
        match &combined {
            Some(text) => ToolTipService::SetToolTip(&self.root, &xaml::boxed(text)?)?,
            None => ToolTipService::SetToolTip(&self.root, None::<&IInspectable>)?,
        }
        *self.applied_tooltip.borrow_mut() = combined;
        Ok(())
    }
}

fn new_tile_badge() -> Result<(Border, TextBlock)> {
    let pill = Border::new()?;
    pill.SetCornerRadius(xaml::corners(4.0))?;
    pill.SetPadding(xaml::thickness(5.0, 1.0))?;
    pill.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
    let text = label("", TextStyle::Caption, Tone::Muted)?;
    text.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
    pill.SetChild(&text)?;
    Ok((pill, text))
}

fn mark_icon(icon: Icon) -> Result<FontIcon> {
    let view = FontIcon::new()?;
    view.fe().SetStyle(&xaml::icon_style(Tone::Muted, 11.0)?)?;
    view.SetGlyph(xaml::glyph(icon))?;
    view.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
    Ok(view)
}
