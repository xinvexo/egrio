//! The table component as a `ListView` under a header row (WinUI has no
//! table control): the list virtualizes its rows, building containers only
//! for the rows it shows, and fills a container's cells when it comes into
//! view (`ContainerContentChanging`, "Optimize ListView and GridView").
//! Rows that come and go are inserted and removed from the list's items;
//! a changed row on screen takes its new content in place. Rows that can
//! move are dragged into another order by the list itself (`items.rs`).
//! Sorting, selection and double clicks come back as interface events;
//! changes the interface makes itself (a new selection) are applied quietly
//! so they do not echo back.

use std::cell::{Cell as StdCell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use windows_core::{EventRevoker, IInspectable, Interface, Result};

use egrio_ui::backend::{Event, UiEvent};
use egrio_ui::node::{
    Badge, Cell, Column, ColumnAlign, ColumnWidth, Image, KeyedChanges, Row, Selection,
    SortDirection, Table, TableRows, TextStyle, Tone,
};
use egrio_ui::reconcile::NodeId;

use super::bindings::{
    BitmapImage, Button, ColumnDefinition, DependencyObject, FontIcon, FrameworkElement, Grid,
    HorizontalAlignment, IButtonBase, IContentControl, IControl, IItemContainerMapping,
    IItemsControl, IListViewBase, IPanel, IRoutedEventArgs, ISelector, ListView, ListViewItem,
    ListViewSelectionMode, Orientation, RowDefinition, StackPanel, TextAlignment, TextBlock,
    UIElement, VerticalAlignment, Visibility, VisualTreeHelper,
};
use super::items;
use super::surface::{badge_view, check, label, style_badge, Post};
use super::xaml::{self, Element};

/// The space between two cells, and before the first and after the last.
const CELL_SPACING: f64 = 8.0;
const ROW_INSET: f64 = 8.0;

struct State {
    id: NodeId,
    post: Post,
    table: RefCell<Table>,
    /// Boxed identity stamp of the current `columns` specification so recycled
    /// row containers refresh their `ColumnDefinitions` even when column count
    /// stays equal.
    columns_tag: RefCell<IInspectable>,
    columns_epoch: StdCell<u64>,
    /// Set while the interface itself changes the list.
    quiet: StdCell<bool>,
}

impl State {
    fn send(&self, event: Event) {
        (self.post)(UiEvent::Node { id: self.id, event });
    }

    /// Rows the list put in another order itself: the interface is told the
    /// move, and the list's order is the one shown from then on, so the same
    /// order from the interface changes nothing on screen (and a refused
    /// move puts the rows back).
    fn rows_moved(&self, dragged: &[String], after: &[String]) {
        let mut table = self.table.borrow_mut();
        let before: Vec<String> = table.rows.keys().map(|key| key.into_owned()).collect();
        let Some(moved) = items::moved(&before, after, dragged) else {
            return;
        };
        table.rows = table.rows.reordered(after);
        drop(table);
        self.send(Event::Moved(moved));
    }
}

pub struct TableHost {
    root: Grid,
    header: Grid,
    list: ListView,
    empty: TextBlock,
    state: Rc<State>,
    header_events: RefCell<Vec<EventRevoker>>,
    _events: Vec<EventRevoker>,
}

/// A cell as it reads, for the test control channel's dump.
#[cfg(feature = "test-control")]
fn cell_text(cell: &egrio_ui::node::Cell) -> String {
    use egrio_ui::node::Cell;
    match cell {
        Cell::Text { text, .. } | Cell::Badge { text, .. } | Cell::Status { text, .. } => {
            text.clone()
        }
        Cell::Process { name, .. } => name.clone(),
        Cell::Number(text) => text.clone(),
        Cell::TwoLine {
            title,
            detail,
            trailing,
            ..
        } => [title.as_str(), detail.as_str(), trailing.as_str()]
            .iter()
            .filter(|part| !part.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join(" · "),
        Cell::Inline(cells) => cells.iter().map(cell_text).collect::<Vec<_>>().join(" "),
    }
}

#[cfg(feature = "test-control")]
/// What the test control channel drives a table by: its rows as shown, a
/// click's selection, a double click's activation and a drag's drop.
impl TableHost {
    /// The first `most` rows as their cells read, and how many there are.
    pub(super) fn shown(&self, most: usize) -> (Vec<String>, usize) {
        let table = self.state.table.borrow();
        let shown = table
            .rows
            .iter()
            .take(most)
            .map(|row| {
                row.cells
                    .iter()
                    .map(cell_text)
                    .filter(|text| !text.is_empty())
                    .collect::<Vec<_>>()
                    .join(" | ")
            })
            .collect();
        (shown, table.rows.len())
    }

    pub(super) fn rows(&self) -> Vec<String> {
        self.state
            .table
            .borrow()
            .rows
            .keys()
            .map(|key| key.into_owned())
            .collect()
    }

    pub(super) fn select(&self, row: usize) -> Result<()> {
        self.list.cast::<ISelector>()?.SetSelectedIndex(row as i32)
    }

    pub(super) fn activate(&self, key: String) {
        self.state.send(Event::RowActivated(key));
    }

    pub(super) fn moves(&self) -> bool {
        self.state.table.borrow().on_move.is_some()
    }

    /// Drops the `from`th row before the `to`th, as a drag that ends there
    /// does.
    pub(super) fn drop_item(&self, from: usize, to: usize) -> std::result::Result<(), String> {
        let (dragged, after) =
            items::drop_item(&self.list, from, to).map_err(|error| error.message())?;
        self.state.rows_moved(&dragged, &after);
        Ok(())
    }
}

impl TableHost {
    pub fn new(id: NodeId, props: &Table, post: Post) -> Result<Self> {
        let state = Rc::new(State {
            id,
            post,
            table: RefCell::new(props.clone()),
            columns_tag: RefCell::new(xaml::boxed("cols:0")?),
            columns_epoch: StdCell::new(0),
            quiet: StdCell::new(false),
        });
        let root = Grid::new()?;
        for length in [xaml::auto(), xaml::star()] {
            let row = RowDefinition::new()?;
            row.SetHeight(length)?;
            root.RowDefinitions()?.Append(&row)?;
        }
        let header = Grid::new()?;
        header.SetColumnSpacing(CELL_SPACING)?;
        header.SetPadding(xaml::thickness(ROW_INSET, 4.0))?;
        let list = ListView::new()?;
        Grid::SetRow(&list, 1)?;
        let empty = label("", TextStyle::Caption, Tone::Muted)?;
        Grid::SetRow(&empty, 1)?;
        let placed = empty.fe();
        placed.SetHorizontalAlignment(HorizontalAlignment::Center)?;
        placed.SetVerticalAlignment(VerticalAlignment::Center)?;
        empty.ui().SetIsHitTestVisible(false)?;
        let children = root.cast::<IPanel>()?.Children()?;
        children.Append(&header.cast::<UIElement>()?)?;
        children.Append(&list.cast::<UIElement>()?)?;
        children.Append(&empty.cast::<UIElement>()?)?;

        let items = list.cast::<IItemsControl>()?;
        items.SetItemTemplate(&xaml::empty_template("Grid")?)?;
        let fill = {
            let state = state.clone();
            list.cast::<IListViewBase>()?
                .ContainerContentChanging(move |_, args| {
                    let Ok(args) = args.ok() else { return };
                    if args.InRecycleQueue().unwrap_or(true) {
                        return;
                    }
                    let table = state.table.borrow();
                    let columns_tag = state.columns_tag.borrow();
                    let key = args.Item().ok().and_then(|item| xaml::unboxed(&item));
                    let hint = args.ItemIndex().ok().and_then(|i| usize::try_from(i).ok());
                    let row = key.and_then(|key| table.rows.row_for_key(&key, hint));
                    if let (Some(row), Ok(container)) = (row, args.ItemContainer()) {
                        if let Ok(grid) = container
                            .cast::<IContentControl>()
                            .and_then(|content| content.ContentTemplateRoot())
                            .and_then(|root| root.cast::<Grid>())
                        {
                            check(fill_row(&grid, &table, &columns_tag, &row), "fill a row");
                        }
                    }
                    let _ = args.SetHandled(true);
                })?
        };
        let selected = {
            let state = state.clone();
            let control = list.clone();
            list.cast::<ISelector>()?.SelectionChanged(move |_, _| {
                if state.quiet.get() {
                    return;
                }
                if let Ok(keys) = selected_keys(&control) {
                    state.send(Event::RowsSelected(keys));
                }
            })?
        };
        let activated = {
            let state = state.clone();
            let control = list.clone();
            list.ui().DoubleTapped(move |_, args| {
                // Only a double click on a row activates it: the empty
                // space under the rows is not the selected row.
                let on_row = args
                    .ok()
                    .ok()
                    .and_then(|args| args.cast::<IRoutedEventArgs>().ok())
                    .and_then(|args| args.OriginalSource().ok())
                    .is_some_and(|source| in_row(&source));
                if !on_row {
                    return;
                }
                if let Some(key) = selected_keys(&control)
                    .ok()
                    .and_then(|keys| keys.into_iter().next())
                {
                    state.send(Event::RowActivated(key));
                }
            })?
        };
        let moved = {
            let state = state.clone();
            items::on_dropped(&list, move |dragged, after| {
                state.rows_moved(dragged, after)
            })?
        };
        let kept = items::without_key_moves(&list)?;
        let host = Self {
            root,
            header,
            list,
            empty,
            state,
            header_events: RefCell::new(Vec::new()),
            _events: vec![fill, selected, activated, moved, kept],
        };
        host.configure(props, None)?;
        host.quietly(|| host.reload(props))?;
        host.apply_selection(props)?;
        Ok(host)
    }

    pub fn element(&self) -> FrameworkElement {
        self.root.cast().expect("a grid is a framework element")
    }

    pub fn update(&self, props: &Table) -> Result<()> {
        let old = self.state.table.replace(props.clone());
        self.configure(props, Some(&old))?;
        let columns_tag = self.state.columns_tag.borrow().clone();
        let (TableRows::Stored(new_rows), TableRows::Stored(old_rows)) = (&props.rows, &old.rows)
        else {
            if old.columns != props.columns || !props.rows.identical(&old.rows) {
                if props.rows.same_indexed_order(&old.rows) || props.rows.keys().eq(old.rows.keys())
                {
                    self.redraw_realized(props, &columns_tag)?;
                } else {
                    self.quietly(|| self.reload(props))?;
                }
            }
            return self.apply_selection(props);
        };
        let items = self.list.cast::<IItemsControl>()?.Items()?;
        let changes = if old.columns != props.columns {
            KeyedChanges::Reload
        } else {
            props.row_changes(&old)
        };
        match changes {
            KeyedChanges::None => {}
            KeyedChanges::Edit {
                removed,
                inserted,
                changed,
            } => self.quietly(|| {
                for index in removed.iter().rev() {
                    items.RemoveAt(*index as u32)?;
                }
                for index in &inserted {
                    items.InsertAt(*index as u32, &xaml::boxed(&new_rows[*index].key)?)?;
                }
                let shifted = !removed.is_empty() || !inserted.is_empty();
                let old_by_key: HashMap<&str, &Row> = if shifted && !changed.is_empty() {
                    old_rows
                        .iter()
                        .map(|row| (row.key.as_str(), &**row))
                        .collect()
                } else {
                    HashMap::new()
                };
                // Rows off screen have no container and cost nothing.
                let mapping = self.list.cast::<IItemContainerMapping>()?;
                for index in changed {
                    let Ok(container) = mapping.ContainerFromIndex(index as i32) else {
                        continue;
                    };
                    if let Ok(grid) = container
                        .cast::<IContentControl>()
                        .and_then(|content| content.ContentTemplateRoot())
                        .and_then(|root| root.cast::<Grid>())
                    {
                        let new_row = &new_rows[index];
                        let old_row = if shifted {
                            old_by_key.get(new_row.key.as_str()).copied()
                        } else {
                            old_rows
                                .get(index)
                                .map(|row| &**row)
                                .filter(|row| row.key == new_row.key)
                        };
                        update_row(&grid, props, &columns_tag, old_row, new_row)?;
                    }
                }
                Ok(())
            })?,
            KeyedChanges::Reload => self.quietly(|| {
                if old.columns == props.columns {
                    let old_keys: Vec<&str> = old_rows.iter().map(|row| row.key.as_str()).collect();
                    let new_keys: Vec<&str> = new_rows.iter().map(|row| row.key.as_str()).collect();
                    if let Some(plan) = items::plan_reorder(&old_keys, &new_keys) {
                        items::apply_reorder(&self.list, &old_keys, &new_keys, &plan)?;
                        let old_by_key: HashMap<&str, &Row> = old_rows
                            .iter()
                            .map(|row| (row.key.as_str(), &**row))
                            .collect();
                        let mapping = self.list.cast::<IItemContainerMapping>()?;
                        for (index, new_row) in new_rows.iter().enumerate() {
                            if plan.kept_in_place[index] {
                                let old_row = old_by_key.get(new_row.key.as_str()).copied();
                                if old_row.is_some_and(|prev| {
                                    prev as *const Row == &**new_row as *const Row
                                        || prev == &**new_row
                                }) {
                                    continue;
                                }
                                let Ok(container) = mapping.ContainerFromIndex(index as i32) else {
                                    continue;
                                };
                                if let Ok(grid) = container
                                    .cast::<IContentControl>()
                                    .and_then(|content| content.ContentTemplateRoot())
                                    .and_then(|root| root.cast::<Grid>())
                                {
                                    update_row(&grid, props, &columns_tag, old_row, new_row)?;
                                }
                            } else if let Ok(container) = mapping.ContainerFromIndex(index as i32) {
                                if let Ok(grid) = container
                                    .cast::<IContentControl>()
                                    .and_then(|content| content.ContentTemplateRoot())
                                    .and_then(|root| root.cast::<Grid>())
                                {
                                    fill_row(&grid, props, &columns_tag, new_row)?;
                                }
                            }
                        }
                        return Ok(());
                    }
                }
                self.reload(props)
            })?,
        }
        self.apply_selection(props)
    }

    fn reload(&self, props: &Table) -> Result<()> {
        items::set(&self.list, props.rows.keys())
    }

    fn redraw_realized(&self, props: &Table, tag: &IInspectable) -> Result<()> {
        let Ok(panel) = self.list.cast::<IItemsControl>()?.ItemsPanelRoot() else {
            return Ok(());
        };
        let children = panel.cast::<IPanel>()?.Children()?;
        for index in 0..children.Size()? {
            let child = children.GetAt(index)?;
            let Ok(content) = child.cast::<IContentControl>() else {
                continue;
            };
            let Some(key) = content.Content().ok().and_then(|item| xaml::unboxed(&item)) else {
                continue;
            };
            if let (Some(row), Ok(grid)) = (
                props.rows.index_of(&key).and_then(|i| props.rows.get(i)),
                content
                    .ContentTemplateRoot()
                    .and_then(|root| root.cast::<Grid>()),
            ) {
                fill_row(&grid, props, tag, &row)?;
            }
        }
        Ok(())
    }

    fn quietly(&self, change: impl FnOnce() -> Result<()>) -> Result<()> {
        let previous = self.state.quiet.replace(true);
        let result = change();
        self.state.quiet.set(previous);
        result
    }

    /// Columns, header, row height, selection mode and the empty text, where
    /// they differ from `old`.
    fn configure(&self, props: &Table, old: Option<&Table>) -> Result<()> {
        if old.is_some_and(|old| old.columns != props.columns) {
            let next = self.state.columns_epoch.get() + 1;
            self.state.columns_epoch.set(next);
            *self.state.columns_tag.borrow_mut() = xaml::boxed(&format!("cols:{next}"))?;
        }
        if old.is_none_or(|old| {
            old.columns != props.columns || old.sort != props.sort || old.header != props.header
        }) {
            self.build_header(props)?;
        }
        if old.is_none_or(|old| old.row_height != props.row_height) {
            self.list
                .cast::<IItemsControl>()?
                .SetItemContainerStyle(&xaml::style(
                    "ListViewItem",
                    Some("DefaultListViewItemStyle"),
                    &[
                        ("MinHeight", props.row_height.to_string()),
                        ("Padding", format!("{ROW_INSET},0,{ROW_INSET},0")),
                        ("HorizontalContentAlignment", "Stretch".into()),
                        ("VerticalContentAlignment", "Center".into()),
                    ],
                )?)?;
        }
        let movable = props.on_move.is_some();
        if old.is_none_or(|old| old.on_move.is_some() != movable) {
            items::set_movable(&self.list, movable)?;
        }
        if old.is_none_or(|old| old.selection != props.selection) {
            self.list
                .cast::<IListViewBase>()?
                .SetSelectionMode(match props.selection {
                    Selection::Single => ListViewSelectionMode::Single,
                    Selection::Multiple => ListViewSelectionMode::Extended,
                })?;
        }
        let empty = props.rows.is_empty();
        if old.is_none_or(|old| old.rows.is_empty() != empty || old.empty != props.empty) {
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

    /// The column titles; a sortable one is a button that sorts by it, its
    /// arrow showing the direction.
    fn build_header(&self, props: &Table) -> Result<()> {
        set_columns(&self.header, &props.columns)?;
        let children = self.header.cast::<IPanel>()?.Children()?;
        children.Clear()?;
        let mut events = Vec::new();
        for (index, column) in props.columns.iter().enumerate() {
            let title = label(&column.title, TextStyle::Caption, Tone::Muted)?;
            let element: UIElement = if column.sortable {
                let line = StackPanel::new()?;
                line.SetOrientation(Orientation::Horizontal)?;
                line.SetSpacing(4.0)?;
                line.panel()
                    .Children()?
                    .Append(&title.cast::<UIElement>()?)?;
                if let Some((_, direction)) = props.sort.filter(|(sorted, _)| *sorted == index) {
                    let arrow = FontIcon::new()?;
                    arrow.fe().SetStyle(&xaml::icon_style(Tone::Muted, 10.0)?)?;
                    arrow.SetGlyph(match direction {
                        SortDirection::Ascending => "\u{E70E}",  // ChevronUp
                        SortDirection::Descending => "\u{E70D}", // ChevronDown
                    })?;
                    line.panel()
                        .Children()?
                        .Append(&arrow.cast::<UIElement>()?)?;
                }
                let button = Button::new()?;
                button
                    .fe()
                    .SetStyle(&xaml::resource::<super::bindings::Style>(
                        "SubtleButtonStyle",
                    )?)?;
                let control = button.cast::<IControl>()?;
                control.SetPadding(xaml::thickness(2.0, 2.0))?;
                button.cast::<IContentControl>()?.SetContent(&line)?;
                super::bindings::AutomationProperties::SetName(&button, &column.title)?;
                button.fe().SetHorizontalAlignment(match column.align {
                    ColumnAlign::Leading => HorizontalAlignment::Left,
                    ColumnAlign::Trailing => HorizontalAlignment::Right,
                })?;
                let state = self.state.clone();
                events.push(button.cast::<IButtonBase>()?.Click(move |_, _| {
                    let sort = state.table.borrow().toggled_sort(index);
                    if sort.is_some() {
                        state.send(Event::Sort(sort));
                    }
                })?);
                button.cast()?
            } else {
                if column.align == ColumnAlign::Trailing {
                    title.SetTextAlignment(TextAlignment::Right)?;
                }
                title.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
                title.cast()?
            };
            Grid::SetColumn(&xaml::as_element(&element)?, index as i32)?;
            children.Append(&element)?;
        }
        self.header.ui().SetVisibility(if props.header {
            Visibility::Visible
        } else {
            Visibility::Collapsed
        })?;
        *self.header_events.borrow_mut() = events;
        Ok(())
    }

    /// Selects the rows the interface names, if the list's own selection
    /// differs.
    fn apply_selection(&self, props: &Table) -> Result<()> {
        let current = selected_keys(&self.list)?;
        let same = current.len() == props.selected.len() && {
            if props.selected.len() <= 4 {
                current.iter().all(|key| props.selected.contains(key))
            } else {
                let selected: std::collections::HashSet<&str> =
                    props.selected.iter().map(String::as_str).collect();
                current.iter().all(|key| selected.contains(key.as_str()))
            }
        };
        if same {
            return Ok(());
        }
        let wanted = props.selected_indexes();
        self.quietly(|| {
            if props.selection == Selection::Single {
                return self
                    .list
                    .cast::<ISelector>()?
                    .SetSelectedIndex(wanted.first().map_or(-1, |index| *index as i32));
            }
            let items = self.list.cast::<IItemsControl>()?.Items()?;
            let selected = self.list.cast::<IListViewBase>()?.SelectedItems()?;
            selected.Clear()?;
            for index in wanted {
                selected.Append(&items.GetAt(index as u32)?)?;
            }
            Ok(())
        })
    }
}

fn selected_keys(list: &ListView) -> Result<Vec<String>> {
    let selected = list.cast::<IListViewBase>()?.SelectedItems()?;
    Ok((0..selected.Size()?)
        .filter_map(|index| selected.GetAt(index).ok())
        .filter_map(|item| xaml::unboxed(&item))
        .collect())
}

fn set_columns(grid: &Grid, columns: &[Column]) -> Result<()> {
    let definitions = grid.ColumnDefinitions()?;
    definitions.Clear()?;
    for column in columns {
        let definition = ColumnDefinition::new()?;
        match column.width {
            ColumnWidth::Fixed(width) => definition.SetWidth(xaml::pixels(width))?,
            ColumnWidth::Flexible { min } => {
                definition.SetWidth(xaml::star())?;
                definition.SetMinWidth(min)?;
            }
        }
        definitions.Append(&definition)?;
    }
    Ok(())
}

/// Refreshes `grid`'s column definitions whenever its count or stamped column
/// specification lags behind `columns_tag`. Returns `true` when rebuilt.
fn ensure_columns(grid: &Grid, columns: &[Column], columns_tag: &IInspectable) -> Result<bool> {
    let matches = grid.ColumnDefinitions()?.Size()? as usize == columns.len()
        && grid.fe().Tag().ok().as_ref() == Some(columns_tag);
    if !matches {
        set_columns(grid, columns)?;
        grid.SetColumnSpacing(CELL_SPACING)?;
        grid.fe().SetTag(columns_tag)?;
        return Ok(true);
    }
    Ok(false)
}

/// Gives a row's container this row's cells.
fn fill_row(grid: &Grid, table: &Table, columns_tag: &IInspectable, row: &Row) -> Result<()> {
    ensure_columns(grid, &table.columns, columns_tag)?;
    let children = grid.cast::<IPanel>()?.Children()?;
    children.Clear()?;
    for (index, cell) in row.cells.iter().enumerate().take(table.columns.len()) {
        let align = table.columns[index].align;
        let element = cell_view(cell, align)?;
        Grid::SetColumn(&xaml::as_element(&element)?, index as i32)?;
        children.Append(&element)?;
    }
    Ok(())
}

/// Updates only the cells of a visible row that actually changed since
/// `old_row`, skipping unchanged columns and mutating existing cell subtrees
/// in place instead of rebuilding the whole row's XAML subtree.
fn update_row(
    grid: &Grid,
    table: &Table,
    columns_tag: &IInspectable,
    old_row: Option<&Row>,
    row: &Row,
) -> Result<()> {
    let ncols = table.columns.len().min(row.cells.len());
    let Some(old_row) = old_row.filter(|old| old.cells.len() >= ncols) else {
        return fill_row(grid, table, columns_tag, row);
    };
    if ensure_columns(grid, &table.columns, columns_tag)? {
        return fill_row(grid, table, columns_tag, row);
    }
    let children = grid.cast::<IPanel>()?.Children()?;
    if children.Size()? as usize != ncols {
        return fill_row(grid, table, columns_tag, row);
    }
    for index in 0..ncols {
        let old_cell = &old_row.cells[index];
        let new_cell = &row.cells[index];
        if old_cell == new_cell {
            continue;
        }
        if update_cell_in_place(&children.GetAt(index as u32)?, old_cell, new_cell)? {
            continue;
        }
        let element = cell_view(new_cell, table.columns[index].align)?;
        Grid::SetColumn(&xaml::as_element(&element)?, index as i32)?;
        children.SetAt(index as u32, &element)?;
    }
    Ok(())
}

fn update_cell_in_place(current: &UIElement, old: &Cell, new: &Cell) -> Result<bool> {
    match (old, new) {
        (Cell::Number(_), Cell::Number(value)) => {
            if let Ok(block) = current.cast::<TextBlock>() {
                block.SetText(value)?;
                return Ok(true);
            }
        }
        (
            Cell::Text {
                text: old_text,
                tone: old_tone,
                mono: old_mono,
            },
            Cell::Text {
                text,
                tone: new_tone,
                mono: new_mono,
            },
        ) => {
            if let Ok(block) = current.cast::<TextBlock>() {
                if old_tone != new_tone || old_mono != new_mono {
                    let style = if *new_mono {
                        TextStyle::Mono
                    } else {
                        TextStyle::Body
                    };
                    block.fe().SetStyle(&xaml::text_style(style, *new_tone)?)?;
                }
                if old_text != text {
                    block.SetText(text)?;
                }
                return Ok(true);
            }
        }
        (Cell::Badge { .. }, Cell::Badge { text, tone }) => {
            if let Ok(surface) = current.cast::<super::bindings::Border>() {
                if let Ok(label) = surface.Child().and_then(|child| child.cast::<TextBlock>()) {
                    style_badge(
                        &surface,
                        &label,
                        &Badge {
                            text: text.clone(),
                            tone: *tone,
                        },
                    )?;
                    return Ok(true);
                }
            }
        }
        (
            Cell::Status {
                text: old_text,
                tone: old_tone,
            },
            Cell::Status {
                text,
                tone: new_tone,
            },
        ) => {
            if let Ok(panel) = current.cast::<StackPanel>() {
                let children = panel.panel().Children()?;
                if children.Size()? == 2 {
                    if let (Ok(dot), Ok(block)) = (
                        children.GetAt(0).and_then(|el| el.cast::<FontIcon>()),
                        children.GetAt(1).and_then(|el| el.cast::<TextBlock>()),
                    ) {
                        if old_tone != new_tone {
                            dot.fe().SetStyle(&xaml::icon_style(*new_tone, 8.0)?)?;
                            block
                                .fe()
                                .SetStyle(&xaml::text_style(TextStyle::Body, *new_tone)?)?;
                        }
                        if old_text != text {
                            block.SetText(text)?;
                        }
                        return Ok(true);
                    }
                }
            }
        }
        (
            Cell::TwoLine {
                title: old_title,
                detail: old_detail,
                icon: old_icon,
                fallback: old_fallback,
                trailing: old_trailing,
                trailing_tone: old_tone,
            },
            Cell::TwoLine {
                title,
                detail,
                icon,
                fallback,
                trailing,
                trailing_tone,
            },
        ) if old_icon == icon && old_fallback == fallback => {
            if let Ok(grid) = current.cast::<Grid>() {
                let children = grid.cast::<IPanel>()?.Children()?;
                if children.Size()? == 3 {
                    if let (Ok(lines), Ok(figure)) = (
                        children.GetAt(1).and_then(|el| el.cast::<StackPanel>()),
                        children.GetAt(2).and_then(|el| el.cast::<TextBlock>()),
                    ) {
                        let line_children = lines.panel().Children()?;
                        if line_children.Size()? == 2 {
                            if let (Ok(title_block), Ok(detail_block)) = (
                                line_children.GetAt(0).and_then(|el| el.cast::<TextBlock>()),
                                line_children.GetAt(1).and_then(|el| el.cast::<TextBlock>()),
                            ) {
                                if old_title != title {
                                    title_block.SetText(title)?;
                                }
                                if old_detail != detail {
                                    detail_block.SetText(detail)?;
                                }
                                if old_tone != trailing_tone {
                                    figure.fe().SetStyle(&xaml::text_style(
                                        TextStyle::Caption,
                                        *trailing_tone,
                                    )?)?;
                                    xaml::tabular_figures(&figure)?;
                                }
                                if old_trailing != trailing {
                                    figure.SetText(trailing)?;
                                }
                                return Ok(true);
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
    Ok(false)
}

/// Whether what was clicked is inside one of the list's rows.
fn in_row(source: &IInspectable) -> bool {
    let Ok(mut element) = source.cast::<DependencyObject>() else {
        return false;
    };
    loop {
        if element.cast::<ListViewItem>().is_ok() {
            return true;
        }
        match VisualTreeHelper::GetParent(&element) {
            Ok(parent) => element = parent,
            Err(_) => return false,
        }
    }
}

fn text_cell(value: &str, style: TextStyle, tone: Tone, align: ColumnAlign) -> Result<TextBlock> {
    let block = label(value, style, tone)?;
    if align == ColumnAlign::Trailing {
        block.SetTextAlignment(TextAlignment::Right)?;
    }
    block.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
    Ok(block)
}

fn line(spacing: f64) -> Result<StackPanel> {
    let panel = StackPanel::new()?;
    panel.SetOrientation(Orientation::Horizontal)?;
    panel.SetSpacing(spacing)?;
    panel.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
    Ok(panel)
}

fn glyph(text: &str, tone: Tone, size: f64) -> Result<FontIcon> {
    let icon = FontIcon::new()?;
    icon.fe().SetStyle(&xaml::icon_style(tone, size)?)?;
    icon.SetGlyph(text)?;
    icon.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
    Ok(icon)
}

/// An app icon, or the fallback symbol without one.
fn picture(image: Option<&Image>, fallback: egrio_ui::node::Icon) -> Result<UIElement> {
    if let Some(source) = image.and_then(|image| decoded(image).ok()) {
        let view = super::bindings::Image::new()?;
        view.SetSource(&source)?;
        view.fe().SetWidth(16.0)?;
        view.fe().SetHeight(16.0)?;
        return view.cast();
    }
    glyph(xaml::glyph(fallback), Tone::Muted, 16.0)?.cast()
}

fn cell_view(cell: &Cell, align: ColumnAlign) -> Result<UIElement> {
    Ok(match cell {
        Cell::Text { text, tone, mono } => text_cell(
            text,
            if *mono {
                TextStyle::Mono
            } else {
                TextStyle::Body
            },
            *tone,
            align,
        )?
        .cast()?,
        Cell::Number(value) => {
            let block = text_cell(
                value,
                TextStyle::Caption,
                Tone::Muted,
                ColumnAlign::Trailing,
            )?;
            xaml::tabular_figures(&block)?;
            block.cast()?
        }
        Cell::Badge { text, tone } => {
            let (surface, _) = badge_view(&Badge {
                text: text.clone(),
                tone: *tone,
            })?;
            surface
                .fe()
                .SetHorizontalAlignment(HorizontalAlignment::Left)?;
            surface.cast()?
        }
        Cell::Status { text, tone } => {
            let panel = line(6.0)?;
            // CircleFill, small.
            panel
                .panel()
                .Children()?
                .Append(&glyph("\u{EA3B}", *tone, 8.0)?.cast::<UIElement>()?)?;
            panel.panel().Children()?.Append(
                &text_cell(text, TextStyle::Body, *tone, ColumnAlign::Leading)?
                    .cast::<UIElement>()?,
            )?;
            panel.cast()?
        }
        Cell::Process {
            name,
            icon,
            fallback,
        } => {
            let panel = line(6.0)?;
            panel
                .panel()
                .Children()?
                .Append(&picture(icon.as_ref(), *fallback)?)?;
            panel.panel().Children()?.Append(
                &text_cell(name, TextStyle::Body, Tone::Default, ColumnAlign::Leading)?
                    .cast::<UIElement>()?,
            )?;
            panel.cast()?
        }
        Cell::TwoLine {
            title,
            detail,
            icon,
            fallback,
            trailing,
            trailing_tone,
        } => {
            let grid = Grid::new()?;
            grid.SetColumnSpacing(8.0)?;
            for length in [xaml::auto(), xaml::star(), xaml::auto()] {
                let column = ColumnDefinition::new()?;
                column.SetWidth(length)?;
                grid.ColumnDefinitions()?.Append(&column)?;
            }
            let image = picture(icon.as_ref(), *fallback)?;
            image
                .cast::<super::bindings::IFrameworkElement>()?
                .SetVerticalAlignment(VerticalAlignment::Center)?;
            let lines = StackPanel::new()?;
            lines.SetSpacing(1.0)?;
            lines.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
            lines
                .panel()
                .Children()?
                .Append(&label(title, TextStyle::Body, Tone::Default)?.cast::<UIElement>()?)?;
            lines
                .panel()
                .Children()?
                .Append(&label(detail, TextStyle::Caption, Tone::Muted)?.cast::<UIElement>()?)?;
            Grid::SetColumn(&lines, 1)?;
            let figure = text_cell(
                trailing,
                TextStyle::Caption,
                *trailing_tone,
                ColumnAlign::Trailing,
            )?;
            Grid::SetColumn(&figure, 2)?;
            let children = grid.cast::<IPanel>()?.Children()?;
            children.Append(&image)?;
            children.Append(&lines.cast::<UIElement>()?)?;
            children.Append(&figure.cast::<UIElement>()?)?;
            grid.cast()?
        }
        Cell::Inline(cells) => {
            // The first cell in a star column, cut where its tags start; the
            // tags in columns of their own size, at the column's end.
            let grid = Grid::new()?;
            grid.SetColumnSpacing(6.0)?;
            let children = grid.cast::<IPanel>()?.Children()?;
            for (index, cell) in cells.iter().enumerate() {
                let column = ColumnDefinition::new()?;
                column.SetWidth(if index == 0 {
                    xaml::star()
                } else {
                    xaml::auto()
                })?;
                grid.ColumnDefinitions()?.Append(&column)?;
                let view = cell_view(cell, ColumnAlign::Leading)?;
                Grid::SetColumn(&xaml::as_element(&view)?, index as i32)?;
                children.Append(&view)?;
            }
            grid.cast()?
        }
    })
}

thread_local! {
    static IMAGES: crate::image_cache::ImageCache<BitmapImage> =
        crate::image_cache::ImageCache::new();
}

/// Drops cached XAML `BitmapImage` instances before `DXamlCore` tears down.
pub fn clear_tls() {
    IMAGES.with(|images| images.clear());
}

fn decoded(image: &Image) -> Result<BitmapImage> {
    IMAGES.with(|images| images.try_get_or_insert(image, super::images::bitmap))
}
