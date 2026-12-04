//! The table component: a `GtkColumnView` for a table with a header, a
//! `GtkListView` for a list without one. Both build widgets only for the
//! rows they show ("List Widget Overview" in the GTK documentation). The
//! model holds each row's key; a row's cells come from the interface's rows
//! when GTK binds the row to a widget. Rows that come and go are spliced
//! into the model, a changed row on screen takes its new content in place,
//! and rows in a new order are filled in again where the view is. Sorting,
//! selection, double clicks and dragged rows come back as interface events;
//! changes the interface makes itself (a new selection, the sort) are
//! applied quietly so they do not echo back.

use std::cell::{Cell as StdCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use gtk::prelude::*;
use gtk::{gio, glib};

use egrio_ui::backend::{Event, UiEvent};
use egrio_ui::node::{
    ColumnWidth, KeyedChanges, Row, Selection, SortDirection, Table, TextStyle, Tone,
};
use egrio_ui::order::Move;
use egrio_ui::reconcile::NodeId;

use super::cells::CellView;
use super::keyed::{self, key_of};
use super::widgets::Post;
use super::{drag, style};

/// The space between two cells of a list's row.
const CELL_SPACING: i32 = 8;

struct State {
    id: NodeId,
    post: Post,
    table: RefCell<Table>,
    /// Each row's place among the interface's rows, by key.
    places: RefCell<HashMap<String, usize>>,
    store: gio::ListStore,
    selection: RefCell<gtk::SelectionModel>,
    /// Set while the interface itself changes the view.
    quiet: StdCell<bool>,
    /// The widgets showing each row now: a cell of a table's row, or a
    /// list's whole row.
    bound: RefCell<HashMap<String, Vec<glib::WeakRef<gtk::Widget>>>>,
}

impl State {
    fn send(&self, event: Event) {
        (self.post)(UiEvent::Node { id: self.id, event });
    }

    fn quietly(&self, change: impl FnOnce()) {
        let previous = self.quiet.replace(true);
        change();
        self.quiet.set(previous);
    }

    fn key_at(&self, position: u32) -> Option<String> {
        key_of(&self.store.item(position)?)
    }

    fn selected_keys(&self) -> Vec<String> {
        let selection = self.selection.borrow().selection();
        (0..selection.size() as u32)
            .filter_map(|index| self.key_at(selection.nth(index)))
            .collect()
    }

    /// Draws a bound widget with the current content of its row.
    fn render(&self, widget: &gtk::Widget, key: &str) {
        let table = self.table.borrow();
        let Some(row) = self
            .places
            .borrow()
            .get(key)
            .and_then(|place| table.rows.get(*place))
        else {
            return;
        };
        render(widget, &table, &row);
    }

    fn bind(&self, widget: &gtk::Widget, key: &str) {
        self.bound
            .borrow_mut()
            .entry(key.to_owned())
            .or_default()
            .push(widget.downgrade());
        self.render(widget, key);
    }

    fn unbind(&self, widget: &gtk::Widget, key: &str) {
        let mut bound = self.bound.borrow_mut();
        if let Some(widgets) = bound.get_mut(key) {
            widgets.retain(|weak| weak.upgrade().is_some_and(|other| &other != widget));
            if widgets.is_empty() {
                bound.remove(key);
            }
        }
    }
}

/// The rows are dragged to another place where the table lets them move
/// ([`drag`]).
impl drag::Movable for State {
    fn shown(&self) -> Option<drag::Shown> {
        self.table.borrow().on_move.as_ref()?;
        let places = self.places.borrow();
        let row = |(key, cells): (&String, &Vec<glib::WeakRef<gtk::Widget>>)| {
            // A row the list keeps outside its view is not mapped, and it is
            // not moved with the others: its bounds are where it last showed
            // (`gtk_list_base_size_allocate_child`).
            let cell = cells
                .iter()
                .filter_map(glib::WeakRef::upgrade)
                .find(gtk::Widget::is_mapped)?;
            // The row is the list's child that holds the cell ("CSS nodes"
            // of `GtkListView`): it spans the gaps between the columns.
            let list = cell.ancestor(gtk::ListBase::static_type())?;
            let mut row = cell;
            while row.parent()? != list {
                row = row.parent()?;
            }
            Some((*places.get(key)?, row))
        };
        Some(drag::Shown {
            items: self.bound.borrow().iter().filter_map(row).collect(),
            spacing: 0.0,
            fixed: 0,
        })
    }

    /// A selected row takes the rest of the selection with it.
    fn taken(&self, place: usize) -> Vec<String> {
        let Some(key) = self.key_at(place as u32) else {
            return Vec::new();
        };
        let selected = self.selected_keys();
        if selected.contains(&key) {
            selected
        } else {
            vec![key]
        }
    }

    fn moved(&self, moved: Move) {
        self.send(Event::Moved(moved));
    }
}

/// Draws a table cell or a list row from `row`.
fn render(widget: &gtk::Widget, table: &Table, row: &Row) {
    let cells: Vec<CellView> = match widget.downcast_ref::<CellView>() {
        Some(cell) => vec![cell.clone()],
        None => {
            let mut cells = Vec::new();
            let mut child = widget.first_child();
            while let Some(widget) = child {
                child = widget.next_sibling();
                if let Ok(cell) = widget.downcast::<CellView>() {
                    cells.push(cell);
                }
            }
            cells
        }
    };
    for cell in cells {
        let column = cell.column();
        if let (Some(content), Some(spec)) = (row.cells.get(column), table.columns.get(column)) {
            cell.render(content, spec.align);
        }
    }
}

enum View {
    Columns {
        view: gtk::ColumnView,
        columns: Vec<gtk::ColumnViewColumn>,
    },
    List(gtk::ListView),
}

pub struct TableHost {
    root: gtk::Overlay,
    scroll: gtk::ScrolledWindow,
    /// Built again when the columns, the header or the row height change.
    view: RefCell<View>,
    empty: gtk::Label,
    state: Rc<State>,
}

/// The view for a table's columns, header and row height, in `scroll`.
fn build_view(
    state: &Rc<State>,
    props: &Table,
    selection: &gtk::SelectionModel,
    scroll: &gtk::ScrolledWindow,
) -> View {
    let view = if props.header {
        scroll.set_policy(gtk::PolicyType::Automatic, gtk::PolicyType::Automatic);
        column_view(state, props, selection)
    } else {
        scroll.set_policy(gtk::PolicyType::Never, gtk::PolicyType::Automatic);
        list_view(state, selection)
    };
    match &view {
        View::Columns { view, .. } => scroll.set_child(Some(view)),
        View::List(view) => scroll.set_child(Some(view)),
    }
    view
}

impl TableHost {
    pub fn new(id: NodeId, props: &Table, post: Post) -> Self {
        let store = gio::ListStore::new::<glib::BoxedAnyObject>();
        let selection = selection_model(props.selection, &store);
        let state = Rc::new(State {
            id,
            post,
            table: RefCell::new(props.clone()),
            places: RefCell::new(HashMap::new()),
            store,
            selection: RefCell::new(selection.clone()),
            quiet: StdCell::new(false),
            bound: RefCell::new(HashMap::new()),
        });
        watch_selection(&state, &selection);
        let scroll = gtk::ScrolledWindow::new();
        let view = RefCell::new(build_view(&state, props, &selection, &scroll));
        let empty = style::label("", TextStyle::Body, Tone::Muted);
        empty.set_halign(gtk::Align::Center);
        empty.set_valign(gtk::Align::Center);
        empty.set_can_target(false);
        let root = gtk::Overlay::new();
        root.set_child(Some(&scroll));
        root.add_overlay(&empty);
        drag::attach(&root, &scroll, &state);
        let host = Self {
            root,
            scroll,
            view,
            empty,
            state,
        };
        host.state.quietly(|| host.reload(props));
        host.apply_sort(props);
        host.apply_selection(props);
        host.show_empty(props, None);
        host
    }

    pub fn widget(&self) -> gtk::Widget {
        self.root.clone().upcast()
    }

    pub fn update(&self, props: &Table) {
        let old = self.state.table.replace(props.clone());
        if old.selection != props.selection {
            let selection = selection_model(props.selection, &self.state.store);
            watch_selection(&self.state, &selection);
            match &*self.view.borrow() {
                View::Columns { view, .. } => view.set_model(Some(&selection)),
                View::List(view) => view.set_model(Some(&selection)),
            }
            *self.state.selection.borrow_mut() = selection;
        }
        // New columns, a header that comes or goes or another row height
        // make a new view, whose rows draw themselves as they show.
        let rebuilt = old.columns != props.columns
            || old.header != props.header
            || old.row_height != props.row_height;
        if rebuilt {
            self.state.bound.borrow_mut().clear();
            let selection = self.state.selection.borrow().clone();
            *self.view.borrow_mut() = build_view(&self.state, props, &selection, &self.scroll);
        }
        if !rebuilt && !props.rows.identical(&old.rows) && props.rows.same_indexed_order(&old.rows)
        {
            self.redraw_bound();
        } else {
            match props.row_changes(&old) {
                KeyedChanges::None => {}
                KeyedChanges::Edit {
                    removed,
                    inserted,
                    changed,
                } => {
                    // Rows keep their places unless one left or came.
                    if !(removed.is_empty() && inserted.is_empty()) {
                        self.index(props);
                    }
                    self.state.quietly(|| {
                        for index in removed.iter().rev() {
                            self.state.store.remove(*index as u32);
                        }
                        for index in &inserted {
                            self.state
                                .store
                                .insert(*index as u32, &keyed::object(&props.rows.key(*index)));
                        }
                    });
                    // Rows off screen have no widgets and cost nothing.
                    let bound = self.state.bound.borrow().clone();
                    for index in changed {
                        let key = props.rows.key(index);
                        for widget in bound.get(key.as_ref()).into_iter().flatten() {
                            if let Some(widget) = widget.upgrade() {
                                self.state.render(&widget, &key);
                            }
                        }
                    }
                }
                KeyedChanges::Reload => self.state.quietly(|| self.reload(props)),
            }
        }
        if old.sort != props.sort || rebuilt {
            self.apply_sort(props);
        }
        self.apply_selection(props);
        self.show_empty(props, Some(&old));
    }

    fn index(&self, props: &Table) {
        *self.state.places.borrow_mut() = props
            .rows
            .keys()
            .enumerate()
            .map(|(place, key)| (key.into_owned(), place))
            .collect();
    }

    /// Fills the rows in again where they are ([`keyed::reorder`]): the
    /// widgets on screen draw the rows now at their places, so the view
    /// keeps its offset and the keyboard focus its place.
    fn reload(&self, props: &Table) {
        let keys: Vec<_> = props.rows.keys().collect();
        let places = self.state.places.take();
        self.index(props);
        keyed::reorder(&self.state.store, &self.state.bound, &places, &keys);
        self.redraw_bound();
    }

    fn redraw_bound(&self) {
        let bound = self.state.bound.borrow().clone();
        for (key, widgets) in bound {
            for widget in widgets.iter().filter_map(glib::WeakRef::upgrade) {
                self.state.render(&widget, &key);
            }
        }
    }

    fn apply_sort(&self, props: &Table) {
        let shown = self.view.borrow();
        let View::Columns { view, columns } = &*shown else {
            return;
        };
        self.state.quietly(|| match props.sort {
            Some((index, direction)) => view.sort_by_column(
                columns.get(index),
                match direction {
                    SortDirection::Ascending => gtk::SortType::Ascending,
                    SortDirection::Descending => gtk::SortType::Descending,
                },
            ),
            None => view.sort_by_column(None, gtk::SortType::Ascending),
        });
    }

    /// Selects the rows the interface names, if the view's own selection
    /// differs.
    fn apply_selection(&self, props: &Table) {
        let current: HashSet<String> = self.state.selected_keys().into_iter().collect();
        let wanted: HashSet<String> = props.selected.iter().cloned().collect();
        if current == wanted {
            return;
        }
        let places = self.state.places.borrow();
        let selected = gtk::Bitset::new_empty();
        for key in &props.selected {
            if let Some(place) = places.get(key) {
                selected.add(*place as u32);
            }
        }
        let all = gtk::Bitset::new_range(0, self.state.store.n_items());
        let model = self.state.selection.borrow().clone();
        self.state
            .quietly(|| match model.downcast_ref::<gtk::SingleSelection>() {
                Some(single) => single.set_selected(match selected.size() {
                    0 => gtk::INVALID_LIST_POSITION,
                    _ => selected.nth(0),
                }),
                None => {
                    model.set_selection(&selected, &all);
                }
            });
    }

    fn show_empty(&self, props: &Table, old: Option<&Table>) {
        let empty = props.rows.is_empty();
        if old.is_none_or(|old| old.rows.is_empty() != empty || old.empty != props.empty) {
            self.empty
                .set_text(props.empty.as_deref().filter(|_| empty).unwrap_or(""));
            self.empty.set_visible(empty && props.empty.is_some());
        }
    }
}

fn selection_model(selection: Selection, store: &gio::ListStore) -> gtk::SelectionModel {
    match selection {
        Selection::Single => {
            let single = gtk::SingleSelection::new(Some(store.clone()));
            single.set_autoselect(false);
            single.set_can_unselect(true);
            single.upcast()
        }
        Selection::Multiple => gtk::MultiSelection::new(Some(store.clone())).upcast(),
    }
}

fn watch_selection(state: &Rc<State>, selection: &gtk::SelectionModel) {
    let weak = Rc::downgrade(state);
    selection.connect_selection_changed(move |_, _, _| {
        let Some(state) = weak.upgrade() else { return };
        if !state.quiet.get() {
            state.send(Event::RowsSelected(state.selected_keys()));
        }
    });
}

fn column_view(state: &Rc<State>, props: &Table, selection: &gtk::SelectionModel) -> View {
    let view = gtk::ColumnView::new(Some(selection.clone()));
    view.add_css_class("data-table");
    view.add_css_class("egrio-table");
    view.set_reorderable(false);
    view.set_show_row_separators(false);
    view.set_show_column_separators(false);
    let mut columns = Vec::new();
    for (index, spec) in props.columns.iter().enumerate() {
        let factory = factory(state, Some(index));
        let column = gtk::ColumnViewColumn::new(Some(&spec.title), Some(factory));
        match spec.width {
            ColumnWidth::Fixed(width) => column.set_fixed_width(width.round() as i32),
            ColumnWidth::Flexible { min } => {
                column.set_fixed_width(min.round() as i32);
                column.set_expand(true);
            }
        }
        column.set_resizable(false);
        if spec.sortable {
            // The interface sorts the rows; the sorter only marks the
            // column the user chose.
            column.set_sorter(Some(&gtk::CustomSorter::new(|_, _| gtk::Ordering::Equal)));
        }
        view.append_column(&column);
        columns.push(column);
    }
    if let Some(sorter) = view.sorter() {
        let weak = Rc::downgrade(state);
        let columns = columns.clone();
        sorter.connect_changed(move |sorter, _| {
            let Some(state) = weak.upgrade() else { return };
            if state.quiet.get() {
                return;
            }
            let Some(sorter) = sorter.downcast_ref::<gtk::ColumnViewSorter>() else {
                return;
            };
            let chosen = sorter
                .primary_sort_column()
                .and_then(|column| columns.iter().position(|candidate| *candidate == column));
            let sort = chosen.and_then(|index| {
                let native = match sorter.primary_sort_order() {
                    gtk::SortType::Descending => SortDirection::Descending,
                    _ => SortDirection::Ascending,
                };
                state.table.borrow().resolved_sort(index, native)
            });
            state.send(Event::Sort(sort));
        });
    }
    {
        let weak = Rc::downgrade(state);
        view.connect_activate(move |_, position| {
            let Some(state) = weak.upgrade() else { return };
            if let Some(key) = state.key_at(position) {
                state.send(Event::RowActivated(key));
            }
        });
    }
    View::Columns { view, columns }
}

fn list_view(state: &Rc<State>, selection: &gtk::SelectionModel) -> View {
    let view = gtk::ListView::new(Some(selection.clone()), Some(factory(state, None)));
    view.add_css_class("navigation-sidebar");
    let weak = Rc::downgrade(state);
    view.connect_activate(move |_, position| {
        let Some(state) = weak.upgrade() else { return };
        if let Some(key) = state.key_at(position) {
            state.send(Event::RowActivated(key));
        }
    });
    View::List(view)
}

/// The factory for one column's cells, or for a list's whole rows.
fn factory(state: &Rc<State>, column: Option<usize>) -> gtk::SignalListItemFactory {
    let factory = gtk::SignalListItemFactory::new();
    {
        let weak = Rc::downgrade(state);
        factory.connect_setup(move |_, item| {
            let (Some(state), Some(item)) = (weak.upgrade(), item.downcast_ref::<gtk::ListItem>())
            else {
                return;
            };
            let widget: gtk::Widget = match column {
                Some(column) => CellView::new(column).upcast(),
                None => list_row(&state.table.borrow()).upcast(),
            };
            widget.set_size_request(-1, state.table.borrow().row_height.round() as i32);
            item.set_child(Some(&widget));
        });
    }
    {
        let weak = Rc::downgrade(state);
        factory.connect_bind(move |_, item| {
            let (Some(state), Some(item)) = (weak.upgrade(), item.downcast_ref::<gtk::ListItem>())
            else {
                return;
            };
            if let (Some(widget), Some(key)) = (item.child(), item.item().and_then(|o| key_of(&o)))
            {
                state.bind(&widget, &key);
            }
        });
    }
    {
        let weak = Rc::downgrade(state);
        factory.connect_unbind(move |_, item| {
            let (Some(state), Some(item)) = (weak.upgrade(), item.downcast_ref::<gtk::ListItem>())
            else {
                return;
            };
            if let (Some(widget), Some(key)) = (item.child(), item.item().and_then(|o| key_of(&o)))
            {
                state.unbind(&widget, &key);
            }
        });
    }
    factory
}

/// A list's row: one cell per column, the fixed ones at their width and the
/// flexible ones sharing the rest.
fn list_row(table: &Table) -> gtk::Box {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, CELL_SPACING);
    for (index, spec) in table.columns.iter().enumerate() {
        let cell = CellView::new(index);
        match spec.width {
            ColumnWidth::Fixed(width) => {
                cell.set_size_request(width.round() as i32, -1);
                cell.set_hexpand(false);
            }
            ColumnWidth::Flexible { min } => {
                cell.set_size_request(min.round() as i32, -1);
                cell.set_hexpand(true);
            }
        }
        row.append(&cell);
    }
    row
}
