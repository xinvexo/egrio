//! The component tree a window's view returns: Egrio's own components, their
//! properties and the messages their events produce. The set is closed and
//! serves Egrio's pages only; a page that needs a new element adds a
//! component here and every backend implements it once.
//!
//! A handler never takes part in comparison: two handlers are always equal,
//! so a new closure causes no patch, and an event runs the handler of the
//! newest tree.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::ops::Range;
use std::rc::Rc;
use std::sync::Arc;

use crate::msg::Msg;
use crate::order::Move;
use crate::text::Lang;

/// Turns an event's value into a message.
pub struct Handler<T>(Rc<dyn Fn(T) -> Msg>);

impl<T> Handler<T> {
    pub fn new(map: impl Fn(T) -> Msg + 'static) -> Self {
        Self(Rc::new(map))
    }

    pub fn call(&self, value: T) -> Msg {
        (self.0)(value)
    }
}

impl Handler<()> {
    /// A handler that always sends `msg`.
    pub fn send(msg: Msg) -> Self {
        Self::new(move |()| msg.clone())
    }
}

impl<T> Clone for Handler<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> PartialEq for Handler<T> {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl<T> fmt::Debug for Handler<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Handler")
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    /// Identity among siblings: keyed children keep their native control when
    /// they move; unkeyed children match by position.
    pub key: Option<String>,
    pub attrs: Attrs,
    pub kind: Kind,
    pub children: Vec<Node>,
}

/// Layout and help that any component takes.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Attrs {
    /// Takes the space left along the parent stack's axis.
    pub grow: bool,
    pub width: Option<f64>,
    pub height: Option<f64>,
    pub tooltip: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    /// Children in a line.
    Stack(Stack),
    /// A content surface; its children stack vertically inside.
    Card(Card),
    /// Two panes side by side: the first child leads, the second takes the rest.
    Split(Split),
    /// Flexible empty space in a stack.
    Spacer,
    /// A thin line across a vertical stack, between two of its parts.
    Separator,
    Text(Text),
    Badge(Badge),
    /// A symbol in a tone.
    Symbol(Symbol),
    /// A country or region flag from an egress lookup (`emoji` on macOS/Linux,
    /// vector `svg` on Windows, falling back to [`Icon::Globe`]).
    Flag(Flag),
    Button(Button),
    Segmented(Segmented),
    /// A line of label and value pairs summing up the content around it.
    Facts(Facts),
    /// Labelled values in a grid, the label above its value.
    Fields(Fields),
    Table(Table),
    /// Log lines as one text to read, select across and copy from.
    Log(Log),
    /// Tiles of one size in rows across the width.
    Tiles(Tiles),
    Chart(Chart),
    Spinner,
    /// What an empty or unavailable view shows instead of its content.
    Placeholder(Placeholder),
    /// A vertical scroll area around its one child, which keeps its natural
    /// height and scrolls once it is taller than the area.
    Scroll,
    /// An on/off switch.
    Switch(Switch),
    /// One choice from a short list, shown as the chosen option.
    Select(Select),
    /// A text field: it reports every edit; its value is written back only
    /// when the interface's value differs from the last one it reported, so
    /// an input method's composition is never interrupted.
    TextField(TextField),
    /// A text field in the platform's search look, with a button that
    /// clears it; it reports and is written back like a text field.
    SearchField(TextField),
    /// Plain text over many lines in a monospaced font, a document the user
    /// writes; it reports and is written back like a text field.
    TextEditor(TextEditor),
    /// A button that opens a panel beside it, its one child the panel's
    /// content; the panel closes when the user clicks elsewhere or presses
    /// Esc. Whether it is open is the platform's to keep.
    Popover(Popover),
    /// A titled group of setting rows on one surface; its children are rows.
    Group(Group),
    /// A setting: its name and explanation, its children (the controls) at
    /// the end.
    SettingRow(SettingRow),
}

impl Kind {
    pub(crate) fn same_component(&self, other: &Self) -> bool {
        match (self, other) {
            // A stack's line and where its children sit come from its axis
            // and alignment, so changing either makes another stack.
            (Kind::Stack(old), Kind::Stack(new)) => old.axis == new.axis && old.align == new.align,
            _ => std::mem::discriminant(self) == std::mem::discriminant(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Axis {
    Vertical,
    Horizontal,
}

/// Where children sit across the stack's axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrossAlign {
    Start,
    Center,
    End,
    /// Children take the stack's whole width (vertical) or height (horizontal).
    Fill,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Stack {
    pub axis: Axis,
    pub spacing: f64,
    pub align: CrossAlign,
    /// Space between the stack's edges and its children.
    pub padding: Padding,
}

/// Space inside a component's edges: at its sides and at its top and bottom.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Padding {
    pub horizontal: f64,
    pub vertical: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Card {
    /// Padding inside the surface; zero for a list that runs to its edges.
    pub padding: f64,
    pub spacing: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Split {
    /// The leading pane's width.
    pub leading: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextStyle {
    /// A page or card heading.
    Heading,
    Body,
    /// A compact proportional value matching `Mono`'s 12pt height in dense cards.
    Compact,
    /// Small explanatory or secondary text.
    Caption,
    /// A large figure, such as a rate.
    Figure,
    Mono,
}

/// The meaning a color carries; each backend maps it to its platform's colors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tone {
    Default,
    Muted,
    Faint,
    Accent,
    Success,
    Warning,
    Danger,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Text {
    pub text: String,
    pub style: TextStyle,
    pub tone: Tone,
    /// Whether it wraps onto as many lines as its text needs; otherwise it
    /// takes one, cut with an ellipsis when its text needs more.
    pub wraps: bool,
    pub selectable: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Badge {
    pub text: String,
    pub tone: Tone,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Symbol {
    pub icon: Icon,
    pub tone: Tone,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flag {
    pub emoji: Option<String>,
    pub svg: Option<Image>,
}

/// Symbols a component may show; each backend maps them to its platform's
/// symbol set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Icon {
    Activity,
    Nodes,
    Profiles,
    Rules,
    Connections,
    Logs,
    Settings,
    Download,
    Upload,
    Clear,
    Close,
    /// Stopping an active connection.
    Stop,
    Warning,
    Messages,
    App,
    Globe,
    /// TUN mode's one-time environment.
    Wrench,
    Add,
    Edit,
    Reapply,
    Delete,
    /// A latency test.
    Zap,
    /// Where traffic would go.
    Route,
    /// Fetching something again.
    Refresh,
    /// Counts starting from zero again.
    ResetCount,
    /// Copying text to the system clipboard.
    Copy,
    /// The one of a set in use.
    Check,
}

/// A dialog's keys: Return presses its default button, Esc its cancel button,
/// and Dismiss presses a single-button alert on either Return or Esc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonKey {
    Return,
    Escape,
    Dismiss,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonStyle {
    Primary,
    Secondary,
    /// No bezel until hovered, for toolbars and card corners.
    Plain,
    Destructive,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Button {
    pub label: Option<String>,
    pub icon: Option<Icon>,
    /// The color of its symbol.
    pub tone: Tone,
    pub style: ButtonStyle,
    /// The key that presses it in a dialog.
    pub key: Option<ButtonKey>,
    pub enabled: bool,
    /// Work it started is running: it shows progress and takes no presses.
    pub busy: bool,
    pub on_press: Option<Handler<()>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Segmented {
    pub options: Vec<String>,
    pub selected: Option<usize>,
    pub enabled: bool,
    pub on_select: Option<Handler<usize>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Fact {
    pub label: String,
    pub value: String,
    pub mono: bool,
    /// Something about the value needs attention: a warning mark beside it,
    /// with this explanation as its tooltip.
    pub warning: Option<String>,
}

impl Fact {
    /// Updates `self` to `next` (assuming matching shape), invoking only the
    /// callbacks whose corresponding fields changed.
    pub fn try_update_from<E>(
        &mut self,
        next: &Fact,
        set_label: impl FnOnce(&str) -> Result<(), E>,
        set_value: impl FnOnce(&str) -> Result<(), E>,
        set_warning: impl FnOnce(&str) -> Result<(), E>,
    ) -> Result<(), E> {
        if next.label != self.label {
            set_label(&next.label)?;
        }
        if next.value != self.value {
            set_value(&next.value)?;
        }
        if let Some(warning) = next.warning.as_deref() {
            if next.warning != self.warning {
                set_warning(warning)?;
            }
        }
        self.clone_from(next);
        Ok(())
    }

    /// Infallible counterpart to [`Self::try_update_from`].
    pub fn update_from(
        &mut self,
        next: &Fact,
        set_label: impl FnOnce(&str),
        set_value: impl FnOnce(&str),
        set_warning: impl FnOnce(&str),
    ) {
        let Ok(()) = self.try_update_from::<std::convert::Infallible>(
            next,
            |label| {
                set_label(label);
                Ok(())
            },
            |value| {
                set_value(value);
                Ok(())
            },
            |warning| {
                set_warning(warning);
                Ok(())
            },
        );
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Facts {
    pub items: Vec<Fact>,
}

impl Facts {
    /// Whether `shown` has the same number of items with the same monospaced
    /// and warning slots, so a backend can update text and tooltips in place.
    pub fn same_shape<'a>(&self, shown: impl ExactSizeIterator<Item = &'a Fact>) -> bool {
        shown.len() == self.items.len()
            && shown.zip(&self.items).all(|(old, new)| {
                old.mono == new.mono && old.warning.is_some() == new.warning.is_some()
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub label: String,
    /// One line each; several for a field with more than one value.
    pub values: Vec<String>,
    pub mono: bool,
    /// Spans the whole row and wraps, for long text.
    pub wide: bool,
}

impl Field {
    /// Updates `self` to `next` (assuming matching shape), invoking only the
    /// callbacks whose label or value lines changed.
    pub fn try_update_from<E>(
        &mut self,
        next: &Field,
        set_label: impl FnOnce(&str) -> Result<(), E>,
        mut set_value: impl FnMut(usize, &str) -> Result<(), E>,
    ) -> Result<(), E> {
        if next.label != self.label {
            set_label(&next.label)?;
        }
        for (index, (old, new)) in self.values.iter().zip(&next.values).enumerate() {
            if old != new {
                set_value(index, new)?;
            }
        }
        self.clone_from(next);
        Ok(())
    }

    /// Infallible counterpart to [`Self::try_update_from`].
    pub fn update_from(
        &mut self,
        next: &Field,
        set_label: impl FnOnce(&str),
        mut set_value: impl FnMut(usize, &str),
    ) {
        let Ok(()) = self.try_update_from::<std::convert::Infallible>(
            next,
            |label| {
                set_label(label);
                Ok(())
            },
            |index, value| {
                set_value(index, value);
                Ok(())
            },
        );
    }
}

/// Grid coordinates and column span of one [`Field`] inside [`Fields`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldPlacement<'a> {
    pub field: &'a Field,
    pub row: usize,
    pub column: usize,
    pub span: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Fields {
    pub columns: usize,
    pub items: Vec<Field>,
}

impl Fields {
    /// Effective number of columns in the grid (at least 1).
    pub fn grid_columns(&self) -> usize {
        self.columns.max(1)
    }

    /// Whether `shown` at `columns` has the same grid layout, font, wrapping
    /// and value line counts per field.
    pub fn same_shape<'a>(
        &self,
        columns: usize,
        shown: impl ExactSizeIterator<Item = &'a Field>,
    ) -> bool {
        columns == self.grid_columns()
            && shown.len() == self.items.len()
            && shown.zip(&self.items).all(|(old, new)| {
                old.wide == new.wide && old.mono == new.mono && old.values.len() == new.values.len()
            })
    }

    /// Row, column and column-span placement of every field across
    /// [`Self::grid_columns`]; a `wide` field starts on column 0 of its own row
    /// and spans all columns.
    pub fn placements(&self) -> Vec<FieldPlacement<'_>> {
        let columns = self.grid_columns();
        let mut placements = Vec::with_capacity(self.items.len());
        let (mut row, mut column) = (0usize, 0usize);
        for field in &self.items {
            if field.wide && column > 0 {
                row += 1;
                column = 0;
            }
            let span = if field.wide { columns } else { 1 };
            placements.push(FieldPlacement {
                field,
                row,
                column,
                span,
            });
            column += span;
            if column >= columns {
                row += 1;
                column = 0;
            }
        }
        placements
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDirection {
    Ascending,
    Descending,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ColumnWidth {
    Fixed(f64),
    /// Takes the width the fixed columns leave, never less than `min`.
    Flexible {
        min: f64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnAlign {
    Leading,
    Trailing,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Column {
    pub title: String,
    pub width: ColumnWidth,
    pub align: ColumnAlign,
    pub sortable: bool,
}

impl Column {
    /// Default sort direction when clicking an unsorted column: trailing
    /// (numeric) columns sort largest-first (`Descending`); leading columns
    /// sort `Ascending`.
    pub fn initial_sort_direction(&self) -> SortDirection {
        match self.align {
            ColumnAlign::Leading => SortDirection::Ascending,
            ColumnAlign::Trailing => SortDirection::Descending,
        }
    }
}

/// A table cell's content; a backend draws each kind the same way in every
/// row, so rows of a few thousand stay cheap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cell {
    Text {
        text: String,
        tone: Tone,
        mono: bool,
    },
    Badge {
        text: String,
        tone: Tone,
    },
    /// A colored dot before the text.
    Status {
        text: String,
        tone: Tone,
    },
    /// An app icon (or `fallback` without one) before the name.
    Process {
        name: String,
        icon: Option<Image>,
        fallback: Icon,
    },
    /// Right-aligned, with figures of equal width.
    Number(String),
    /// A title over a secondary line, with an optional figure at the end.
    TwoLine {
        title: String,
        detail: String,
        icon: Option<Image>,
        fallback: Icon,
        trailing: String,
        /// The figure's color.
        trailing_tone: Tone,
    },
    /// Cells in one column: the first at its start, cut where it meets the
    /// rest, the others, its tags, side by side at its end.
    Inline(Vec<Cell>),
}

/// A PNG image, compared by identity: the same `Arc` is the same image.
#[derive(Debug, Clone)]
pub struct Image(pub Arc<[u8]>);

impl PartialEq for Image {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Image {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// Unique among the table's rows.
    pub key: String,
    pub cells: Vec<Cell>,
}

/// Ordinary pages keep their rendered rows. Large indexed lists keep source
/// positions and render a row only when a native view asks for its cells.
#[derive(Clone, Debug)]
pub enum TableRows {
    Stored(Rc<Vec<Rc<Row>>>),
    Indexed(Rc<IndexedRows>),
}

pub struct IndexedRows {
    places: Rc<[usize]>,
    key: fn(usize) -> String,
    parse: fn(&str) -> Option<usize>,
    render: Rc<dyn Fn(usize) -> Row>,
    // AppKit and GTK ask for several cells of a row in succession.
    last: std::cell::RefCell<Option<(usize, Rc<Row>)>>,
}

impl fmt::Debug for IndexedRows {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IndexedRows")
            .field("len", &self.places.len())
            .finish()
    }
}

impl Default for TableRows {
    fn default() -> Self {
        Self::Stored(Rc::default())
    }
}

impl From<Rc<Vec<Rc<Row>>>> for TableRows {
    fn from(rows: Rc<Vec<Rc<Row>>>) -> Self {
        Self::Stored(rows)
    }
}

impl TableRows {
    pub fn indexed(
        places: Rc<[usize]>,
        key: fn(usize) -> String,
        parse: fn(&str) -> Option<usize>,
        render: impl Fn(usize) -> Row + 'static,
    ) -> Self {
        Self::Indexed(Rc::new(IndexedRows {
            places,
            key,
            parse,
            render: Rc::new(render),
            last: Default::default(),
        }))
    }

    pub fn len(&self) -> usize {
        match self {
            Self::Stored(rows) => rows.len(),
            Self::Indexed(rows) => rows.places.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn get(&self, index: usize) -> Option<Rc<Row>> {
        match self {
            Self::Stored(rows) => rows.get(index).cloned(),
            Self::Indexed(rows) => {
                let place = *rows.places.get(index)?;
                let mut last = rows.last.borrow_mut();
                if let Some((cached, row)) = last.as_ref() {
                    if *cached == place {
                        return Some(row.clone());
                    }
                }
                let row = Rc::new((rows.render)(place));
                *last = Some((place, row.clone()));
                Some(row)
            }
        }
    }

    pub fn key(&self, index: usize) -> std::borrow::Cow<'_, str> {
        match self {
            Self::Stored(rows) => rows[index].key.as_str().into(),
            Self::Indexed(rows) => (rows.key)(rows.places[index]).into(),
        }
    }
    pub fn keys(&self) -> impl ExactSizeIterator<Item = std::borrow::Cow<'_, str>> {
        (0..self.len()).map(|i| self.key(i))
    }
    pub fn iter(&self) -> impl ExactSizeIterator<Item = Rc<Row>> + '_ {
        (0..self.len()).map(|i| self.get(i).unwrap())
    }
    pub fn identical(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Stored(a), Self::Stored(b)) => Rc::ptr_eq(a, b),
            (Self::Indexed(a), Self::Indexed(b)) => Rc::ptr_eq(a, b),
            _ => false,
        }
    }
    pub fn same_indexed_order(&self, other: &Self) -> bool {
        matches!((self,other), (Self::Indexed(a),Self::Indexed(b)) if Rc::ptr_eq(&a.places,&b.places))
    }
    pub fn index_of(&self, key: &str) -> Option<usize> {
        match self {
            Self::Stored(rows) => rows.iter().position(|row| row.key == key),
            Self::Indexed(rows) => {
                let place = (rows.parse)(key)?;
                rows.places.iter().position(|p| *p == place)
            }
        }
    }

    /// A virtualized container can still carry its old index during a move.
    pub fn row_for_key(&self, key: &str, hinted: Option<usize>) -> Option<Rc<Row>> {
        let index = hinted
            .filter(|&i| i < self.len() && self.key(i) == key)
            .or_else(|| self.index_of(key))?;
        self.get(index)
    }
    /// WinUI moves its own items before reporting the drop.
    pub fn reordered(&self, keys: &[String]) -> Self {
        match self {
            Self::Stored(rows) => {
                let by_key: HashMap<_, _> =
                    rows.iter().map(|row| (row.key.as_str(), row)).collect();
                Self::Stored(Rc::new(
                    keys.iter()
                        .filter_map(|key| by_key.get(key.as_str()).map(|row| Rc::clone(row)))
                        .collect(),
                ))
            }
            Self::Indexed(rows) => Self::Indexed(Rc::new(IndexedRows {
                places: keys.iter().filter_map(|key| (rows.parse)(key)).collect(),
                key: rows.key,
                parse: rows.parse,
                render: rows.render.clone(),
                last: Default::default(),
            })),
        }
    }
    pub fn selected_indexes(&self, selected: &[String]) -> Vec<usize> {
        if selected.is_empty() {
            return Vec::new();
        }
        match self {
            Self::Indexed(rows) => {
                let places: HashSet<_> = selected
                    .iter()
                    .filter_map(|key| (rows.parse)(key))
                    .collect();
                rows.places
                    .iter()
                    .enumerate()
                    .filter_map(|(i, p)| places.contains(p).then_some(i))
                    .collect()
            }
            Self::Stored(rows) => {
                let keys: HashSet<_> = selected.iter().map(String::as_str).collect();
                rows.iter()
                    .enumerate()
                    .filter_map(|(i, row)| keys.contains(row.key.as_str()).then_some(i))
                    .collect()
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    Single,
    Multiple,
}

#[derive(Debug, Clone)]
pub struct Table {
    pub columns: Vec<Column>,
    /// The set and each row are shared: unchanged sets cost one pointer
    /// comparison, and reordered rows keep their rendered cells.
    pub rows: TableRows,
    pub header: bool,
    pub row_height: f64,
    pub selection: Selection,
    /// Keys of the selected rows.
    pub selected: Vec<String>,
    pub sort: Option<(usize, SortDirection)>,
    /// What the table shows while it has no rows.
    pub empty: Option<String>,
    pub on_select: Option<Handler<Vec<String>>>,
    pub on_activate: Option<Handler<String>>,
    pub on_sort: Option<Handler<Option<(usize, SortDirection)>>>,
    /// Rows can be dragged to another place of the order shown.
    pub on_move: Option<Handler<Move>>,
}

impl PartialEq for Table {
    fn eq(&self, other: &Self) -> bool {
        self.rows.identical(&other.rows)
            && self.columns == other.columns
            && self.header == other.header
            && self.row_height == other.row_height
            && self.selection == other.selection
            && self.selected == other.selected
            && self.sort == other.sort
            && self.empty == other.empty
            // Whether rows can be dragged is the backend's to know.
            && self.on_move.is_some() == other.on_move.is_some()
    }
}

/// How the items of a keyed list (a table's rows, a grid's tiles) changed
/// between two renders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyedChanges {
    None,
    /// Items came and went while the items kept stayed in order: remove
    /// `removed` (indexes into the old items), then insert `inserted` and
    /// redraw `changed` (indexes into the new items), each ascending.
    Edit {
        removed: Vec<usize>,
        inserted: Vec<usize>,
        changed: Vec<usize>,
    },
    /// The items kept changed order: reload them all, keeping the selection by key.
    Reload,
}

/// How `new` differs from `old`, items matched by `key` and compared with `same`.
pub fn keyed_changes<T>(
    new: &[T],
    old: &[T],
    key: impl Fn(&T) -> &str,
    same: impl Fn(&T, &T) -> bool,
) -> KeyedChanges {
    if new.len() == old.len() {
        let mut same_keys = true;
        let mut changed = Vec::new();
        for (index, (new_item, old_item)) in new.iter().zip(old.iter()).enumerate() {
            if key(new_item) != key(old_item) {
                same_keys = false;
                break;
            }
            if !same(new_item, old_item) {
                changed.push(index);
            }
        }
        if same_keys {
            return if changed.is_empty() {
                KeyedChanges::None
            } else {
                KeyedChanges::Edit {
                    removed: Vec::new(),
                    inserted: Vec::new(),
                    changed,
                }
            };
        }
    }
    let positions: HashMap<&str, usize> = new
        .iter()
        .enumerate()
        .map(|(index, item)| (key(item), index))
        .collect();
    let mut kept = vec![false; new.len()];
    let (mut removed, mut changed) = (Vec::new(), Vec::new());
    let mut last = None;
    for (index, item) in old.iter().enumerate() {
        let Some(&position) = positions.get(key(item)) else {
            removed.push(index);
            continue;
        };
        if last.is_some_and(|last| position <= last) {
            return KeyedChanges::Reload;
        }
        last = Some(position);
        kept[position] = true;
        if !same(&new[position], item) {
            changed.push(position);
        }
    }
    let inserted: Vec<usize> = (0..new.len()).filter(|index| !kept[*index]).collect();
    if removed.is_empty() && inserted.is_empty() && changed.is_empty() {
        KeyedChanges::None
    } else {
        KeyedChanges::Edit {
            removed,
            inserted,
            changed,
        }
    }
}

impl Table {
    pub fn row_changes(&self, old: &Table) -> KeyedChanges {
        if self.rows.identical(&old.rows) {
            return KeyedChanges::None;
        }
        let (TableRows::Stored(new), TableRows::Stored(old)) = (&self.rows, &old.rows) else {
            return KeyedChanges::Reload;
        };
        keyed_changes(
            new,
            old,
            |row| row.key.as_str(),
            |new, old| Rc::ptr_eq(new, old) || new == old,
        )
    }

    /// Indexes of the rows whose keys appear in `self.selected`, in row order.
    pub fn selected_indexes(&self) -> Vec<usize> {
        self.rows.selected_indexes(&self.selected)
    }

    /// Next `(column, direction)` when a header button for `column` is clicked:
    /// flips the active direction if `column` is already sorted, otherwise
    /// starts at [`Column::initial_sort_direction`].
    pub fn toggled_sort(&self, column: usize) -> Option<(usize, SortDirection)> {
        let col = self.columns.get(column)?;
        if !col.sortable {
            return None;
        }
        let direction = match self.sort {
            Some((sorted, SortDirection::Ascending)) if sorted == column => {
                SortDirection::Descending
            }
            Some((sorted, SortDirection::Descending)) if sorted == column => {
                SortDirection::Ascending
            }
            _ => col.initial_sort_direction(),
        };
        Some((column, direction))
    }

    /// Effective `(column, direction)` when a native sorter reports
    /// `native_direction`, overriding a newly selected trailing column's first
    /// click with [`SortDirection::Descending`].
    pub fn resolved_sort(
        &self,
        column: usize,
        native_direction: SortDirection,
    ) -> Option<(usize, SortDirection)> {
        let col = self.columns.get(column)?;
        if !col.sortable {
            return None;
        }
        let is_new = self.sort.is_none_or(|(sorted, _)| sorted != column);
        let direction = if is_new && col.align == ColumnAlign::Trailing {
            SortDirection::Descending
        } else {
            native_direction
        };
        Some((column, direction))
    }
}

/// Log lines as one text in a monospaced font, which the user reads, selects
/// across and copies from. Every line is as far from the next as any other,
/// whether a new line starts there or a long one goes on, and a line that
/// goes on does so under its message. The view keeps its last line in sight
/// as lines arrive, while it is scrolled to its end.
#[derive(Debug, Clone, Default)]
pub struct Log {
    /// Which of the page's sets of lines these are. Lines of another set
    /// take the place of the ones shown, and the view shows their end.
    pub set: u32,
    /// Oldest first. In a set, lines leave only at the start and come only
    /// at the end. They are shared: unchanged ones cost a pointer
    /// comparison.
    pub lines: Rc<Vec<LogLine>>,
}

impl PartialEq for Log {
    fn eq(&self, other: &Self) -> bool {
        self.set == other.set && Rc::ptr_eq(&self.lines, &other.lines)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    /// Names the line in every set it is part of, and grows from each line
    /// to the next.
    pub seq: u64,
    /// The time, the level and the message, without a line end.
    pub text: String,
    /// The level's color.
    pub tone: Tone,
}

impl LogLine {
    /// Where the time and the level are in the text, and where the message
    /// starts, which is also the column a line goes on under. All the text
    /// before the message is ASCII, so these count its bytes and its
    /// characters alike.
    pub const TIME: Range<usize> = 0..8;
    pub const LEVEL: Range<usize> = 9..14;
    pub const MESSAGE: usize = 15;

    pub fn new(seq: u64, time: &str, level: &str, tone: Tone, message: &str) -> Self {
        Self {
            seq,
            text: format!("{time:<8.8} {level:<5.5} {message}"),
            tone,
        }
    }
}

/// How a log's lines changed between two renders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogChanges {
    None,
    /// The oldest lines left and new ones came at the end: drop the first
    /// `dropped` of the old lines, then add the last `added` of the new.
    Advanced {
        dropped: usize,
        added: usize,
    },
    /// Another set: show the new lines in place of the old.
    Replaced,
}

impl Log {
    pub fn changes(&self, old: &Log) -> LogChanges {
        if self.set != old.set {
            return LogChanges::Replaced;
        }
        if Rc::ptr_eq(&self.lines, &old.lines) {
            return LogChanges::None;
        }
        let (new, old) = (&self.lines[..], &old.lines[..]);
        let dropped = match new.first() {
            Some(first) => old.partition_point(|line| line.seq < first.seq),
            None => old.len(),
        };
        let added = new.len() - (old.len() - dropped);
        if dropped == 0 && added == 0 {
            LogChanges::None
        } else {
            LogChanges::Advanced { dropped, added }
        }
    }
}

/// Tiles of one size in rows that fill the width: as many to a row as fit at
/// `min_width`, sharing the row's width. The backend builds views only for
/// the tiles it shows, as a table does for its rows.
#[derive(Debug, Clone)]
pub struct Tiles {
    /// The set and each tile are shared: unchanged sets cost one pointer
    /// comparison, and unchanged tiles reuse their allocation across updates.
    pub tiles: Rc<Vec<Rc<Tile>>>,
    /// The narrowest a tile gets.
    pub min_width: f64,
    pub height: f64,
    /// What shows while there are no tiles.
    pub empty: Option<String>,
    /// The selected tile carries a check mark after its title, for a choice
    /// in use; without it the accent edge alone marks the one shown.
    pub check: bool,
    /// A pressed tile's key.
    pub on_press: Option<Handler<String>>,
    /// The buttons the tiles that take them show at the end of a row.
    pub buttons: Vec<TileButton>,
    /// Places `buttons` at the end of the second row instead of the first.
    pub buttons_below: bool,
    /// Tiles can be dragged to another place of the order shown, one at a
    /// time.
    pub on_move: Option<Handler<Move>>,
    /// The first tiles keep their places: they are not dragged, and nothing
    /// goes before them.
    pub fixed: usize,
}

/// Tiles compare by identity first, so a page that reuses them costs a
/// pointer comparison, then by content.
impl PartialEq for Tiles {
    fn eq(&self, other: &Self) -> bool {
        (Rc::ptr_eq(&self.tiles, &other.tiles)
            || (self.tiles.len() == other.tiles.len()
                && self
                    .tiles
                    .iter()
                    .zip(other.tiles.iter())
                    .all(|(a, b)| Rc::ptr_eq(a, b) || a == b)))
            && self.min_width == other.min_width
            && self.height == other.height
            && self.empty == other.empty
            && self.buttons == other.buttons
            && self.buttons_below == other.buttons_below
            && self.check == other.check
            // Whether tiles can be dragged is the backend's to know.
            && self.on_move.is_some() == other.on_move.is_some()
            && self.fixed == other.fixed
    }
}

/// A button of a grid's tiles, which takes a press of its own instead of
/// its tile's.
#[derive(Debug, Clone, PartialEq)]
pub struct TileButton {
    /// What it shows. The last button of a tile shows the tile's value in
    /// its place, while the tile has one.
    pub icon: Icon,
    /// Its name and help.
    pub label: String,
    /// The key of the tile whose button was pressed.
    pub on_press: Handler<String>,
}

impl Tiles {
    pub fn tile_changes(&self, old: &Tiles) -> KeyedChanges {
        if Rc::ptr_eq(&self.tiles, &old.tiles) {
            return KeyedChanges::None;
        }
        keyed_changes(
            &self.tiles,
            &old.tiles,
            |tile| tile.key.as_str(),
            |new, old| Rc::ptr_eq(new, old) || new == old,
        )
    }
}

/// One tile: its title and trailing action/value on the top row, over its kind,
/// optional detail, and capability badges on the bottom row.
#[derive(Debug, Clone, PartialEq)]
pub struct Tile {
    /// Unique among the tiles.
    pub key: String,
    pub title: String,
    /// What the tile stands for, at the start of its second line.
    pub kind: String,
    /// After the kind, fainter, cut when it does not fit.
    pub detail: Option<String>,
    /// Compact pills shown after `kind`/`detail` on the second line.
    pub badges: Vec<Badge>,
    pub value: TileValue,
    /// The one of the set in use or shown: drawn with the accent edge, and
    /// a check mark after the title where the grid checks its selection.
    pub selected: bool,
    /// Pressing it reports its key.
    pub pressable: bool,
    /// It ends in the grid's buttons, the last of which is its value.
    pub buttons: bool,
    /// Drawn faded: what it stands for cannot be used.
    pub dimmed: bool,
    pub tooltip: Option<String>,
}

impl Tile {
    /// Combined tooltip text led by `title` when `title_cut` is true, followed
    /// by `tooltip` on a new line when present.
    pub fn combine_tooltip(title: &str, title_cut: bool, tooltip: Option<&str>) -> Option<String> {
        match (title_cut, tooltip) {
            (true, Some(tip)) => Some(format!("{title}\n{tip}")),
            (true, None) => Some(title.to_string()),
            (false, Some(tip)) => Some(tip.to_string()),
            (false, None) => None,
        }
    }

    /// Secondary detail text prefixed with `· ` as displayed after `kind`.
    pub fn formatted_detail(&self) -> Option<String> {
        self.detail.as_deref().map(|detail| format!("· {detail}"))
    }
}

/// The end of a tile's second line.
#[derive(Debug, Clone, PartialEq)]
pub enum TileValue {
    None,
    Text {
        text: String,
        tone: Tone,
    },
    /// Work for the tile is running.
    Progress,
}

/// A path in a 100 × 100 box, y growing downwards; the backend stretches the
/// box to the view's bounds and keeps the stroke width.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Path(pub Vec<PathCommand>);

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PathCommand {
    Move(f64, f64),
    Line(f64, f64),
    Curve {
        control1: (f64, f64),
        control2: (f64, f64),
        to: (f64, f64),
    },
    Close,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Chart {
    pub download_area: Path,
    pub download_line: Path,
    pub upload_area: Path,
    pub upload_line: Path,
    /// What the chart shows, for assistive technologies.
    pub description: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Placeholder {
    pub title: String,
    pub detail: Option<String>,
    /// What the user can do about it: a primary button under the text.
    pub action: Option<PlaceholderAction>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PlaceholderAction {
    pub label: String,
    pub icon: Option<Icon>,
    pub on_press: Handler<()>,
}

impl PlaceholderAction {
    /// Primary [`Button`] specification representing this placeholder action.
    pub fn to_button(&self) -> Button {
        Button {
            label: Some(self.label.clone()),
            icon: self.icon,
            tone: Tone::Default,
            style: ButtonStyle::Primary,
            key: None,
            enabled: true,
            busy: false,
            on_press: Some(self.on_press.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Switch {
    pub on: bool,
    pub enabled: bool,
    pub on_toggle: Option<Handler<bool>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Select {
    pub options: Vec<String>,
    pub selected: Option<usize>,
    pub enabled: bool,
    pub on_select: Option<Handler<usize>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TextField {
    pub value: String,
    pub placeholder: String,
    pub enabled: bool,
    pub on_change: Option<Handler<String>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TextEditor {
    /// The document's text, its lines ending in `\n`; shared with the
    /// interface state, so an unchanged document costs a pointer comparison.
    /// The view holds the text and reports every change of it. It takes
    /// this one when it first shows the document and when `replaced` moves;
    /// at any other time this is a text the view reported, which it may
    /// have moved on from, and the view leaves its own alone.
    pub text: Arc<str>,
    /// Names the document the text is of: another document's text starts a
    /// new history.
    pub(crate) document: u64,
    /// Counts the texts the interface put in for the document (formatted,
    /// reverted, read again). The view takes such a text as one edit the
    /// user can undo.
    pub(crate) replaced: u64,
    /// The language of what the editor says about the text ([`crate::code`]).
    pub lang: Lang,
    pub enabled: bool,
    pub on_change: Option<Handler<String>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Popover {
    pub label: String,
    pub icon: Option<Icon>,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Group {
    pub title: String,
    /// Why the whole group is unavailable, beside its title.
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SettingRow {
    pub label: String,
    pub description: Option<String>,
}

impl Node {
    fn leaf(kind: Kind) -> Self {
        Self {
            key: None,
            attrs: Attrs::default(),
            kind,
            children: Vec::new(),
        }
    }

    pub fn key(mut self, key: impl Into<String>) -> Self {
        self.key = Some(key.into());
        self
    }

    pub fn grow(mut self) -> Self {
        self.attrs.grow = true;
        self
    }

    pub fn width(mut self, width: f64) -> Self {
        self.attrs.width = Some(width);
        self
    }

    pub fn height(mut self, height: f64) -> Self {
        self.attrs.height = Some(height);
        self
    }

    pub fn tooltip(mut self, tooltip: Option<String>) -> Self {
        self.attrs.tooltip = tooltip;
        self
    }

    /// Space inside a stack's edges; only stacks take it.
    pub fn padding(mut self, horizontal: f64, vertical: f64) -> Self {
        match &mut self.kind {
            Kind::Stack(stack) => {
                stack.padding = Padding {
                    horizontal,
                    vertical,
                }
            }
            _ => debug_assert!(false, "padding on a {:?}", self.kind),
        }
        self
    }

    pub fn find_key(&self, key: &str) -> Option<&Self> {
        if self.key.as_deref() == Some(key) {
            return Some(self);
        }
        self.children.iter().find_map(|child| child.find_key(key))
    }
}

pub fn column(spacing: f64, children: Vec<Node>) -> Node {
    stack(Axis::Vertical, spacing, CrossAlign::Fill, children)
}

pub fn row(spacing: f64, children: Vec<Node>) -> Node {
    stack(Axis::Horizontal, spacing, CrossAlign::Center, children)
}

pub fn stack(axis: Axis, spacing: f64, align: CrossAlign, children: Vec<Node>) -> Node {
    Node {
        children,
        ..Node::leaf(Kind::Stack(Stack {
            axis,
            spacing,
            align,
            padding: Padding::default(),
        }))
    }
}

pub fn card(children: Vec<Node>) -> Node {
    Node {
        children,
        ..Node::leaf(Kind::Card(Card {
            padding: 16.0,
            spacing: 12.0,
        }))
    }
}

/// A card around a list, which runs to the card's edges and keeps its own
/// space inside them.
pub fn list_card(list: Node) -> Node {
    Node {
        children: vec![list],
        ..Node::leaf(Kind::Card(Card {
            padding: 0.0,
            spacing: 0.0,
        }))
    }
}

pub fn split(leading: f64, first: Node, second: Node) -> Node {
    Node {
        children: vec![first, second],
        ..Node::leaf(Kind::Split(Split { leading }))
    }
}

pub fn spacer() -> Node {
    Node::leaf(Kind::Spacer).grow()
}

pub fn separator() -> Node {
    Node::leaf(Kind::Separator)
}

pub fn text(text: impl Into<String>, style: TextStyle, tone: Tone) -> Node {
    Node::leaf(Kind::Text(Text {
        text: text.into(),
        style,
        tone,
        wraps: false,
        selectable: false,
    }))
}

pub fn heading(value: impl Into<String>) -> Node {
    text(value, TextStyle::Heading, Tone::Default)
}

pub fn caption(value: impl Into<String>) -> Node {
    text(value, TextStyle::Caption, Tone::Muted)
}

/// Wrapping, selectable text.
pub fn paragraph(value: impl Into<String>, tone: Tone) -> Node {
    Node::leaf(Kind::Text(Text {
        text: value.into(),
        style: TextStyle::Body,
        tone,
        wraps: true,
        selectable: true,
    }))
}

pub fn badge(value: impl Into<String>, tone: Tone) -> Node {
    Node::leaf(Kind::Badge(Badge {
        text: value.into(),
        tone,
    }))
}

pub fn symbol(icon: Icon, tone: Tone) -> Node {
    Node::leaf(Kind::Symbol(Symbol { icon, tone }))
}

pub fn flag(emoji: Option<String>, svg: Option<Image>) -> Node {
    Node::leaf(Kind::Flag(Flag { emoji, svg }))
}

pub fn button(label: impl Into<String>, style: ButtonStyle) -> ButtonBuilder {
    ButtonBuilder(Button {
        label: Some(label.into()),
        icon: None,
        tone: Tone::Default,
        style,
        key: None,
        enabled: true,
        busy: false,
        on_press: None,
    })
}

pub fn icon_button(icon: Icon) -> ButtonBuilder {
    ButtonBuilder(Button {
        label: None,
        icon: Some(icon),
        tone: Tone::Default,
        style: ButtonStyle::Plain,
        key: None,
        enabled: true,
        busy: false,
        on_press: None,
    })
}

pub struct ButtonBuilder(Button);

impl ButtonBuilder {
    pub fn icon(mut self, icon: Icon) -> Self {
        self.0.icon = Some(icon);
        self
    }

    pub fn enabled(mut self, enabled: bool) -> Self {
        self.0.enabled = enabled;
        self
    }

    pub fn tone(mut self, tone: Tone) -> Self {
        self.0.tone = tone;
        self
    }

    pub fn key(mut self, key: ButtonKey) -> Self {
        self.0.key = Some(key);
        self
    }

    pub fn busy(mut self, busy: bool) -> Self {
        self.0.busy = busy;
        self
    }

    pub fn on_press(mut self, msg: Msg) -> Node {
        self.0.on_press = Some(Handler::send(msg));
        Node::leaf(Kind::Button(self.0))
    }
}

pub fn segmented(
    options: Vec<String>,
    selected: Option<usize>,
    enabled: bool,
    on_select: impl Fn(usize) -> Msg + 'static,
) -> Node {
    Node::leaf(Kind::Segmented(Segmented {
        options,
        selected,
        enabled,
        on_select: Some(Handler::new(on_select)),
    }))
}

pub fn facts(items: Vec<Fact>) -> Node {
    Node::leaf(Kind::Facts(Facts { items }))
}

pub fn fact(label: impl Into<String>, value: impl Into<String>) -> Fact {
    Fact {
        label: label.into(),
        value: value.into(),
        mono: false,
        warning: None,
    }
}

pub fn fields(columns: usize, items: Vec<Field>) -> Node {
    Node::leaf(Kind::Fields(Fields { columns, items }))
}

pub fn field(label: impl Into<String>, value: impl Into<String>) -> Field {
    Field {
        label: label.into(),
        values: vec![value.into()],
        mono: false,
        wide: false,
    }
}

pub fn table(table: Table) -> Node {
    Node::leaf(Kind::Table(table))
}

pub fn log(set: u32, lines: Rc<Vec<LogLine>>) -> Node {
    Node::leaf(Kind::Log(Log { set, lines }))
}

pub fn tiles(tiles: Tiles) -> Node {
    Node::leaf(Kind::Tiles(tiles))
}

pub fn chart(chart: Chart) -> Node {
    Node::leaf(Kind::Chart(chart))
}

pub fn spinner() -> Node {
    Node::leaf(Kind::Spinner)
}

pub fn placeholder(title: impl Into<String>, detail: Option<String>) -> Node {
    Node::leaf(Kind::Placeholder(Placeholder {
        title: title.into(),
        detail,
        action: None,
    }))
}

/// A placeholder with a button that does something about it.
pub fn placeholder_with_action(
    title: impl Into<String>,
    label: impl Into<String>,
    icon: Option<Icon>,
    on_press: Msg,
) -> Node {
    Node::leaf(Kind::Placeholder(Placeholder {
        title: title.into(),
        detail: None,
        action: Some(PlaceholderAction {
            label: label.into(),
            icon,
            on_press: Handler::send(on_press),
        }),
    }))
}

pub fn switch(on: bool, enabled: bool, on_toggle: impl Fn(bool) -> Msg + 'static) -> Node {
    Node::leaf(Kind::Switch(Switch {
        on,
        enabled,
        on_toggle: Some(Handler::new(on_toggle)),
    }))
}

pub fn select(
    options: Vec<String>,
    selected: Option<usize>,
    enabled: bool,
    on_select: impl Fn(usize) -> Msg + 'static,
) -> Node {
    Node::leaf(Kind::Select(Select {
        options,
        selected,
        enabled,
        on_select: Some(Handler::new(on_select)),
    }))
}

pub fn text_field(
    value: impl Into<String>,
    placeholder: impl Into<String>,
    enabled: bool,
    on_change: impl Fn(String) -> Msg + 'static,
) -> Node {
    Node::leaf(Kind::TextField(TextField {
        value: value.into(),
        placeholder: placeholder.into(),
        enabled,
        on_change: Some(Handler::new(on_change)),
    }))
}

pub fn search_field(
    value: impl Into<String>,
    placeholder: impl Into<String>,
    on_change: impl Fn(String) -> Msg + 'static,
) -> Node {
    Node::leaf(Kind::SearchField(TextField {
        value: value.into(),
        placeholder: placeholder.into(),
        enabled: true,
        on_change: Some(Handler::new(on_change)),
    }))
}

pub fn text_editor(
    text: Arc<str>,
    document: u64,
    replaced: u64,
    lang: Lang,
    enabled: bool,
    on_change: impl Fn(String) -> Msg + 'static,
) -> Node {
    Node::leaf(Kind::TextEditor(TextEditor {
        text,
        document,
        replaced,
        lang,
        enabled,
        on_change: Some(Handler::new(on_change)),
    }))
}

pub fn popover(label: impl Into<String>, icon: Option<Icon>, enabled: bool, content: Node) -> Node {
    Node {
        children: vec![content],
        ..Node::leaf(Kind::Popover(Popover {
            label: label.into(),
            icon,
            enabled,
        }))
    }
}

pub fn group(title: impl Into<String>, note: Option<String>, rows: Vec<Node>) -> Node {
    Node {
        children: rows,
        ..Node::leaf(Kind::Group(Group {
            title: title.into(),
            note,
        }))
    }
}

pub fn setting_row(
    label: impl Into<String>,
    description: Option<String>,
    controls: Vec<Node>,
) -> Node {
    Node {
        children: controls,
        ..Node::leaf(Kind::SettingRow(SettingRow {
            label: label.into(),
            description,
        }))
    }
}

pub fn scroll(child: Node) -> Node {
    Node {
        children: vec![child],
        ..Node::leaf(Kind::Scroll)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(keys: &[(&str, &str)]) -> Rc<Vec<Rc<Row>>> {
        Rc::new(
            keys.iter()
                .map(|(key, value)| {
                    Rc::new(Row {
                        key: (*key).into(),
                        cells: vec![Cell::Number((*value).into())],
                    })
                })
                .collect(),
        )
    }

    fn table_with(rows: Rc<Vec<Rc<Row>>>) -> Table {
        Table {
            columns: Vec::new(),
            rows: rows.into(),
            header: true,
            row_height: 36.0,
            selection: Selection::Single,
            selected: Vec::new(),
            sort: None,
            empty: None,
            on_select: None,
            on_activate: None,
            on_sort: None,
            on_move: None,
        }
    }

    #[test]
    fn handlers_never_make_two_trees_differ() {
        let first = button("Test", ButtonStyle::Plain).on_press(Msg::ToggleDrawer);
        let second = button("Test", ButtonStyle::Plain).on_press(Msg::CloseDrawer);
        assert_eq!(first, second);
    }

    fn edit(removed: &[usize], inserted: &[usize], changed: &[usize]) -> KeyedChanges {
        KeyedChanges::Edit {
            removed: removed.to_vec(),
            inserted: inserted.to_vec(),
            changed: changed.to_vec(),
        }
    }

    #[test]
    fn row_changes_name_the_rows_to_redraw() {
        let old = table_with(rows(&[("a", "1"), ("b", "2")]));
        assert_eq!(old.clone().row_changes(&old), KeyedChanges::None);
        assert_eq!(
            table_with(rows(&[("a", "1"), ("b", "2")])).row_changes(&old),
            KeyedChanges::None
        );
        assert_eq!(
            table_with(rows(&[("a", "1"), ("b", "3")])).row_changes(&old),
            edit(&[], &[], &[1])
        );
    }

    #[test]
    fn indexed_table_binds_only_the_requested_row_even_with_a_stale_index() {
        let calls = Rc::new(std::cell::Cell::new(0));
        let rendered = calls.clone();
        let rows = TableRows::indexed(
            Rc::from([4, 2, 6]),
            |p| p.to_string(),
            |key| key.parse().ok(),
            move |p| {
                rendered.set(rendered.get() + 1);
                Row {
                    key: p.to_string(),
                    cells: Vec::new(),
                }
            },
        );
        assert_eq!(rows.selected_indexes(&["6".into()]), [2]);
        assert_eq!(calls.get(), 0);
        let row = rows.row_for_key("2", Some(0)).unwrap();
        assert!(Rc::ptr_eq(&row, &rows.row_for_key("2", None).unwrap()));
        assert!(rows.row_for_key("7", Some(1)).is_none());
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn rows_that_come_and_go_are_edits_while_the_rest_keep_their_order() {
        let old = table_with(rows(&[("a", "1"), ("b", "2"), ("c", "3")]));
        assert_eq!(
            table_with(rows(&[("new", "0"), ("a", "1"), ("b", "2"), ("c", "4")])).row_changes(&old),
            edit(&[], &[0], &[3]),
            "a new connection on top, an old one changed"
        );
        assert_eq!(
            table_with(rows(&[("d", "0"), ("a", "1"), ("c", "3")])).row_changes(&old),
            edit(&[1], &[0], &[])
        );
        assert_eq!(
            table_with(rows(&[])).row_changes(&old),
            edit(&[0, 1, 2], &[], &[])
        );
    }

    fn log_of(set: u32, seqs: &[u64]) -> Log {
        Log {
            set,
            lines: Rc::new(
                seqs.iter()
                    .map(|seq| LogLine::new(*seq, "12:00:00", "INFO", Tone::Accent, "message"))
                    .collect(),
            ),
        }
    }

    #[test]
    fn a_log_line_puts_its_message_at_the_same_column_whatever_the_level() {
        for level in ["INFO", "ERROR"] {
            let line = LogLine::new(0, "12:00:00", level, Tone::Accent, "message");
            assert_eq!(&line.text[LogLine::TIME], "12:00:00");
            assert_eq!(line.text[LogLine::LEVEL].trim_end(), level);
            assert_eq!(&line.text[LogLine::MESSAGE..], "message");
        }
    }

    #[test]
    fn a_log_advances_while_lines_leave_its_start_and_come_at_its_end() {
        let old = log_of(0, &[3, 4, 5]);
        assert_eq!(log_of(0, &[3, 4, 5]).changes(&old), LogChanges::None);
        assert_eq!(
            log_of(0, &[3, 4, 5, 6, 7]).changes(&old),
            LogChanges::Advanced {
                dropped: 0,
                added: 2
            }
        );
        assert_eq!(
            log_of(0, &[5, 6]).changes(&old),
            LogChanges::Advanced {
                dropped: 2,
                added: 1
            }
        );
        assert_eq!(
            log_of(0, &[8, 9]).changes(&old),
            LogChanges::Advanced {
                dropped: 3,
                added: 2
            },
            "more new lines than the log keeps"
        );
    }

    #[test]
    fn a_log_of_another_set_is_replaced() {
        let all = log_of(0, &[1, 2, 3, 4, 5]);
        assert_eq!(log_of(1, &[2, 4]).changes(&all), LogChanges::Replaced);
        assert_eq!(
            log_of(1, &[3, 4, 5]).changes(&all),
            LogChanges::Replaced,
            "the other set's lines are the last of this one"
        );
        assert_eq!(
            log_of(1, &[1, 2, 3, 4, 5]).changes(&all),
            LogChanges::Replaced,
            "the other set has the same lines"
        );
    }

    #[test]
    fn rows_that_change_order_reload() {
        let old = table_with(rows(&[("a", "1"), ("b", "2"), ("c", "3")]));
        assert_eq!(
            table_with(rows(&[("b", "2"), ("a", "1"), ("c", "3")])).row_changes(&old),
            KeyedChanges::Reload
        );
        assert_eq!(
            table_with(rows(&[("c", "3"), ("new", "0"), ("a", "1")])).row_changes(&old),
            KeyedChanges::Reload
        );
    }

    #[test]
    fn selected_indexes_matches_both_small_and_large_selections_in_row_order() {
        let mut table = table_with(rows(&[
            ("r0", "0"),
            ("r1", "1"),
            ("r2", "2"),
            ("r3", "3"),
            ("r4", "4"),
            ("r5", "5"),
            ("r6", "6"),
        ]));
        assert!(table.selected_indexes().is_empty());
        table.selected = vec!["r5".into(), "r1".into()];
        assert_eq!(table.selected_indexes(), vec![1, 5]);
        table.selected = vec![
            "r6".into(),
            "r4".into(),
            "r2".into(),
            "r0".into(),
            "r3".into(),
            "missing".into(),
        ];
        assert_eq!(table.selected_indexes(), vec![0, 2, 3, 4, 6]);
    }

    #[test]
    fn column_and_table_sort_helpers_respect_alignment_and_toggling() {
        let mut table = table_with(rows(&[]));
        table.columns = vec![
            Column {
                title: "Name".into(),
                width: ColumnWidth::Flexible { min: 100.0 },
                align: ColumnAlign::Leading,
                sortable: true,
            },
            Column {
                title: "Traffic".into(),
                width: ColumnWidth::Fixed(80.0),
                align: ColumnAlign::Trailing,
                sortable: true,
            },
            Column {
                title: "Fixed".into(),
                width: ColumnWidth::Fixed(60.0),
                align: ColumnAlign::Leading,
                sortable: false,
            },
        ];

        assert_eq!(table.toggled_sort(0), Some((0, SortDirection::Ascending)));
        assert_eq!(table.toggled_sort(1), Some((1, SortDirection::Descending)));
        assert_eq!(table.toggled_sort(2), None);
        assert_eq!(table.toggled_sort(9), None);

        // Native sorter reporting Ascending on first click of a trailing column
        // is overridden to Descending, then respected on subsequent clicks.
        assert_eq!(
            table.resolved_sort(1, SortDirection::Ascending),
            Some((1, SortDirection::Descending))
        );
        table.sort = Some((1, SortDirection::Descending));
        assert_eq!(table.toggled_sort(1), Some((1, SortDirection::Ascending)));
        assert_eq!(
            table.resolved_sort(1, SortDirection::Ascending),
            Some((1, SortDirection::Ascending))
        );
    }

    #[test]
    fn fields_placements_fact_diff_and_tile_helpers_work_across_backends() {
        let grid = Fields {
            columns: 2,
            items: vec![
                field("A", "1"),
                Field {
                    wide: true,
                    ..field("Wide", "long")
                },
                field("B", "2"),
                field("C", "3"),
            ],
        };
        let coords: Vec<(&str, usize, usize, usize)> = grid
            .placements()
            .into_iter()
            .map(|p| (p.field.label.as_str(), p.row, p.column, p.span))
            .collect();
        assert_eq!(
            coords,
            vec![
                ("A", 0, 0, 1),
                ("Wide", 1, 0, 2),
                ("B", 2, 0, 1),
                ("C", 2, 1, 1),
            ]
        );

        let mut shown_fact = Fact {
            label: "Down".into(),
            value: "1 MB".into(),
            mono: false,
            warning: Some("slow".into()),
        };
        let (mut label_out, mut value_out, mut warn_out) = (None, None, None);
        shown_fact.update_from(
            &Fact {
                label: "Down".into(),
                value: "2 MB".into(),
                mono: false,
                warning: Some("slow".into()),
            },
            |l| label_out = Some(l.to_string()),
            |v| value_out = Some(v.to_string()),
            |w| warn_out = Some(w.to_string()),
        );
        assert_eq!(
            (label_out, value_out.as_deref(), warn_out),
            (None, Some("2 MB"), None)
        );

        let mut shown_field = Field {
            label: "DNS".into(),
            values: vec!["1.1.1.1".into(), "8.8.8.8".into()],
            mono: true,
            wide: false,
        };
        let mut line_updates = Vec::new();
        shown_field.update_from(
            &Field {
                label: "DNS".into(),
                values: vec!["1.1.1.1".into(), "9.9.9.9".into()],
                mono: true,
                wide: false,
            },
            |_| panic!("label unchanged"),
            |idx, val| line_updates.push((idx, val.to_string())),
        );
        assert_eq!(line_updates, vec![(1, "9.9.9.9".to_string())]);

        assert_eq!(Tile::combine_tooltip("HK", false, None), None);
        assert_eq!(
            Tile::combine_tooltip("HK", true, None),
            Some("HK".to_string())
        );
        assert_eq!(
            Tile::combine_tooltip("HK", true, Some("Unsupported")),
            Some("HK\nUnsupported".to_string())
        );

        let action = PlaceholderAction {
            label: "Import".into(),
            icon: Some(Icon::Add),
            on_press: Handler::send(Msg::CloseDrawer),
        };
        let btn = action.to_button();
        assert_eq!(btn.label.as_deref(), Some("Import"));
        assert_eq!(btn.icon, Some(Icon::Add));
        assert_eq!(btn.style, ButtonStyle::Primary);
        assert!(btn.enabled && !btn.busy && btn.on_press.is_some());
    }
}
