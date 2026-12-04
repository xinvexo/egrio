//! The tile grid as a `GtkGridView`: as many tiles to a row as fit at
//! their least width, sharing the row's width. The grid view counts
//! columns by its items' least width when its horizontal scroll policy is
//! `minimum` and stretches the columns to fill the row (`gtkgridview.c`,
//! `gtk_grid_view_compute_n_columns`). It builds widgets only for the
//! tiles it shows, like the table, and a changed tile on screen takes its
//! new content in place. A tile is drawn as a card; a pressable one takes
//! a click that ends on it, or Return and Space while it has the keyboard
//! focus. The selected tile has the accent edge, and a check mark after its
//! title where the grid checks its selection. A tile with the grid's buttons
//! ends its second line in them, each reporting its own press instead of
//! the tile's; the last shows the tile's value in place of its symbol.
//! Where the grid lets its tiles move, a tile is dragged to another place
//! ([`drag`]).
//!
//! The tiles stand the grid view's spacing apart. The grid view gives every
//! column the row's width divided among the columns and rounded down, and
//! leaves what is left, less than a pixel a column, after the last one
//! (`gtk_grid_view_size_allocate`); the tiles take those pixels instead, so
//! a row's last tile ends where the row does. The grid has room around it
//! for its tiles' shadows and reaches that far past its own bounds, so the
//! tiles' edges line up with the page around it.

use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use adw::prelude::*;
use gtk::subclass::prelude::*;
use gtk::{gio, glib, graphene, gsk};

use egrio_ui::backend::{Event, UiEvent};
use egrio_ui::node::{Icon, KeyedChanges, TextStyle, Tile, TileButton, TileValue, Tiles, Tone};
use egrio_ui::order::Move;
use egrio_ui::reconcile::NodeId;

use super::keyed::{self, key_of};
use super::widgets::{badge_label, style_badge, Post};
use super::{drag, style};

/// The space between two tiles (`gridview.egrio-tiles`'s `border-spacing`
/// in the stylesheet).
const SPACING: i32 = 10;
/// The room around the grid for its tiles' shadows (`gridview.egrio-tiles`'s
/// padding in the stylesheet).
const BLEED: i32 = 5;
/// Space inside a tile's edges.
const INSET: i32 = 14;
/// Space around a tile button's content, which its highlight covers.
const BUTTON_PADDING: i32 = 4;
/// The height of what a tile's button shows: the value, its symbol or the
/// spinner.
const VALUE_HEIGHT: i32 = 16;

mod imp {
    use super::*;

    #[derive(Default)]
    pub struct TileCard {
        pub parts: OnceCell<super::Parts>,
        /// The key of the tile the card shows.
        pub key: RefCell<String>,
        /// The tile's own help, which leads with its title while cut.
        pub help: RefCell<Option<String>>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for TileCard {
        const NAME: &'static str = "EgrioTile";
        type Type = super::TileCard;
        type ParentType = gtk::Box;
    }

    impl ObjectImpl for TileCard {}
    impl WidgetImpl for TileCard {}
    impl BoxImpl for TileCard {}

    /// Holds a tile's card in its cell where the row's spare pixels put it:
    /// the cards take them one each, as evenly as they go round, and a card
    /// starts as far right of its cell as the cards before it grew. The
    /// keyboard focus's edge is drawn around the card, on the ring that
    /// holds it, not around the cell.
    #[derive(Default)]
    pub struct Slot {
        pub card: OnceCell<super::TileCard>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Slot {
        const NAME: &'static str = "EgrioTileSlot";
        type Type = super::Slot;
        type ParentType = gtk::Widget;
    }

    impl ObjectImpl for Slot {
        fn dispose(&self) {
            while let Some(child) = self.obj().first_child() {
                child.unparent();
            }
        }
    }

    impl WidgetImpl for Slot {
        fn measure(&self, orientation: gtk::Orientation, for_size: i32) -> (i32, i32, i32, i32) {
            match self.obj().first_child() {
                Some(ring) => ring.measure(orientation, for_size),
                None => (0, 0, -1, -1),
            }
        }

        fn size_allocate(&self, width: i32, height: i32, _baseline: i32) {
            let Some(ring) = self.obj().first_child() else {
                return;
            };
            let (start, more) = self.share(width);
            let start = graphene::Point::new(start as f32, 0.0);
            ring.allocate(
                width + more,
                height,
                -1,
                Some(gsk::Transform::new().translate(&start)),
            );
        }
    }

    impl Slot {
        /// How far right of its cell the card starts and how much wider
        /// than the cell it is. The cell has its place in the grid before
        /// it lays out the slot (`gtk_widget_allocate`). A right-to-left
        /// row stays as the grid view lays it out.
        fn share(&self, width: i32) -> (i32, i32) {
            let slot = self.obj();
            if slot.direction() == gtk::TextDirection::Rtl {
                return (0, 0);
            }
            let Some(cell) = slot.parent() else {
                return (0, 0);
            };
            let Some(grid) = cell.parent() else {
                return (0, 0);
            };
            let Some(bounds) = cell.compute_bounds(&grid) else {
                return (0, 0);
            };
            let pitch = width + SPACING;
            let row = grid.width() + SPACING;
            let across = (row / pitch).max(1);
            let spare = (row - across * pitch).max(0);
            let column = ((bounds.x() / pitch as f32).round() as i32).clamp(0, across - 1);
            let before = column * spare / across;
            (before, (column + 1) * spare / across - before)
        }
    }

    /// Holds the grid its tiles' room past its own edges.
    #[derive(Default)]
    pub struct Bleed {
        pub grid: OnceCell<gtk::GridView>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Bleed {
        const NAME: &'static str = "EgrioTilesBleed";
        type Type = super::Bleed;
        type ParentType = gtk::Widget;
    }

    impl ObjectImpl for Bleed {
        fn dispose(&self) {
            while let Some(child) = self.obj().first_child() {
                child.unparent();
            }
        }
    }

    impl WidgetImpl for Bleed {
        fn measure(&self, orientation: gtk::Orientation, for_size: i32) -> (i32, i32, i32, i32) {
            let Some(child) = self.obj().first_child() else {
                return (0, 0, -1, -1);
            };
            let for_size = if for_size < 0 {
                for_size
            } else {
                for_size + 2 * BLEED
            };
            let (minimum, natural, _, _) = child.measure(orientation, for_size);
            let less = |size: i32| (size - 2 * BLEED).max(0);
            (less(minimum), less(natural), -1, -1)
        }

        fn size_allocate(&self, width: i32, height: i32, _baseline: i32) {
            // A row's spare pixels follow the grid's width and a card's
            // share follows its column, while a cell that only moved, or
            // did not change at all, does not lay out its slot again. This
            // runs whenever the grid's width or its tiles changed, so every
            // slot takes its place anew.
            let mut cell = self.grid.get().and_then(|grid| grid.first_child());
            while let Some(widget) = cell {
                if let Some(slot) = widget
                    .first_child()
                    .filter(|child| child.is::<super::Slot>())
                {
                    slot.queue_allocate();
                }
                cell = widget.next_sibling();
            }
            if let Some(child) = self.obj().first_child() {
                let offset = -BLEED as f32;
                child.allocate(
                    width + 2 * BLEED,
                    height + 2 * BLEED,
                    -1,
                    Some(gsk::Transform::new().translate(&graphene::Point::new(offset, offset))),
                );
            }
        }
    }
}

glib::wrapper! {
    pub struct TileCard(ObjectSubclass<imp::TileCard>)
        @extends gtk::Box, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

glib::wrapper! {
    pub struct Slot(ObjectSubclass<imp::Slot>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

glib::wrapper! {
    pub struct Bleed(ObjectSubclass<imp::Bleed>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Slot {
    fn new(card: TileCard) -> Self {
        let slot: Self = glib::Object::new();
        let ring = adw::Bin::new();
        ring.add_css_class("egrio-tile-ring");
        ring.set_child(Some(&card));
        ring.set_parent(&slot);
        let _ = slot.imp().card.set(card);
        slot
    }
}

impl Bleed {
    fn new(child: &impl IsA<gtk::Widget>, grid: &gtk::GridView) -> Self {
        let bleed: Self = glib::Object::new();
        child.set_parent(&bleed);
        let _ = bleed.imp().grid.set(grid.clone());
        bleed
    }
}

/// A tile's widgets: its title and check mark over a line of what it is, a
/// detail, a mark and its buttons.
pub struct Parts {
    head: gtk::Box,
    line: gtk::Box,
    title: gtk::Label,
    check: gtk::Image,
    kind: gtk::Label,
    detail: gtk::Label,
    badges: gtk::Box,
    badge_labels: RefCell<Vec<gtk::Label>>,
    /// Holds the grid's buttons side by side at the end of either row.
    ends: gtk::Box,
    buttons_below: std::cell::Cell<bool>,
    buttons: RefCell<Vec<End>>,
    /// Reports a press of one of the buttons: the key of the tile the card
    /// shows then, and the button's place among them.
    pressed: Rc<dyn Fn(String, usize)>,
}

/// One button at the end of a tile's second line: its symbol, or in the
/// last one the tile's value.
struct End {
    button: gtk::Button,
    value: gtk::Label,
    symbol: gtk::Image,
    spinner: gtk::Spinner,
    /// Knows whether the pointer is over the button.
    over: gtk::EventControllerMotion,
}

impl End {
    /// The `index`th button of `card`.
    fn new(card: &TileCard, index: usize, pressed: Rc<dyn Fn(String, usize)>) -> Self {
        let value = style::label("", TextStyle::Caption, Tone::Default);
        value.add_css_class("numeric");
        let symbol = gtk::Image::new();
        symbol.set_pixel_size(12);
        style::set_tone(&symbol, Tone::Muted);
        let spinner = gtk::Spinner::new();
        spinner.add_css_class("egrio-small");
        // One height whatever it shows, so a test starting or ending moves
        // neither line.
        let shows = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        shows.set_size_request(-1, VALUE_HEIGHT);
        for part in [
            value.upcast_ref::<gtk::Widget>(),
            symbol.upcast_ref(),
            spinner.upcast_ref(),
        ] {
            part.set_valign(gtk::Align::Center);
            shows.append(part);
        }
        let button = gtk::Button::new();
        button.add_css_class("egrio-tile-button");
        button.set_child(Some(&shows));
        {
            let card = card.downgrade();
            button.connect_clicked(move |_| {
                if let Some(card) = card.upgrade() {
                    pressed(card.imp().key.borrow().clone(), index);
                }
            });
        }
        // The tile's hover light gives way to the button's.
        let over = gtk::EventControllerMotion::new();
        {
            let card = card.downgrade();
            over.connect_enter(move |_, _, _| {
                if let Some(card) = card.upgrade() {
                    card.add_css_class("egrio-over-button");
                }
            });
        }
        {
            let card = card.downgrade();
            over.connect_leave(move |_| {
                if let Some(card) = card.upgrade() {
                    card.remove_css_class("egrio-over-button");
                }
            });
        }
        button.add_controller(over.clone());
        Self {
            button,
            value,
            symbol,
            spinner,
            over,
        }
    }

    /// Shows `value`, or without one the symbol of `button`, the one of the
    /// grid's it is on a tile that has them.
    fn show(&self, value: &TileValue, button: Option<&TileButton>) {
        let text = match value {
            TileValue::Text { text, tone } => {
                style::set_tone(&self.value, *tone);
                Some(text.as_str())
            }
            TileValue::None | TileValue::Progress => None,
        };
        self.value.set_visible(text.is_some());
        self.value.set_text(text.unwrap_or(""));
        let progress = *value == TileValue::Progress;
        self.spinner.set_visible(progress);
        self.spinner.set_spinning(progress);
        let symbol = button.filter(|_| *value == TileValue::None);
        self.symbol.set_visible(symbol.is_some());
        if let Some(symbol) = symbol {
            self.symbol
                .set_icon_name(Some(style::icon_name(symbol.icon)));
        }
        // It takes a press while it is one of the grid's buttons; otherwise
        // a click on it is the tile's. It keeps its height when it shows
        // nothing, so the tiles of a row line up.
        let label = button.map(|button| button.label.as_str());
        self.button.set_can_target(button.is_some());
        self.button.set_can_focus(button.is_some());
        self.button.set_tooltip_text(label);
        self.button
            .update_property(&[gtk::accessible::Property::Label(label.unwrap_or(""))]);
        if button.is_some() {
            self.button.add_css_class("egrio-pressable");
        } else {
            self.button.remove_css_class("egrio-pressable");
        }
    }
}

impl TileCard {
    /// A card that reports a press of one of its buttons to `pressed`, with
    /// the key of the tile it shows then and the button's place.
    fn new(pressed: impl Fn(String, usize) + 'static) -> Self {
        let card: Self = glib::Object::builder()
            .property("orientation", gtk::Orientation::Vertical)
            .property("spacing", 2)
            .build();
        card.add_css_class("card");
        let title = gtk::Label::new(None);
        title.set_xalign(0.0);
        title.set_ellipsize(gtk::pango::EllipsizeMode::End);
        title.set_single_line_mode(true);
        style::set_text_style(&title, TextStyle::Heading, Tone::Default);
        let check = style::image(Icon::Check, Tone::Accent, 12);
        let head_room = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        head_room.set_hexpand(true);
        let ends = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        let head = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        head.append(&title);
        head.append(&check);
        head.append(&head_room);
        head.append(&ends);
        let kind = style::label("", TextStyle::Caption, Tone::Muted);
        let detail = style::label("", TextStyle::Caption, Tone::Faint);
        let badges = gtk::Box::new(gtk::Orientation::Horizontal, 4);
        badges.set_valign(gtk::Align::Center);
        let line_room = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        line_room.set_hexpand(true);
        let line = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        line.append(&kind);
        line.append(&detail);
        line.append(&badges);
        line.append(&line_room);
        head.set_margin_start(INSET);
        head.set_margin_end(INSET - BUTTON_PADDING);
        head.set_margin_top(6);
        head.set_vexpand(true);
        head.set_valign(gtk::Align::Center);
        line.set_margin_start(INSET);
        line.set_margin_end(INSET);
        line.set_margin_bottom(6);
        line.set_vexpand(true);
        line.set_valign(gtk::Align::Center);
        card.append(&head);
        card.append(&line);
        // A tile let go of off itself is not pressed, as a button is not.
        // The grid's cell takes the button coming up for a press wherever
        // the pointer is by then
        // (`gtk_list_factory_widget_click_gesture_released`); the card, which
        // the release reaches first, claims it there, and that denies it to
        // the cell ("States of a sequence" of `GtkGesture`).
        let click = gtk::GestureClick::new();
        click.connect_released(|click, _, x, y| {
            if click.widget().is_some_and(|card| !card.contains(x, y)) {
                click.set_state(gtk::EventSequenceState::Claimed);
            }
        });
        card.add_controller(click);
        card.set_has_tooltip(true);
        card.connect_query_tooltip(|card, _, _, _, tooltip| {
            let Some(parts) = card.imp().parts.get() else {
                return false;
            };
            let title = parts.title.text();
            let help = card.imp().help.borrow();
            let Some(combined) =
                Tile::combine_tooltip(&title, style::is_cut(&parts.title), help.as_deref())
            else {
                return false;
            };
            tooltip.set_text(Some(&combined));
            true
        });
        let _ = card.imp().parts.set(Parts {
            head,
            line,
            title,
            check,
            kind,
            detail,
            badges,
            badge_labels: RefCell::new(Vec::new()),
            ends,
            buttons_below: std::cell::Cell::new(false),
            buttons: RefCell::new(Vec::new()),
            pressed: Rc::new(pressed),
        });
        card
    }

    fn show(&self, tile: &Tile, tiles: &Tiles) {
        self.set_size_request(tiles.min_width.round() as i32, tiles.height.round() as i32);
        *self.imp().key.borrow_mut() = tile.key.clone();
        *self.imp().help.borrow_mut() = tile.tooltip.clone();
        let Some(parts) = self.imp().parts.get() else {
            return;
        };
        parts.title.set_text(&tile.title);
        parts.check.set_visible(tile.selected && tiles.check);
        parts.kind.set_text(&tile.kind);
        match tile.formatted_detail() {
            Some(detail) => {
                parts.detail.set_text(&detail);
                parts.detail.set_visible(true);
            }
            None => {
                parts.detail.set_text("");
                parts.detail.set_visible(false);
            }
        }
        parts.badges.set_visible(!tile.badges.is_empty());
        {
            let mut pool = parts.badge_labels.borrow_mut();
            while pool.len() < tile.badges.len() {
                let lbl = badge_label(&egrio_ui::node::Badge {
                    text: String::new(),
                    tone: Tone::Muted,
                });
                lbl.set_single_line_mode(true);
                parts.badges.append(&lbl);
                pool.push(lbl);
            }
            let len = tile.badges.len();
            for (idx, lbl) in pool.iter().enumerate() {
                if let Some(badge) = tile.badges.get(idx) {
                    style_badge(lbl, badge);
                    lbl.set_ellipsize(if idx + 1 == len {
                        gtk::pango::EllipsizeMode::End
                    } else {
                        gtk::pango::EllipsizeMode::None
                    });
                    lbl.set_visible(true);
                } else {
                    lbl.set_visible(false);
                }
            }
        }
        if parts.buttons_below.replace(tiles.buttons_below) != tiles.buttons_below {
            if tiles.buttons_below {
                parts.head.remove(&parts.ends);
                parts.line.append(&parts.ends);
                parts.head.set_margin_end(INSET);
                parts.line.set_margin_end(INSET - BUTTON_PADDING);
            } else {
                parts.line.remove(&parts.ends);
                parts.head.append(&parts.ends);
                parts.head.set_margin_end(INSET - BUTTON_PADDING);
                parts.line.set_margin_end(INSET);
            }
        }
        // As many buttons as the grid has, or the one that shows the value
        // of a tile without them.
        let count = tiles.buttons.len().max(1);
        let mut ends = parts.buttons.borrow_mut();
        if ends.len() != count {
            for end in ends.drain(..) {
                parts.ends.remove(&end.button);
            }
            ends.extend((0..count).map(|index| {
                let end = End::new(self, index, parts.pressed.clone());
                parts.ends.append(&end.button);
                end
            }));
        }
        for (index, end) in ends.iter().enumerate() {
            let last = index + 1 == count;
            let button = tiles.buttons.get(index).filter(|_| tile.buttons);
            end.show(if last { &tile.value } else { &TileValue::None }, button);
            end.button.set_visible(last || button.is_some());
        }
        // The pointer stays in a button while a test runs there, and no
        // enter follows when the test ends.
        let over_button = tile.buttons && ends.iter().any(|end| end.over.contains_pointer());
        for (class, wanted) in [
            ("egrio-over-button", over_button),
            ("egrio-pressable", tile.pressable),
            ("egrio-selected", tile.selected),
            ("egrio-dimmed", tile.dimmed),
        ] {
            if wanted {
                self.add_css_class(class);
            } else {
                self.remove_css_class(class);
            }
        }
    }
}

struct State {
    id: NodeId,
    post: Post,
    tiles: RefCell<Tiles>,
    places: RefCell<HashMap<String, usize>>,
    store: gio::ListStore,
    /// The cells showing each tile now.
    bound: RefCell<HashMap<String, Vec<glib::WeakRef<gtk::ListItem>>>>,
}

impl State {
    fn tile(&self, key: &str) -> Option<Rc<Tile>> {
        let place = *self.places.borrow().get(key)?;
        self.tiles.borrow().tiles.get(place).cloned()
    }

    fn send(&self, event: Event) {
        (self.post)(UiEvent::Node { id: self.id, event });
    }
}

/// The tiles are dragged to another place where the grid lets them move
/// ([`drag`]): a tile's card is what shows of it.
impl drag::Movable for State {
    fn shown(&self) -> Option<drag::Shown> {
        let tiles = self.tiles.borrow();
        tiles.on_move.as_ref()?;
        let places = self.places.borrow();
        let card = |(key, cells): (&String, &Vec<glib::WeakRef<gtk::ListItem>>)| {
            // A cell the grid keeps outside its view is not mapped
            // (`gtk_list_base_size_allocate_child`).
            let card = cells
                .iter()
                .filter_map(glib::WeakRef::upgrade)
                .find_map(|cell| card_of(&cell).filter(|card| card.is_mapped()))?;
            Some((*places.get(key)?, card.upcast()))
        };
        Some(drag::Shown {
            items: self.bound.borrow().iter().filter_map(card).collect(),
            spacing: SPACING.into(),
            fixed: tiles.fixed,
        })
    }

    fn taken(&self, place: usize) -> Vec<String> {
        let tiles = self.tiles.borrow();
        let tile = tiles.tiles.get(place);
        tile.map(|tile| tile.key.clone()).into_iter().collect()
    }

    fn moved(&self, moved: Move) {
        self.send(Event::Moved(moved));
    }
}

pub struct TilesHost {
    root: Bleed,
    empty: gtk::Label,
    state: Rc<State>,
}

impl TilesHost {
    pub fn new(id: NodeId, props: &Tiles, post: Post) -> Self {
        let state = Rc::new(State {
            id,
            post,
            tiles: RefCell::new(props.clone()),
            places: RefCell::new(HashMap::new()),
            store: gio::ListStore::new::<glib::BoxedAnyObject>(),
            bound: RefCell::new(HashMap::new()),
        });
        let factory = gtk::SignalListItemFactory::new();
        {
            let weak = Rc::downgrade(&state);
            factory.connect_setup(move |_, item| {
                let Some(item) = item.downcast_ref::<gtk::ListItem>() else {
                    return;
                };
                let weak = weak.clone();
                item.set_child(Some(&Slot::new(TileCard::new(move |key, index| {
                    if let Some(state) = weak.upgrade() {
                        state.send(Event::TileButton { key, index });
                    }
                }))));
            });
        }
        {
            let weak = Rc::downgrade(&state);
            factory.connect_bind(move |_, item| {
                let (Some(state), Some(item)) =
                    (weak.upgrade(), item.downcast_ref::<gtk::ListItem>())
                else {
                    return;
                };
                let Some(key) = item_key(item) else {
                    return;
                };
                if let Some(tile) = state.tile(&key) {
                    show(item, &tile, &state.tiles.borrow());
                }
                // The card may be in another column than the tile it showed
                // before.
                if let Some(slot) = item.child() {
                    slot.queue_allocate();
                }
                state
                    .bound
                    .borrow_mut()
                    .entry(key)
                    .or_default()
                    .push(item.downgrade());
            });
        }
        {
            let weak = Rc::downgrade(&state);
            factory.connect_unbind(move |_, item| {
                let (Some(state), Some(item)) =
                    (weak.upgrade(), item.downcast_ref::<gtk::ListItem>())
                else {
                    return;
                };
                let Some(key) = item_key(item) else {
                    return;
                };
                let mut bound = state.bound.borrow_mut();
                if let Some(cells) = bound.get_mut(&key) {
                    cells.retain(|other| other.upgrade().is_some_and(|other| other != *item));
                    if cells.is_empty() {
                        bound.remove(&key);
                    }
                }
            });
        }
        let selection = gtk::NoSelection::new(Some(state.store.clone()));
        let grid = gtk::GridView::new(Some(selection), Some(factory));
        grid.add_css_class("egrio-tiles");
        grid.set_max_columns(64);
        grid.set_single_click_activate(true);
        grid.set_hscroll_policy(gtk::ScrollablePolicy::Minimum);
        {
            let weak = Rc::downgrade(&state);
            grid.connect_activate(move |_, position| {
                let Some(state) = weak.upgrade() else { return };
                let Some(key) = state
                    .store
                    .item(position)
                    .and_then(|object| key_of(&object))
                else {
                    return;
                };
                if state.tile(&key).is_some_and(|tile| tile.pressable) {
                    state.send(Event::TilePressed(key));
                }
            });
        }
        let scroll = gtk::ScrolledWindow::new();
        scroll.set_policy(gtk::PolicyType::Never, gtk::PolicyType::Automatic);
        scroll.set_child(Some(&grid));
        let empty = style::label("", TextStyle::Body, Tone::Muted);
        empty.set_halign(gtk::Align::Center);
        empty.set_valign(gtk::Align::Center);
        empty.set_can_target(false);
        let overlay = gtk::Overlay::new();
        overlay.set_child(Some(&scroll));
        overlay.add_overlay(&empty);
        drag::attach(&overlay, &scroll, &state);
        let host = Self {
            root: Bleed::new(&overlay, &grid),
            empty,
            state,
        };
        host.reload(props);
        host.show_empty(props, None);
        host
    }

    pub fn widget(&self) -> gtk::Widget {
        self.root.clone().upcast()
    }

    pub fn update(&self, props: &Tiles) {
        let old = self.state.tiles.replace(props.clone());
        match props.tile_changes(&old) {
            KeyedChanges::None => {}
            KeyedChanges::Edit {
                removed,
                inserted,
                changed,
            } => {
                // Tiles keep their places unless one left or came.
                if !(removed.is_empty() && inserted.is_empty()) {
                    self.index(props);
                }
                for index in removed.iter().rev() {
                    self.state.store.remove(*index as u32);
                }
                for index in &inserted {
                    self.state
                        .store
                        .insert(*index as u32, &keyed::object(&props.tiles[*index].key));
                }
                let bound = self.state.bound.borrow().clone();
                for index in changed {
                    let tile = &props.tiles[index];
                    for cell in bound.get(&tile.key).into_iter().flatten() {
                        if let Some(cell) = cell.upgrade() {
                            show(&cell, tile, props);
                        }
                    }
                }
            }
            KeyedChanges::Reload => self.reload(props),
        }
        // What every cell shows from the grid: its card's size, the check
        // mark and the buttons.
        if old.min_width != props.min_width
            || old.height != props.height
            || old.check != props.check
            || old.buttons != props.buttons
            || old.buttons_below != props.buttons_below
        {
            self.redraw_bound(props);
        }
        self.show_empty(props, Some(&old));
    }

    fn redraw_bound(&self, props: &Tiles) {
        let bound = self.state.bound.borrow().clone();
        for (key, cells) in bound {
            if let Some(tile) = self.state.tile(&key) {
                for cell in cells.iter().filter_map(glib::WeakRef::upgrade) {
                    show(&cell, &tile, props);
                }
            }
        }
    }

    fn index(&self, props: &Tiles) {
        *self.state.places.borrow_mut() = props
            .tiles
            .iter()
            .enumerate()
            .map(|(place, tile)| (tile.key.clone(), place))
            .collect();
    }

    /// Fills the tiles in again where they are ([`keyed::reorder`]): the
    /// cells on screen show the tiles now at their places, so the grid keeps
    /// its offset and the keyboard focus its place.
    fn reload(&self, props: &Tiles) {
        let keys: Vec<&String> = props.tiles.iter().map(|tile| &tile.key).collect();
        let places = self.state.places.take();
        self.index(props);
        keyed::reorder(&self.state.store, &self.state.bound, &places, &keys);
        self.redraw_bound(props);
    }

    fn show_empty(&self, props: &Tiles, old: Option<&Tiles>) {
        let empty = props.tiles.is_empty();
        if old.is_none_or(|old| old.tiles.is_empty() != empty || old.empty != props.empty) {
            self.empty
                .set_text(props.empty.as_deref().filter(|_| empty).unwrap_or(""));
            self.empty.set_visible(empty && props.empty.is_some());
        }
    }
}

/// Shows a tile in a cell: on its card, and in whether the cell takes the
/// click or the keys that press it (`gtk_list_item_set_activatable` reaches
/// a cell that shows an item already).
fn show(cell: &gtk::ListItem, tile: &Tile, tiles: &Tiles) {
    if let Some(card) = card_of(cell) {
        card.show(tile, tiles);
    }
    cell.set_activatable(tile.pressable);
}

fn card_of(item: &gtk::ListItem) -> Option<TileCard> {
    let slot = item.child()?.downcast::<Slot>().ok()?;
    slot.imp().card.get().cloned()
}

fn item_key(item: &gtk::ListItem) -> Option<String> {
    key_of(&item.item()?)
}
