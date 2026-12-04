//! Items of a list dragged to another place: a table's rows, a grid's tiles.
//! The drag belongs to a surface laid over the list while its items are
//! dragged. The list tells which of its items show and the widgets that draw
//! them; the surface gives the pointer a picture of the item it pressed,
//! marks the gap the dragged items would go into with a line
//! ([`Grid::gap_at`]), and scrolls the items while the pointer is near the
//! list's top or bottom edge.
//!
//! The surface is the drag's target, so the list under it never sees the
//! drag. A list scrolls by itself while a drag rests near its edge and stops
//! only when the drag leaves it (`gtk_list_base_drag_motion` and
//! `gtk_list_base_drag_leave`). A drop on X11 is no leave: `gtkmain.c`
//! synthesizes that crossing for `GDK_DRAG_LEAVE` and for a new target, and
//! `gdkdrop-x11.c` emits no leave after `XdndDrop`, so the list would run on
//! to its end.
//!
//! The items scroll in a tick callback, before the frame's layout
//! (`GdkFrameClock`'s `update`, `layout` and `paint`); the line takes its
//! place when it is drawn, from that frame's layout.

use std::cell::{Cell, OnceCell, RefCell};
use std::rc::{Rc, Weak};

use gtk::prelude::*;
use gtk::subclass::prelude::*;
use gtk::{gdk, glib, graphene};

use egrio_ui::order::{Gap, Grid, Move, Rect};

/// How thick the line is.
const LINE: f64 = 2.0;

/// How near the list's top or bottom edge the pointer scrolls the items.
const EDGE: f64 = 32.0;

/// How fast the items scroll with the pointer at that edge, in logical
/// pixels a second.
const SPEED: f64 = 480.0;

/// How solid the picture of the dragged item is.
const CARRIED: f64 = 0.6;

/// What a list shows of its items.
pub(super) struct Shown {
    /// The items that show, each with its place among all the list's items
    /// and the widget that draws it.
    pub items: Vec<(usize, gtk::Widget)>,
    /// The space between two items.
    pub spacing: f64,
    /// The leading items that keep their places.
    pub fixed: usize,
}

/// A list whose items are dragged to another place.
pub(super) trait Movable {
    /// What the list shows of its items; nothing where they do not move.
    fn shown(&self) -> Option<Shown>;

    /// The items a drag of the item at a place takes.
    fn taken(&self, place: usize) -> Vec<String>;

    /// Reports the items moved.
    fn moved(&self, moved: Move);
}

/// Where `widget` has another widget.
fn frame(other: &gtk::Widget, widget: &gtk::Widget) -> Option<Rect> {
    let bounds = other.compute_bounds(widget)?;
    Some(Rect {
        x: bounds.x().into(),
        y: bounds.y().into(),
        width: bounds.width().into(),
        height: bounds.height().into(),
    })
}

/// A list as a widget over it has it: its scrolled window, or the surface.
struct Layout {
    /// The items that show, each with its place and its frame, in the order
    /// of their places.
    frames: Vec<(usize, Rect)>,
    /// What the widget shows of the view the items scroll in: a grid's own,
    /// a table's list below its header ("CSS nodes" of `GtkColumnView`).
    within: Rect,
    spacing: f64,
    fixed: usize,
}

impl Layout {
    fn of(shown: &Shown, widget: &gtk::Widget) -> Option<Self> {
        let (_, item) = shown.items.first()?;
        let view = frame(&item.ancestor(gtk::ListBase::static_type())?, widget)?;
        let mut frames: Vec<(usize, Rect)> = shown
            .items
            .iter()
            .filter_map(|(place, item)| Some((*place, frame(item, widget)?)))
            .collect();
        frames.sort_by_key(|(place, _)| *place);
        Some(Self {
            frames,
            // A table's list is as wide as its columns.
            within: Rect {
                x: 0.0,
                width: widget.width().into(),
                ..view
            },
            spacing: shown.spacing,
            fixed: shown.fixed,
        })
    }

    /// The top and bottom of the view.
    fn span(&self) -> (f64, f64) {
        (self.within.y, self.within.y + self.within.height)
    }

    /// The gap dragged items would go into from a point: none outside the
    /// view, which cuts off the items that reach past its edges.
    fn gap(&self, x: f64, y: f64) -> Option<Gap> {
        let (first, last) = self.span();
        if y < first || y >= last {
            return None;
        }
        let grid = Grid {
            shown: &self.frames,
            spacing: self.spacing,
            fixed: self.fixed,
            within: self.within,
            line: LINE,
        };
        grid.gap_at(x, y)
    }

    /// The item at a point that a drag takes, and its frame.
    fn item_at(&self, x: f64, y: f64) -> Option<(usize, Rect)> {
        let (first, last) = self.span();
        if y < first || y >= last {
            return None;
        }
        let at = |frame: &Rect| {
            x >= frame.x && x < frame.x + frame.width && y >= frame.y && y < frame.y + frame.height
        };
        let item = self.frames.iter().find(|(_, frame)| at(frame))?;
        (item.0 >= self.fixed).then_some(*item)
    }
}

/// A picture of an item as the list shows it now, for the pointer to carry.
fn picture(item: &gtk::Widget, frame: &Rect) -> Option<gdk::Paintable> {
    let snapshot = gtk::Snapshot::new();
    snapshot.push_opacity(CARRIED);
    gtk::WidgetPaintable::new(Some(item)).snapshot(&snapshot, frame.width, frame.height);
    snapshot.pop();
    let size = graphene::Size::new(frame.width as f32, frame.height as f32);
    snapshot.to_paintable(Some(&size))
}

mod imp {
    use super::*;

    #[derive(Default)]
    pub struct Surface {
        pub(super) list: OnceCell<Weak<dyn Movable>>,
        pub(super) scroll: glib::WeakRef<gtk::ScrolledWindow>,
        /// Where the pointer is over the surface.
        pub(super) pointer: Cell<Option<(f64, f64)>>,
        /// The items being dragged.
        pub(super) keys: RefCell<Vec<String>>,
        /// Scrolls the items while the pointer is near the list's edge.
        pub(super) tick: RefCell<Option<gtk::TickCallbackId>>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Surface {
        const NAME: &'static str = "EgrioDropSurface";
        type Type = super::Surface;
        type ParentType = gtk::Widget;
    }

    impl ObjectImpl for Surface {}

    impl WidgetImpl for Surface {
        /// The line, where the items are in the frame being drawn.
        fn snapshot(&self, snapshot: &gtk::Snapshot) {
            let surface = self.obj();
            if let Some(Gap { line, .. }) = surface.gap() {
                snapshot.append_color(
                    &surface.color(),
                    &graphene::Rect::new(
                        line.x as f32,
                        line.y as f32,
                        line.width as f32,
                        line.height as f32,
                    ),
                );
            }
        }
    }
}

glib::wrapper! {
    pub struct Surface(ObjectSubclass<imp::Surface>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Surface {
    fn new(list: Weak<dyn Movable>, scroll: &gtk::ScrolledWindow) -> Self {
        let surface: Self = glib::Object::new();
        surface.add_css_class("egrio-drop-surface");
        surface.set_visible(false);
        let _ = surface.imp().list.set(list);
        surface.imp().scroll.set(Some(scroll));
        surface
    }

    /// The surface a drop target is on.
    fn of(target: &gtk::DropTarget) -> Option<Self> {
        target.widget().and_downcast()
    }

    fn list(&self) -> Option<Rc<dyn Movable>> {
        self.imp().list.get()?.upgrade()
    }

    /// The list under the surface in the layout as it is now.
    fn layout(&self) -> Option<Layout> {
        Layout::of(&self.list()?.shown()?, self.upcast_ref())
    }

    /// The gap under the pointer in the layout as it is now.
    fn gap(&self) -> Option<Gap> {
        let (x, y) = self.imp().pointer.get()?;
        self.layout()?.gap(x, y)
    }

    /// How fast the items scroll under the pointer, in logical pixels a
    /// second: faster the nearer it is to the view's top or bottom edge, and
    /// as fast beyond the edge as at it.
    fn speed(&self) -> f64 {
        let (Some((_, y)), Some(layout)) = (self.imp().pointer.get(), self.layout()) else {
            return 0.0;
        };
        let (first, last) = layout.span();
        let up = first + EDGE - y;
        let down = y - (last - EDGE);
        if up > 0.0 {
            -SPEED * (up / EDGE).min(1.0)
        } else if down > 0.0 {
            SPEED * (down / EDGE).min(1.0)
        } else {
            0.0
        }
    }

    /// What a drag from a point of the list's scrolled window takes: the
    /// item there, with what the list has it take along.
    fn prepare(&self, source: &gtk::DragSource, x: f64, y: f64) -> Option<gdk::ContentProvider> {
        let list = self.list()?;
        let scroll = source.widget()?;
        // A button in an item takes its own press.
        let pressed = scroll.pick(x, y, gtk::PickFlags::DEFAULT)?;
        if pressed.ancestor(gtk::Button::static_type()).is_some() {
            return None;
        }
        let shown = list.shown()?;
        let (place, frame) = Layout::of(&shown, &scroll)?.item_at(x, y)?;
        let (_, item) = shown.items.iter().find(|(at, _)| *at == place)?;
        if let Some(picture) = picture(item, &frame) {
            source.set_icon(Some(&picture), (x - frame.x) as i32, (y - frame.y) as i32);
        }
        let keys = list.taken(place);
        let content = gdk::ContentProvider::for_value(&keys.join("\n").to_value());
        self.imp().keys.replace(keys);
        Some(content)
    }

    fn motion(&self, x: f64, y: f64) -> gdk::DragAction {
        let imp = self.imp();
        imp.pointer.set(Some((x, y)));
        self.queue_draw();
        if imp.tick.borrow().is_none() && self.speed() != 0.0 {
            let last = Cell::new(None);
            let tick = self.add_tick_callback(move |surface, clock| {
                let speed = surface.speed();
                let scroll = surface.imp().scroll.upgrade();
                let Some(scroll) = scroll.filter(|_| speed != 0.0) else {
                    surface.imp().tick.take();
                    return glib::ControlFlow::Break;
                };
                let now = clock.frame_time();
                let elapsed = last.replace(Some(now)).map_or(0, |last| now - last);
                let adjustment = scroll.vadjustment();
                adjustment.set_value(adjustment.value() + speed * elapsed as f64 / 1_000_000.0);
                glib::ControlFlow::Continue
            });
            imp.tick.replace(Some(tick));
        }
        gdk::DragAction::MOVE
    }

    fn leave(&self) {
        let imp = self.imp();
        imp.pointer.set(None);
        if let Some(tick) = imp.tick.take() {
            tick.remove();
        }
        self.queue_draw();
    }

    /// Moves the dragged items into the gap under the pointer.
    fn drop(&self, x: f64, y: f64) -> bool {
        self.imp().pointer.set(Some((x, y)));
        let gap = self.gap();
        self.leave();
        let (Some(list), Some(gap)) = (self.list(), gap) else {
            return false;
        };
        let keys = self.imp().keys.take();
        list.moved(Move { keys, to: gap.to });
        true
    }
}

/// Lets the items of the list in `scroll` be dragged, over a surface laid
/// on `root`, which holds the scrolled window.
pub(super) fn attach<L: Movable + 'static>(
    root: &gtk::Overlay,
    scroll: &gtk::ScrolledWindow,
    list: &Rc<L>,
) {
    let list: Weak<L> = Rc::downgrade(list);
    let surface = Surface::new(list, scroll);
    root.add_overlay(&surface);
    {
        // The items move under a pointer that rests.
        let surface = surface.clone();
        scroll
            .vadjustment()
            .connect_value_changed(move |_| surface.queue_draw());
    }

    let source = gtk::DragSource::new();
    source.set_actions(gdk::DragAction::MOVE);
    source.set_propagation_phase(gtk::PropagationPhase::Capture);
    {
        let surface = surface.clone();
        source.connect_prepare(move |source, x, y| surface.prepare(source, x, y));
    }
    {
        let surface = surface.clone();
        source.connect_drag_begin(move |_, _| surface.set_visible(true));
    }
    {
        // Hidden, the surface lets go of the drag and the pointer is over the
        // items again: `gtk_widget_real_unmap` resets its drop target, which
        // leaves, and `gtk_widget_unmap` picks the pointer's widget anew.
        let surface = surface.clone();
        source.connect_drag_end(move |_, _, _| surface.set_visible(false));
    }
    scroll.add_controller(source);

    let target = gtk::DropTarget::new(glib::Type::STRING, gdk::DragAction::MOVE);
    target.connect_enter(|target, x, y| {
        Surface::of(target).map_or(gdk::DragAction::empty(), |surface| surface.motion(x, y))
    });
    target.connect_motion(|target, x, y| {
        Surface::of(target).map_or(gdk::DragAction::empty(), |surface| surface.motion(x, y))
    });
    target.connect_leave(|target| {
        if let Some(surface) = Surface::of(target) {
            surface.leave();
        }
    });
    target.connect_drop(|target, _, x, y| {
        Surface::of(target).is_some_and(|surface| surface.drop(x, y))
    });
    surface.add_controller(target);
}

/// The list in a scrolled window whose items move.
#[cfg(feature = "test-control")]
fn movable(scroll: &gtk::Widget) -> Option<Rc<dyn Movable>> {
    scroll.downcast_ref::<gtk::ScrolledWindow>()?;
    let list = scroll
        .parent()?
        .observe_children()
        .into_iter()
        .filter_map(Result::ok)
        .find_map(|child| child.downcast::<Surface>().ok())?
        .list()?;
    list.shown().map(|_| list)
}

/// Whether a widget is the scrolled window of a list whose items move.
#[cfg(feature = "test-control")]
pub fn moves(scroll: &gtk::Widget) -> bool {
    movable(scroll).is_some()
}

/// Drops the `from`th item of the list in a scrolled window before its
/// `to`th, as a drag that ends there does.
#[cfg(feature = "test-control")]
pub fn drop_item(scroll: &gtk::Widget, from: usize, to: usize) -> Result<(), String> {
    let list = movable(scroll).ok_or("the items do not move")?;
    let fixed = list.shown().map_or(0, |shown| shown.fixed);
    if from < fixed {
        return Err("the item keeps its place".into());
    }
    let keys = list.taken(from);
    if keys.is_empty() {
        return Err(format!("no item {from}"));
    }
    list.moved(Move {
        keys,
        to: to.max(fixed),
    });
    Ok(())
}
