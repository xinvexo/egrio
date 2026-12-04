//! A tile carried to another place of its grid. A tile takes its own mouse,
//! so its grid tracks the carry itself: once the pointer has left the place
//! it pressed the tile at, a local event monitor takes the drag until the
//! button comes up. A picture of the tile follows the pointer in a window of
//! its own, a line marks the gap the tile would go into, and the tiles
//! scroll while the pointer is near the grid's top or bottom edge. Letting
//! go over the grid reports the move; letting go elsewhere, or Escape,
//! leaves the tiles as they were.
//!
//! `NSEvent.h` (local monitors), `NSCollectionViewLayout.h` (the layout
//! attributes of the elements in a rectangle), `NSView.h` (a view's cached
//! display), `NSClipView.h` (`scrollToPoint:`) and `NSWindow.h` (child
//! windows) are the SDK contracts.

use std::cell::RefCell;
use std::ptr::NonNull;
use std::time::{Duration, Instant};

use block2::RcBlock;
use dispatch2::{DispatchQueue, DispatchTime};
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{AnyThread, DeclaredClass, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSBackingStoreType, NSBox, NSBoxType, NSCollectionView, NSColor, NSEvent, NSEventMask,
    NSEventType, NSImage, NSImageView, NSIndexPathNSCollectionViewAdditions, NSPanel,
    NSTitlePosition, NSView, NSWindowOrderingMode, NSWindowStyleMask,
};
use objc2_foundation::{NSPoint, NSRect, NSSize};

use egrio_ui::backend::{Event, UiEvent};
use egrio_ui::order::{Gap, Grid, Move, Rect};

use super::super::window::ESCAPE;
use super::{TileView, TilesSource, SPACING};

/// How far the pointer leaves the place it pressed a tile at before it
/// carries the tile.
pub(super) const SLACK: f64 = 4.0;

/// How thick the line is.
const LINE: f64 = 2.0;

/// How near the grid's top or bottom edge the pointer scrolls the tiles.
const EDGE: f64 = 32.0;

/// How fast the tiles scroll with the pointer at that edge, in points a
/// second.
const SPEED: f64 = 480.0;

/// How solid the picture of the carried tile is.
const CARRIED: f64 = 0.6;

/// How long the tiles rest between two steps of their scrolling.
const STEP: Duration = Duration::from_millis(16);

struct Carry {
    collection: Retained<NSCollectionView>,
    /// The grid's own view, which the line lies over.
    root: Retained<NSView>,
    key: String,
    /// From the picture's corner to the pointer, where it pressed the tile.
    hold: NSPoint,
    /// Where the pointer is, in the window.
    pointer: NSPoint,
    picture: Retained<NSPanel>,
    line: Retained<NSBox>,
    monitor: Option<Retained<AnyObject>>,
    /// When the tiles last scrolled under the pointer, while they scroll.
    scrolled: Option<Instant>,
}

thread_local! {
    /// The tile the pointer carries: there is one pointer.
    static CARRY: RefCell<Option<Carry>> = const { RefCell::new(None) };
}

/// The grid a tile is in, and what it shows.
fn grid_of(tile: &TileView) -> Option<(Retained<NSCollectionView>, Retained<TilesSource>)> {
    let mut view = unsafe { tile.superview() }?;
    let collection = loop {
        match view.downcast::<NSCollectionView>() {
            Ok(collection) => break collection,
            Err(other) => view = unsafe { other.superview() }?,
        }
    };
    let source = source_of(&collection)?;
    Some((collection, source))
}

pub(super) fn source_of(collection: &NSCollectionView) -> Option<Retained<TilesSource>> {
    let source: Retained<AnyObject> = unsafe { Retained::cast_unchecked(collection.dataSource()?) };
    source.downcast::<TilesSource>().ok()
}

/// Starts carrying `tile`, pressed at `down` with the pointer now at `at`,
/// both in the window, if its grid lets it move. Answers whether it did.
pub(super) fn begin(tile: &TileView, down: NSPoint, at: NSPoint) -> bool {
    let mtm = MainThreadMarker::from(tile);
    let Some((collection, source)) = grid_of(tile) else {
        return false;
    };
    let key = tile.ivars().state.borrow().key.clone();
    {
        let data = source.ivars().data.borrow();
        let place = data.tiles.tiles.iter().position(|tile| tile.key == key);
        let moves = data.tiles.on_move.is_some();
        if !moves || !place.is_some_and(|place| place >= data.tiles.fixed) {
            return false;
        }
    }
    let root = collection
        .enclosingScrollView()
        .and_then(|scroll| unsafe { scroll.superview() });
    let (Some(window), Some(root)) = (tile.window(), root) else {
        return false;
    };
    let Some(picture) = picture(mtm, tile) else {
        return false;
    };
    let frame = tile.convertRect_toView(tile.bounds(), None);
    let line = line(mtm);
    root.addSubview(&line);
    unsafe { window.addChildWindow_ordered(&picture, NSWindowOrderingMode::Above) };
    let carry = Carry {
        collection,
        root,
        key,
        hold: NSPoint::new(down.x - frame.origin.x, down.y - frame.origin.y),
        pointer: at,
        picture,
        line,
        monitor: monitor(),
        scrolled: None,
    };
    carry.follow();
    CARRY.with(|slot| slot.replace(Some(carry)));
    true
}

/// A picture of the tile as it shows, without the light of the press, in a
/// window that follows the pointer.
fn picture(mtm: MainThreadMarker, tile: &TileView) -> Option<Retained<NSPanel>> {
    let bounds = tile.bounds();
    tile.ivars().highlight.setHidden(true);
    let bitmap = tile.bitmapImageRepForCachingDisplayInRect(bounds);
    if let Some(bitmap) = &bitmap {
        tile.cacheDisplayInRect_toBitmapImageRep(bounds, bitmap);
    }
    tile.refresh_highlight();
    let image = NSImage::initWithSize(NSImage::alloc(), bounds.size);
    let bitmap = bitmap?;
    image.addRepresentation(&bitmap);
    let panel = NSPanel::initWithContentRect_styleMask_backing_defer(
        NSPanel::alloc(mtm),
        NSRect::new(NSPoint::ZERO, bounds.size),
        NSWindowStyleMask::Borderless | NSWindowStyleMask::NonactivatingPanel,
        NSBackingStoreType::Buffered,
        true,
    );
    unsafe { panel.setReleasedWhenClosed(false) };
    panel.setIgnoresMouseEvents(true);
    panel.setOpaque(false);
    panel.setBackgroundColor(Some(&NSColor::clearColor()));
    panel.setHasShadow(false);
    panel.setAlphaValue(CARRIED);
    panel.setContentView(Some(&NSImageView::imageViewWithImage(&image, mtm)));
    Some(panel)
}

fn line(mtm: MainThreadMarker) -> Retained<NSBox> {
    let line = NSBox::new(mtm);
    line.setBoxType(NSBoxType::Custom);
    line.setTitlePosition(NSTitlePosition::NoTitle);
    line.setBorderWidth(0.0);
    line.setCornerRadius(LINE / 2.0);
    line.setFillColor(&NSColor::controlAccentColor());
    line.setHidden(true);
    line
}

/// Takes the drag and the button's coming up from the tile that was
/// pressed, and Escape from the window.
fn monitor() -> Option<Retained<AnyObject>> {
    let handler = RcBlock::new(|event: NonNull<NSEvent>| -> *mut NSEvent {
        let seen = unsafe { event.as_ref() };
        let kind = seen.r#type();
        if kind == NSEventType::KeyDown && seen.keyCode() != ESCAPE {
            return event.as_ptr();
        }
        let ended = CARRY.with(|slot| {
            let mut slot = slot.borrow_mut();
            let carry = slot.as_mut()?;
            if kind == NSEventType::LeftMouseDragged {
                carry.pointer = seen.locationInWindow();
                carry.follow();
                carry.scroll_at_edge();
                return None;
            }
            if kind == NSEventType::LeftMouseUp {
                carry.pointer = seen.locationInWindow();
                carry.drop_tile();
            }
            slot.take()
        });
        // The carry's views go once nothing of it is borrowed.
        drop(ended);
        std::ptr::null_mut()
    });
    unsafe {
        NSEvent::addLocalMonitorForEventsMatchingMask_handler(
            NSEventMask::LeftMouseDragged | NSEventMask::LeftMouseUp | NSEventMask::KeyDown,
            &handler,
        )
    }
}

impl Carry {
    /// The gap the tile would go into, in the grid as it shows now; none
    /// with the pointer off the grid.
    fn gap(&self) -> Option<Gap> {
        let over = self.root.convertPoint_fromView(self.pointer, None);
        if !self.root.mouse_inRect(over, self.root.bounds()) {
            return None;
        }
        let fixed = source_of(&self.collection)?
            .ivars()
            .data
            .borrow()
            .tiles
            .fixed;
        let visible = self.collection.visibleRect();
        let mut shown: Vec<(usize, Rect)> = self
            .collection
            .collectionViewLayout()?
            .layoutAttributesForElementsInRect(visible)
            .iter()
            .filter_map(|tile| {
                let place = usize::try_from(tile.indexPath()?.item()).ok()?;
                Some((place, rect(tile.frame())))
            })
            .collect();
        shown.sort_by_key(|(place, _)| *place);
        let at = self.collection.convertPoint_fromView(self.pointer, None);
        let grid = Grid {
            shown: &shown,
            spacing: SPACING,
            fixed,
            within: rect(visible),
            line: LINE,
        };
        grid.gap_at(at.x, at.y)
    }

    /// Puts the picture under the pointer and the line at the gap.
    fn follow(&self) {
        if let Some(window) = self.root.window() {
            let corner = NSPoint::new(self.pointer.x - self.hold.x, self.pointer.y - self.hold.y);
            self.picture
                .setFrameOrigin(window.convertPointToScreen(corner));
        }
        match self.gap() {
            Some(gap) => {
                let line = NSRect::new(
                    NSPoint::new(gap.line.x, gap.line.y),
                    NSSize::new(gap.line.width, gap.line.height),
                );
                let line = self.root.convertRect_fromView(line, Some(&self.collection));
                self.line.setFrame(line);
                self.line.setHidden(false);
            }
            None => self.line.setHidden(true),
        }
    }

    /// How fast the tiles scroll under the pointer, in points a second:
    /// faster the nearer it is to the grid's top or bottom edge, and not at
    /// all with the pointer off the grid.
    fn speed(&self) -> f64 {
        if self.line.isHidden() {
            return 0.0;
        }
        let visible = self.collection.visibleRect();
        let y = self.collection.convertPoint_fromView(self.pointer, None).y;
        let up = visible.origin.y + EDGE - y;
        let down = y - (visible.origin.y + visible.size.height - EDGE);
        if up > 0.0 {
            -SPEED * (up / EDGE).min(1.0)
        } else if down > 0.0 {
            SPEED * (down / EDGE).min(1.0)
        } else {
            0.0
        }
    }

    /// Starts the tiles scrolling when the pointer has come near an edge.
    fn scroll_at_edge(&mut self) {
        if self.scrolled.is_none() && self.speed() != 0.0 {
            self.scrolled = Some(Instant::now());
            step_later();
        }
    }

    /// Scrolls the tiles as far as the time since their last step takes
    /// them. Answers whether they go on scrolling: not once the pointer has
    /// left the edge or the tiles are at their end.
    fn step(&mut self) -> bool {
        let (Some(last), Some(scroll)) = (self.scrolled, self.collection.enclosingScrollView())
        else {
            return false;
        };
        let now = Instant::now();
        let clip = scroll.contentView();
        let shown = clip.bounds();
        let room = (self.collection.frame().size.height - shown.size.height).max(0.0);
        let top = shown.origin.y + self.speed() * now.duration_since(last).as_secs_f64();
        let top = top.clamp(0.0, room);
        if top == shown.origin.y {
            self.scrolled = None;
            return false;
        }
        self.scrolled = Some(now);
        clip.scrollToPoint(NSPoint::new(shown.origin.x, top));
        scroll.reflectScrolledClipView(&clip);
        self.follow();
        true
    }

    /// Reports the tile dropped into the gap under the pointer.
    fn drop_tile(&self) {
        let (Some(gap), Some(source)) = (self.gap(), source_of(&self.collection)) else {
            return;
        };
        let owner = source.ivars().data.borrow().owner;
        (owner.post)(UiEvent::Node {
            id: owner.id,
            event: Event::Moved(Move {
                keys: vec![self.key.clone()],
                to: gap.to,
            }),
        });
    }
}

impl Drop for Carry {
    fn drop(&mut self) {
        if let Some(monitor) = self.monitor.take() {
            unsafe { NSEvent::removeMonitor(&monitor) };
        }
        if let Some(window) = self.picture.parentWindow() {
            window.removeChildWindow(&self.picture);
        }
        self.picture.orderOut(None);
        self.line.removeFromSuperview();
    }
}

/// Scrolls the tiles another step after a rest, while the pointer stays
/// near the edge.
fn step_later() {
    let when = DispatchTime::try_from(STEP).unwrap_or(DispatchTime::NOW);
    let _ = DispatchQueue::main().after(when, || {
        let scrolling = CARRY.with(|slot| slot.borrow_mut().as_mut().is_some_and(Carry::step));
        if scrolling {
            step_later();
        }
    });
}

fn rect(rect: NSRect) -> Rect {
    Rect {
        x: rect.origin.x,
        y: rect.origin.y,
        width: rect.size.width,
        height: rect.size.height,
    }
}

/// Cancels any active tile drag, dropping its floating panel, insertion line,
/// and local event monitor.
pub(crate) fn cancel() {
    let ended = CARRY
        .try_with(|slot| slot.borrow_mut().take())
        .ok()
        .flatten();
    drop(ended);
}

/// Cancels an active tile drag if it belongs to `collection`.
pub(crate) fn cancel_for(collection: &NSCollectionView) {
    // Process termination runs thread-local destructors in LIFO order, so
    // `CARRY` may already be destroyed when `UI` drops `TilesHost`.
    let ended = CARRY
        .try_with(|slot| {
            let mut slot = slot.borrow_mut();
            slot.as_ref()
                .is_some_and(|carry| &*carry.collection == collection)
                .then(|| slot.take())
                .flatten()
        })
        .ok()
        .flatten();
    drop(ended);
}

/// The key of the tile the pointer carries.
#[cfg(feature = "test-control")]
pub fn carried() -> Option<String> {
    CARRY.with(|slot| slot.borrow().as_ref().map(|carry| carry.key.clone()))
}
