//! The tile grid as an `NSCollectionView` with a grid layout: as many tiles
//! to a row as fit at their least width, stretched to share the row. The
//! collection view asks for the tiles it shows and reuses their views as it
//! scrolls, so a few thousand tiles cost only the visible ones; a changed
//! tile that has a view takes its new content in place. A tile is drawn
//! like a card and acts as a button: it lights up under the pointer and
//! while pressed, and reports a press released inside it. The selected
//! tile has the accent edge, and a check mark after its title where the
//! grid checks its selection. A tile's second line ends in the grid's
//! buttons, each its symbol, which light up and report a press of their
//! own instead of the tile's; the last one shows the tile's value in place
//! of its symbol, and a tile without buttons its value alone. Where the
//! grid lets its tiles move, a tile dragged off the place it was pressed at
//! is carried to another ([`carry`]).

use std::cell::{Cell as StdCell, RefCell};

use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObjectProtocol, ProtocolObject};
use objc2::{
    define_class, msg_send, AnyThread, ClassType, DeclaredClass, MainThreadMarker, MainThreadOnly,
    Message,
};
use objc2_app_kit::{
    NSAccessibility, NSAccessibilityButtonRole, NSAccessibilityRole, NSBox, NSCollectionView,
    NSCollectionViewDataSource, NSCollectionViewGridLayout, NSCollectionViewItem,
    NSCollectionViewLayout, NSColor, NSControlSize, NSEvent, NSFont, NSFontWeightMedium,
    NSImageView, NSIndexPathNSCollectionViewAdditions, NSLayoutConstraint,
    NSLayoutConstraintOrientation, NSLineBreakMode, NSProgressIndicator, NSProgressIndicatorStyle,
    NSScrollView, NSStackView, NSTextField, NSTrackingArea, NSTrackingAreaOptions, NSView,
};
use objc2_foundation::{
    NSArray, NSEdgeInsets, NSIndexPath, NSInteger, NSObject, NSPoint, NSRect, NSSize, NSString,
};

use egrio_ui::backend::{Event, UiEvent};
use egrio_ui::node::{Badge, Icon, KeyedChanges, TextStyle, Tile, TileButton, TileValue, Tiles};
#[cfg(feature = "test-control")]
use egrio_ui::order::Move;
use egrio_ui::reconcile::NodeId;

use super::style;
use super::widgets::{self, TEXT_COMPRESSION};

mod carry;

const TILE: &str = "tile";
/// Space between tiles, across and down.
const SPACING: f64 = 10.0;
/// Space inside a tile's edges.
const INSET: f64 = 14.0;
const CHECK: f64 = 12.0;
const HOVER_ALPHA: f64 = 0.035;
const PRESS_ALPHA: f64 = 0.08;
/// Space around a tile button's content, which its highlight covers.
const BUTTON_PADDING: f64 = 4.0;

/// Who a tile reports its press and its buttons' to.
#[derive(Clone, Copy)]
struct Owner {
    id: NodeId,
    post: fn(UiEvent),
}

#[derive(Default)]
struct TileState {
    key: String,
    title: String,
    tooltip: Option<String>,
    pressable: bool,
    selected: bool,
    owner: Option<Owner>,
    hovered: bool,
    /// The mouse went down on the tile and has not come up.
    tracking: bool,
    /// While tracking, whether the mouse is inside.
    inside: bool,
    /// Where in the window the mouse went down, until it comes up or leaves
    /// that place far enough to carry the tile.
    down: Option<NSPoint>,
}

impl TileState {
    fn post(&self, event: impl FnOnce(String) -> Event) {
        if let Some(owner) = self.owner {
            (owner.post)(UiEvent::Node {
                id: owner.id,
                event: event(self.key.clone()),
            });
        }
    }
}

pub struct TileIvars {
    surface: Retained<NSBox>,
    highlight: Retained<NSBox>,
    title: Retained<NSTextField>,
    check: Retained<NSImageView>,
    /// The check mark's width and the gap before it, zero unless selected.
    check_width: Retained<NSLayoutConstraint>,
    check_gap: Retained<NSLayoutConstraint>,
    kind: Retained<NSTextField>,
    detail: Retained<NSTextField>,
    detail_gap: Retained<NSLayoutConstraint>,
    badges: Retained<NSStackView>,
    badges_gap: Retained<NSLayoutConstraint>,
    badge_views: RefCell<Vec<(Retained<NSBox>, Retained<NSTextField>)>>,
    /// Trailing buttons/value stack, placed on either the first or second row.
    ends: Retained<NSStackView>,
    ends_y: Retained<NSLayoutConstraint>,
    ends_top_lead: Retained<NSLayoutConstraint>,
    ends_detail_lead: Retained<NSLayoutConstraint>,
    ends_badges_lead: Retained<NSLayoutConstraint>,
    buttons_below: StdCell<bool>,
    buttons: RefCell<Vec<Retained<ButtonView>>>,
    state: RefCell<TileState>,
    /// Whether the title is cut, which puts it in the tooltip.
    cut: StdCell<bool>,
}

define_class!(
    /// One tile: a card with its title over a line of kind, detail, mark
    /// and value. It takes every click inside it but on its buttons, so its
    /// labels never do.
    #[unsafe(super(NSView))]
    #[name = "EgrioTileView"]
    #[thread_kind = MainThreadOnly]
    #[ivars = TileIvars]
    pub struct TileView;

    unsafe impl NSObjectProtocol for TileView {}

    impl TileView {
        #[unsafe(method_id(hitTest:))]
        fn hit_test(&self, point: NSPoint) -> Option<Retained<NSView>> {
            let hit: Option<Retained<NSView>> = unsafe { msg_send![super(self), hitTest: point] };
            hit.map(|hit| {
                let buttons = self.ivars().buttons.borrow();
                let button = buttons.iter().find(|button| {
                    button.ivars().index.get().is_some() && hit.isDescendantOf(button)
                });
                match button {
                    Some(button) => Retained::into_super(button.clone()),
                    None => Retained::into_super(self.retain()),
                }
            })
        }

        #[unsafe(method(mouseDown:))]
        fn mouse_down(&self, event: &NSEvent) {
            let mut state = self.ivars().state.borrow_mut();
            state.down = Some(event.locationInWindow());
            if state.pressable {
                state.tracking = true;
                state.inside = true;
            }
            drop(state);
            self.refresh_highlight();
        }

        #[unsafe(method(mouseDragged:))]
        fn mouse_dragged(&self, event: &NSEvent) {
            let at = event.locationInWindow();
            let left = |down: &mut NSPoint| (at.x - down.x).hypot(at.y - down.y) > carry::SLACK;
            let down = self.ivars().state.borrow_mut().down.take_if(left);
            // Off the place of the press the pointer carries the tile, where
            // its grid lets it move, and the press is off.
            if down.is_some_and(|down| carry::begin(self, down, at)) {
                let mut state = self.ivars().state.borrow_mut();
                state.tracking = false;
                state.inside = false;
                drop(state);
                self.refresh_highlight();
                return;
            }
            let inside = contains(self, event);
            let mut state = self.ivars().state.borrow_mut();
            if state.tracking && state.inside != inside {
                state.inside = inside;
                drop(state);
                self.refresh_highlight();
            }
        }

        #[unsafe(method(mouseUp:))]
        fn mouse_up(&self, event: &NSEvent) {
            let inside = contains(self, event);
            let mut state = self.ivars().state.borrow_mut();
            let pressed = state.tracking && inside && state.pressable;
            state.tracking = false;
            state.inside = false;
            state.down = None;
            drop(state);
            self.refresh_highlight();
            if pressed {
                self.ivars().state.borrow().post(Event::TilePressed);
            }
        }

        #[unsafe(method(mouseEntered:))]
        fn mouse_entered(&self, _event: &NSEvent) {
            self.ivars().state.borrow_mut().hovered = true;
            self.refresh_highlight();
        }

        #[unsafe(method(mouseExited:))]
        fn mouse_exited(&self, _event: &NSEvent) {
            self.ivars().state.borrow_mut().hovered = false;
            self.refresh_highlight();
        }

        #[unsafe(method(layout))]
        fn layout(&self) {
            let _: () = unsafe { msg_send![super(self), layout] };
            let title = &self.ivars().title;
            let cut = title.intrinsicContentSize().width > title.frame().size.width + 0.5;
            if cut != self.ivars().cut.replace(cut) {
                self.refresh_tooltip();
            }
        }

        #[unsafe(method(isAccessibilityElement))]
        fn is_accessibility_element(&self) -> bool {
            true
        }

        #[unsafe(method_id(accessibilityRole))]
        fn accessibility_role(&self) -> Option<Retained<NSAccessibilityRole>> {
            Some(unsafe { NSAccessibilityButtonRole }.retain())
        }

        #[unsafe(method(isAccessibilityEnabled))]
        fn is_accessibility_enabled(&self) -> bool {
            self.ivars().state.borrow().pressable
        }

        #[unsafe(method(isAccessibilitySelected))]
        fn is_accessibility_selected(&self) -> bool {
            self.ivars().state.borrow().selected
        }

        #[unsafe(method_id(accessibilityLabel))]
        fn accessibility_label(&self) -> Option<Retained<NSString>> {
            let ivars = self.ivars();
            let buttons = ivars.buttons.borrow();
            let value = buttons.last().map(|button| &button.ivars().value);
            let parts: Vec<String> = [&ivars.title, &ivars.kind, &ivars.detail]
                .into_iter()
                .chain(value)
                .filter(|field| !field.isHidden())
                .map(|field| field.stringValue().to_string())
                .filter(|text| !text.is_empty())
                .collect();
            Some(NSString::from_str(&parts.join(", ")))
        }

        #[unsafe(method(accessibilityPerformPress))]
        fn accessibility_perform_press(&self) -> bool {
            let state = self.ivars().state.borrow();
            if state.pressable {
                state.post(Event::TilePressed);
            }
            state.pressable
        }
    }
);

pub struct ButtonIvars {
    highlight: Retained<NSBox>,
    value: Retained<NSTextField>,
    symbol: Retained<NSImageView>,
    shown_symbol: StdCell<Option<Icon>>,
    spinner: Retained<NSProgressIndicator>,
    /// Which of the grid's buttons it is, on a tile that has them; without
    /// it the view only shows the tile's value.
    index: StdCell<Option<usize>>,
    /// The pointer is over it.
    hovered: StdCell<bool>,
    /// The mouse went down on the button and has not come up; while it is
    /// down, whether it is inside.
    tracking: StdCell<bool>,
    inside: StdCell<bool>,
}

define_class!(
    /// One of a tile's buttons at the end of its second line: its symbol,
    /// or in the last one the tile's value.
    #[unsafe(super(NSView))]
    #[name = "EgrioTileButton"]
    #[thread_kind = MainThreadOnly]
    #[ivars = ButtonIvars]
    pub struct ButtonView;

    unsafe impl NSObjectProtocol for ButtonView {}

    impl ButtonView {
        #[unsafe(method(mouseDown:))]
        fn mouse_down(&self, _event: &NSEvent) {
            self.ivars().tracking.set(true);
            self.ivars().inside.set(true);
            self.refresh();
        }

        #[unsafe(method(mouseDragged:))]
        fn mouse_dragged(&self, event: &NSEvent) {
            if self.ivars().tracking.get() {
                self.ivars().inside.set(contains(self, event));
                self.refresh();
            }
        }

        #[unsafe(method(mouseUp:))]
        fn mouse_up(&self, event: &NSEvent) {
            let pressed = self.ivars().tracking.replace(false) && contains(self, event);
            self.ivars().inside.set(false);
            self.refresh();
            if pressed {
                self.press();
            }
        }

        #[unsafe(method(mouseEntered:))]
        fn mouse_entered(&self, _event: &NSEvent) {
            self.hover(true);
        }

        #[unsafe(method(mouseExited:))]
        fn mouse_exited(&self, _event: &NSEvent) {
            self.hover(false);
        }

        #[unsafe(method(isAccessibilityElement))]
        fn is_accessibility_element(&self) -> bool {
            self.ivars().index.get().is_some()
        }

        #[unsafe(method_id(accessibilityRole))]
        fn accessibility_role(&self) -> Option<Retained<NSAccessibilityRole>> {
            Some(unsafe { NSAccessibilityButtonRole }.retain())
        }

        #[unsafe(method(accessibilityPerformPress))]
        fn accessibility_perform_press(&self) -> bool {
            self.press()
        }
    }
);

impl ButtonView {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        let value = label(
            mtm,
            &*unsafe { NSFont::monospacedDigitSystemFontOfSize_weight(11.0, NSFontWeightMedium) },
            &NSColor::secondaryLabelColor(),
        );
        priorities(&value, 750.0, 760.0);
        let symbol = NSImageView::new(mtm);
        symbol.setContentTintColor(Some(&NSColor::secondaryLabelColor()));
        symbol.setAccessibilityElement(false);
        symbol.setHidden(true);
        symbol.setTranslatesAutoresizingMaskIntoConstraints(false);
        let spinner = NSProgressIndicator::new(mtm);
        spinner.setStyle(NSProgressIndicatorStyle::Spinning);
        spinner.setControlSize(NSControlSize::Mini);
        spinner.setIndeterminate(true);
        spinner.setDisplayedWhenStopped(false);
        spinner.setTranslatesAutoresizingMaskIntoConstraints(false);
        let highlight = NSBox::new(mtm);
        highlight.setBoxType(objc2_app_kit::NSBoxType::Custom);
        highlight.setTitlePosition(objc2_app_kit::NSTitlePosition::NoTitle);
        highlight.setCornerRadius(5.0);
        highlight.setBorderWidth(0.0);
        highlight.setHidden(true);
        let this = Self::alloc(mtm).set_ivars(ButtonIvars {
            highlight: highlight.clone(),
            value: value.clone(),
            symbol: symbol.clone(),
            shown_symbol: StdCell::new(None),
            spinner: spinner.clone(),
            index: StdCell::new(None),
            hovered: StdCell::new(false),
            tracking: StdCell::new(false),
            inside: StdCell::new(false),
        });
        let this: Retained<Self> = unsafe { msg_send![super(this), init] };
        this.setTranslatesAutoresizingMaskIntoConstraints(false);
        widgets::pin(&highlight, &this, 0.0);
        for view in [value.as_ref() as &NSView, symbol.as_ref(), spinner.as_ref()] {
            this.addSubview(view);
        }
        let mut constraints = Vec::new();
        for view in [value.as_ref() as &NSView, symbol.as_ref(), spinner.as_ref()] {
            constraints.push(
                view.trailingAnchor()
                    .constraintEqualToAnchor_constant(&this.trailingAnchor(), -BUTTON_PADDING),
            );
            constraints.push(
                view.centerYAnchor()
                    .constraintEqualToAnchor(&this.centerYAnchor()),
            );
            // As wide as what it shows, whichever of them that is.
            constraints.push(
                this.leadingAnchor()
                    .constraintLessThanOrEqualToAnchor_constant(
                        &view.leadingAnchor(),
                        -BUTTON_PADDING,
                    ),
            );
        }
        let tight = this.widthAnchor().constraintEqualToConstant(0.0);
        tight.setPriority(250.0);
        constraints.push(tight);
        constraints.push(this.heightAnchor().constraintEqualToConstant(20.0));
        NSLayoutConstraint::activateConstraints(&NSArray::from_retained_slice(&constraints));
        let area = unsafe {
            NSTrackingArea::initWithRect_options_owner_userInfo(
                NSTrackingArea::alloc(),
                NSRect::ZERO,
                NSTrackingAreaOptions::MouseEnteredAndExited
                    | NSTrackingAreaOptions::ActiveInKeyWindow
                    | NSTrackingAreaOptions::InVisibleRect,
                Some(this.as_ref() as &AnyObject),
                None,
            )
        };
        this.addTrackingArea(&area);
        this
    }

    fn tile(&self) -> Option<Retained<TileView>> {
        // The button is in the tile's line of them.
        let line = unsafe { self.superview() }?;
        unsafe { line.superview() }.and_then(|view| view.downcast::<TileView>().ok())
    }

    /// Reports its press for its tile, while it is one of the grid's
    /// buttons.
    fn press(&self) -> bool {
        let (Some(index), Some(tile)) = (self.ivars().index.get(), self.tile()) else {
            return false;
        };
        let state = tile.ivars().state.borrow();
        state.post(|key| Event::TileButton { key, index });
        true
    }

    /// The pointer came over it or left: it lights up in its tile's place.
    fn hover(&self, hovered: bool) {
        self.ivars().hovered.set(hovered);
        self.refresh();
        if let Some(tile) = self.tile() {
            tile.refresh_highlight();
        }
    }

    /// Lights up under the pointer and while pressed, when it takes a
    /// press.
    fn refresh(&self) {
        let ivars = self.ivars();
        let alpha = if ivars.index.get().is_none() {
            None
        } else if ivars.tracking.get() && ivars.inside.get() {
            Some(PRESS_ALPHA * 1.5)
        } else if ivars.hovered.get() {
            Some(HOVER_ALPHA * 2.0)
        } else {
            None
        };
        match alpha {
            Some(alpha) => {
                ivars
                    .highlight
                    .setFillColor(&NSColor::labelColor().colorWithAlphaComponent(alpha));
                ivars.highlight.setHidden(false);
            }
            None => ivars.highlight.setHidden(true),
        }
    }

    /// Shows `value`, or without one the symbol of `button`, the one of the
    /// grid's it is on a tile that has them.
    fn show(&self, value: &TileValue, button: Option<(usize, &TileButton)>) {
        let ivars = self.ivars();
        ivars.index.set(button.map(|(index, _)| index));
        match value {
            TileValue::Text { text: shown, tone } => {
                ivars.value.setStringValue(&NSString::from_str(shown));
                ivars.value.setTextColor(Some(&style::color(*tone)));
                ivars.value.setHidden(false);
            }
            TileValue::None | TileValue::Progress => {
                ivars.value.setStringValue(&NSString::from_str(""));
                ivars.value.setHidden(true);
            }
        }
        match value {
            TileValue::Progress => unsafe { ivars.spinner.startAnimation(None) },
            _ => unsafe { ivars.spinner.stopAnimation(None) },
        }
        let icon = button
            .filter(|_| *value == TileValue::None)
            .map(|(_, button)| button.icon);
        if ivars.shown_symbol.replace(icon) != icon {
            let symbol = icon.and_then(style::symbol);
            ivars.symbol.setImage(symbol.as_deref());
            ivars.symbol.setHidden(symbol.is_none());
        }
        let label = button.map(|(_, button)| button.label.as_str());
        super::hover_help::set(self, label);
        self.setAccessibilityLabel(label.map(NSString::from_str).as_deref());
        self.refresh();
    }
}

fn contains(view: &NSView, event: &NSEvent) -> bool {
    let point = view.convertPoint_fromView(event.locationInWindow(), None);
    view.mouse_inRect(point, view.bounds())
}

fn label(mtm: MainThreadMarker, font: &NSFont, color: &NSColor) -> Retained<NSTextField> {
    let field = NSTextField::labelWithString(&NSString::from_str(""), mtm);
    field.setFont(Some(font));
    field.setTextColor(Some(color));
    field.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
    field.setMaximumNumberOfLines(1);
    field.setAccessibilityElement(false);
    field.setTranslatesAutoresizingMaskIntoConstraints(false);
    field
}

fn priorities(view: &NSView, hugging: f32, compression: f32) {
    view.setContentHuggingPriority_forOrientation(
        hugging,
        NSLayoutConstraintOrientation::Horizontal,
    );
    view.setContentCompressionResistancePriority_forOrientation(
        compression,
        NSLayoutConstraintOrientation::Horizontal,
    );
}

fn tile_badge(mtm: MainThreadMarker) -> (Retained<NSBox>, Retained<NSTextField>) {
    let surface = NSBox::new(mtm);
    surface.setBoxType(objc2_app_kit::NSBoxType::Custom);
    surface.setTitlePosition(objc2_app_kit::NSTitlePosition::NoTitle);
    surface.setCornerRadius(4.0);
    surface.setBorderWidth(0.0);
    surface.setContentViewMargins(NSSize {
        width: 0.0,
        height: 0.0,
    });
    surface.setTranslatesAutoresizingMaskIntoConstraints(false);
    let font = unsafe { NSFont::systemFontOfSize_weight(10.0, NSFontWeightMedium) };
    let text = label(mtm, &font, &NSColor::secondaryLabelColor());
    text.setAllowsExpansionToolTips(true);
    if let Some(content) = surface.contentView() {
        content.addSubview(&text);
        NSLayoutConstraint::activateConstraints(&NSArray::from_retained_slice(&[
            text.leadingAnchor()
                .constraintEqualToAnchor_constant(&content.leadingAnchor(), 5.0),
            text.trailingAnchor()
                .constraintEqualToAnchor_constant(&content.trailingAnchor(), -5.0),
            text.topAnchor()
                .constraintEqualToAnchor_constant(&content.topAnchor(), 2.0),
            text.bottomAnchor()
                .constraintEqualToAnchor_constant(&content.bottomAnchor(), -1.0),
        ]));
    }
    priorities(&surface, 750.0, 750.0);
    (surface, text)
}

impl TileView {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        let secondary = style::font(TextStyle::Caption);
        let title = label(
            mtm,
            &*unsafe { NSFont::systemFontOfSize_weight(13.0, NSFontWeightMedium) },
            &NSColor::labelColor(),
        );
        let kind = label(mtm, &secondary, &NSColor::secondaryLabelColor());
        let detail = label(mtm, &secondary, &NSColor::tertiaryLabelColor());
        priorities(&title, 750.0, TEXT_COMPRESSION);
        priorities(&kind, 750.0, 500.0);
        // The detail gives way first when the line is too narrow.
        priorities(&detail, 750.0, 250.0);
        let check = NSImageView::new(mtm);
        check.setImage(style::symbol(Icon::Check).as_deref());
        check.setContentTintColor(Some(&NSColor::controlAccentColor()));
        check.setAccessibilityElement(false);
        check.setTranslatesAutoresizingMaskIntoConstraints(false);
        let badges = NSStackView::new(mtm);
        badges.setSpacing(4.0);
        badges.setAlignment(objc2_app_kit::NSLayoutAttribute::CenterY);
        badges.setDetachesHiddenViews(true);
        badges.setTranslatesAutoresizingMaskIntoConstraints(false);
        priorities(&badges, 750.0, 400.0);
        let ends = NSStackView::new(mtm);
        ends.setSpacing(0.0);
        ends.setAlignment(objc2_app_kit::NSLayoutAttribute::CenterY);
        ends.setTranslatesAutoresizingMaskIntoConstraints(false);
        priorities(&ends, 750.0, 1000.0);

        let surface = widgets::card_box(mtm);
        let highlight = NSBox::new(mtm);
        highlight.setBoxType(objc2_app_kit::NSBoxType::Custom);
        highlight.setTitlePosition(objc2_app_kit::NSTitlePosition::NoTitle);
        highlight.setCornerRadius(10.0);
        highlight.setBorderWidth(0.0);
        highlight.setHidden(true);

        let detail_gap = detail
            .leadingAnchor()
            .constraintEqualToAnchor_constant(&kind.trailingAnchor(), 0.0);
        let badges_gap = badges
            .leadingAnchor()
            .constraintEqualToAnchor_constant(&detail.trailingAnchor(), 0.0);
        let ends_top_lead = ends
            .leadingAnchor()
            .constraintGreaterThanOrEqualToAnchor_constant(&check.trailingAnchor(), 6.0);
        let ends_detail_lead = ends
            .leadingAnchor()
            .constraintGreaterThanOrEqualToAnchor_constant(&detail.trailingAnchor(), 6.0);
        let ends_badges_lead = ends
            .leadingAnchor()
            .constraintGreaterThanOrEqualToAnchor_constant(&badges.trailingAnchor(), 6.0);

        let ends_y = ends
            .centerYAnchor()
            .constraintEqualToAnchor_constant(&title.centerYAnchor(), 0.0);

        let this = Self::alloc(mtm).set_ivars(TileIvars {
            surface: surface.clone(),
            highlight: highlight.clone(),
            title: title.clone(),
            check: check.clone(),
            check_width: check.widthAnchor().constraintEqualToConstant(0.0),
            check_gap: check
                .leadingAnchor()
                .constraintEqualToAnchor_constant(&title.trailingAnchor(), 0.0),
            kind: kind.clone(),
            detail: detail.clone(),
            detail_gap: detail_gap.clone(),
            badges: badges.clone(),
            badges_gap: badges_gap.clone(),
            badge_views: RefCell::new(Vec::new()),
            ends: ends.clone(),
            ends_y: ends_y.clone(),
            ends_top_lead: ends_top_lead.clone(),
            ends_detail_lead: ends_detail_lead.clone(),
            ends_badges_lead: ends_badges_lead.clone(),
            buttons_below: StdCell::new(false),
            buttons: RefCell::new(Vec::new()),
            state: RefCell::new(TileState::default()),
            cut: StdCell::new(false),
        });
        let this: Retained<Self> = unsafe { msg_send![super(this), init] };
        for view in [&*surface, &*highlight] {
            widgets::pin(view, &this, 0.0);
        }
        for view in [
            title.as_ref() as &NSView,
            check.as_ref(),
            ends.as_ref(),
            kind.as_ref(),
            detail.as_ref(),
            badges.as_ref(),
        ] {
            this.addSubview(view);
        }
        let ivars = this.ivars();
        NSLayoutConstraint::activateConstraints(&NSArray::from_retained_slice(&[
            title
                .leadingAnchor()
                .constraintEqualToAnchor_constant(&this.leadingAnchor(), INSET),
            title
                .centerYAnchor()
                .constraintEqualToAnchor_constant(&this.centerYAnchor(), -11.0),
            ivars.check_gap.clone(),
            ivars.check_width.clone(),
            check.heightAnchor().constraintEqualToConstant(CHECK),
            check
                .centerYAnchor()
                .constraintEqualToAnchor(&title.centerYAnchor()),
            check
                .trailingAnchor()
                .constraintLessThanOrEqualToAnchor_constant(&this.trailingAnchor(), -INSET),
            ends_top_lead,
            ends.trailingAnchor()
                .constraintEqualToAnchor_constant(&this.trailingAnchor(), -INSET + BUTTON_PADDING),
            ivars.ends_y.clone(),
            kind.leadingAnchor()
                .constraintEqualToAnchor_constant(&this.leadingAnchor(), INSET),
            kind.centerYAnchor()
                .constraintEqualToAnchor_constant(&this.centerYAnchor(), 11.0),
            detail_gap,
            detail
                .firstBaselineAnchor()
                .constraintEqualToAnchor(&kind.firstBaselineAnchor()),
            detail
                .trailingAnchor()
                .constraintLessThanOrEqualToAnchor_constant(&this.trailingAnchor(), -INSET),
            badges_gap,
            badges
                .trailingAnchor()
                .constraintLessThanOrEqualToAnchor_constant(&this.trailingAnchor(), -INSET),
            badges
                .centerYAnchor()
                .constraintEqualToAnchor(&kind.centerYAnchor()),
        ]));
        let area = unsafe {
            NSTrackingArea::initWithRect_options_owner_userInfo(
                NSTrackingArea::alloc(),
                NSRect::ZERO,
                NSTrackingAreaOptions::MouseEnteredAndExited
                    | NSTrackingAreaOptions::ActiveInKeyWindow
                    | NSTrackingAreaOptions::InVisibleRect,
                Some(this.as_ref() as &AnyObject),
                None,
            )
        };
        this.addTrackingArea(&area);
        this
    }

    fn refresh_highlight(&self) {
        let state = self.ivars().state.borrow();
        // A button under the pointer lights up in the tile's place.
        let over_button = self.ivars().buttons.borrow().iter().any(|button| {
            let button = button.ivars();
            button.index.get().is_some() && button.hovered.get()
        });
        let alpha = if state.tracking && state.inside {
            Some(PRESS_ALPHA)
        } else if state.hovered && state.pressable && !over_button {
            Some(HOVER_ALPHA)
        } else {
            None
        };
        let highlight = &self.ivars().highlight;
        match alpha {
            Some(alpha) => {
                highlight.setFillColor(&NSColor::labelColor().colorWithAlphaComponent(alpha));
                highlight.setHidden(false);
            }
            None => highlight.setHidden(true),
        }
    }

    /// The tile's tooltip, led by its title while the title is cut.
    fn refresh_tooltip(&self) {
        let state = self.ivars().state.borrow();
        let tooltip = Tile::combine_tooltip(
            &state.title,
            self.ivars().cut.get(),
            state.tooltip.as_deref(),
        );
        super::hover_help::set(self, tooltip.as_deref());
    }

    /// Shows `tile`, reporting its press and its buttons' to `owner`, with
    /// the grid's way of marking its selection and the grid's buttons.
    fn show(&self, tile: &Tile, owner: Owner, grid: &Tiles) {
        let ivars = self.ivars();
        {
            let mut state = ivars.state.borrow_mut();
            if state.key != tile.key {
                state.tracking = false;
                state.down = None;
            }
            state.key = tile.key.clone();
            state.title = tile.title.clone();
            state.tooltip = tile.tooltip.clone();
            state.pressable = tile.pressable;
            state.selected = tile.selected;
            state.owner = Some(owner);
        }
        ivars.title.setStringValue(&NSString::from_str(&tile.title));
        ivars.kind.setStringValue(&NSString::from_str(&tile.kind));
        let formatted_detail = tile.formatted_detail();
        ivars.detail.setStringValue(&NSString::from_str(
            formatted_detail.as_deref().unwrap_or_default(),
        ));
        ivars
            .detail_gap
            .setConstant(if formatted_detail.is_some() { 4.0 } else { 0.0 });
        self.show_badges(&tile.badges);
        let checked = tile.selected && grid.check;
        ivars.check.setHidden(!checked);
        ivars
            .check_width
            .setConstant(if checked { CHECK } else { 0.0 });
        ivars.check_gap.setConstant(if checked { 5.0 } else { 0.0 });
        // The one in use has the accent edge.
        if tile.selected {
            ivars.surface.setBorderColor(&NSColor::controlAccentColor());
            ivars.surface.setBorderWidth(2.0);
        } else {
            ivars.surface.setBorderColor(&NSColor::separatorColor());
            ivars.surface.setBorderWidth(1.0);
        }
        if ivars.buttons_below.replace(grid.buttons_below) != grid.buttons_below {
            ivars
                .ends_y
                .setConstant(if grid.buttons_below { 22.0 } else { 0.0 });
            ivars.ends_top_lead.setActive(!grid.buttons_below);
            ivars.ends_detail_lead.setActive(grid.buttons_below);
            ivars.ends_badges_lead.setActive(grid.buttons_below);
        }
        self.show_ends(tile, grid);
        self.setAlphaValue(if tile.dimmed { 0.55 } else { 1.0 });
        self.refresh_highlight();
        self.refresh_tooltip();
    }

    fn show_badges(&self, badges: &[Badge]) {
        let ivars = self.ivars();
        let has_badges = !badges.is_empty();
        ivars.badges.setHidden(!has_badges);
        ivars
            .badges_gap
            .setConstant(if has_badges { 6.0 } else { 0.0 });
        let mut pool = ivars.badge_views.borrow_mut();
        if pool.len() < badges.len() {
            let mtm = MainThreadMarker::from(self);
            while pool.len() < badges.len() {
                let item = tile_badge(mtm);
                ivars.badges.addArrangedSubview(&item.0);
                pool.push(item);
            }
        }
        let len = badges.len();
        for (idx, (surface, label)) in pool.iter().enumerate() {
            if let Some(badge) = badges.get(idx) {
                widgets::style_badge(label, surface, badge);
                let resist = if idx + 1 == len { 250.0 } else { 750.0 };
                priorities(surface, 750.0, resist);
                priorities(label, 750.0, resist);
                surface.setHidden(false);
            } else {
                surface.setHidden(true);
            }
        }
    }

    /// Ends the second line in the grid's buttons, the last of which shows
    /// the tile's value, or in the value alone on a tile without buttons.
    fn show_ends(&self, tile: &Tile, grid: &Tiles) {
        let ivars = self.ivars();
        let mut views = ivars.buttons.borrow_mut();
        let count = grid.buttons.len().max(1);
        if views.len() != count {
            for view in views.drain(..) {
                view.removeFromSuperview();
            }
            let mtm = MainThreadMarker::from(self);
            views.extend((0..count).map(|_| ButtonView::new(mtm)));
            for view in views.iter() {
                ivars.ends.addArrangedSubview(view);
            }
        }
        let last = count - 1;
        for (index, view) in views.iter().enumerate() {
            let button = grid
                .buttons
                .get(index)
                .filter(|_| tile.buttons)
                .map(|button| (index, button));
            view.setHidden(button.is_none() && index != last);
            let value = if index == last {
                &tile.value
            } else {
                &TileValue::None
            };
            view.show(value, button);
        }
    }
}

define_class!(
    /// The item the collection view makes and reuses for each tile; its view
    /// is a tile view, made in code.
    #[unsafe(super(NSCollectionViewItem))]
    #[name = "EgrioTileItem"]
    #[thread_kind = MainThreadOnly]
    pub struct TileItem;

    unsafe impl NSObjectProtocol for TileItem {}

    impl TileItem {
        #[unsafe(method(loadView))]
        fn load_view(&self) {
            self.setView(&TileView::new(MainThreadMarker::from(self)));
        }
    }
);

struct Data {
    owner: Owner,
    tiles: Tiles,
}

pub struct SourceIvars {
    data: RefCell<Data>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[name = "EgrioTilesSource"]
    #[thread_kind = MainThreadOnly]
    #[ivars = SourceIvars]
    pub struct TilesSource;

    unsafe impl NSObjectProtocol for TilesSource {}

    unsafe impl NSCollectionViewDataSource for TilesSource {
        #[unsafe(method(collectionView:numberOfItemsInSection:))]
        fn number_of_items(&self, _view: &NSCollectionView, _section: NSInteger) -> NSInteger {
            self.ivars().data.borrow().tiles.tiles.len() as NSInteger
        }

        #[unsafe(method_id(collectionView:itemForRepresentedObjectAtIndexPath:))]
        fn item_for(
            &self,
            view: &NSCollectionView,
            path: &NSIndexPath,
        ) -> Retained<NSCollectionViewItem> {
            let item = view.makeItemWithIdentifier_forIndexPath(&NSString::from_str(TILE), path);
            let data = self.ivars().data.borrow();
            let tile = usize::try_from(path.item())
                .ok()
                .and_then(|index| data.tiles.tiles.get(index));
            if let (Some(tile), Ok(tile_view)) = (tile, item.view().downcast::<TileView>()) {
                tile_view.show(tile, data.owner, &data.tiles);
            }
            item
        }
    }
);

pub struct TilesHost {
    container: Retained<NSView>,
    collection: Retained<NSCollectionView>,
    layout: Retained<NSCollectionViewGridLayout>,
    source: Retained<TilesSource>,
    empty: Retained<NSTextField>,
}

impl TilesHost {
    pub fn new(mtm: MainThreadMarker, id: NodeId, props: &Tiles, post: fn(UiEvent)) -> Self {
        let source = TilesSource::alloc(mtm).set_ivars(SourceIvars {
            data: RefCell::new(Data {
                owner: Owner { id, post },
                tiles: props.clone(),
            }),
        });
        let source: Retained<TilesSource> = unsafe { msg_send![super(source), init] };
        let clear = NSArray::from_retained_slice(&[NSColor::clearColor()]);
        let layout = NSCollectionViewGridLayout::new(mtm);
        layout.setMinimumInteritemSpacing(SPACING);
        layout.setMinimumLineSpacing(SPACING);
        layout.setMargins(NSEdgeInsets {
            top: 0.0,
            left: 0.0,
            bottom: 0.0,
            right: 0.0,
        });
        layout.setBackgroundColors(Some(&clear));
        let collection = NSCollectionView::new(mtm);
        let base: &NSCollectionViewLayout = &layout;
        collection.setCollectionViewLayout(Some(base));
        collection.setBackgroundColors(Some(&clear));
        collection.setSelectable(false);
        unsafe {
            collection.registerClass_forItemWithIdentifier(
                Some(TileItem::class()),
                &NSString::from_str(TILE),
            );
        }
        collection.setDataSource(Some(ProtocolObject::from_ref(&*source)));
        let scroll = NSScrollView::new(mtm);
        scroll.setDocumentView(Some(&collection));
        scroll.setHasVerticalScroller(true);
        scroll.setAutohidesScrollers(true);
        scroll.setDrawsBackground(false);
        let container = NSView::new(mtm);
        widgets::pin(&scroll, &container, 0.0);
        let empty = NSTextField::labelWithString(&NSString::from_str(""), mtm);
        empty.setTextColor(Some(&NSColor::secondaryLabelColor()));
        empty.setFont(Some(&style::font(TextStyle::Caption)));
        empty.setTranslatesAutoresizingMaskIntoConstraints(false);
        container.addSubview(&empty);
        NSLayoutConstraint::activateConstraints(&NSArray::from_retained_slice(&[
            empty
                .centerXAnchor()
                .constraintEqualToAnchor(&container.centerXAnchor()),
            empty
                .centerYAnchor()
                .constraintEqualToAnchor(&container.centerYAnchor()),
        ]));
        let host = Self {
            container,
            collection,
            layout,
            source,
            empty,
        };
        host.size_tiles(props);
        host.show_empty(props, None);
        host.collection.reloadData();
        host
    }

    pub fn view(&self) -> Retained<NSView> {
        self.container.clone()
    }

    pub fn update(&self, props: &Tiles) {
        let old = std::mem::replace(
            &mut self.source.ivars().data.borrow_mut().tiles,
            props.clone(),
        );
        if old.min_width != props.min_width || old.height != props.height {
            self.size_tiles(props);
        }
        if old.check != props.check
            || old.buttons != props.buttons
            || old.buttons_below != props.buttons_below
        {
            self.collection.reloadData();
            self.show_empty(props, Some(&old));
            return;
        }
        match props.tile_changes(&old) {
            KeyedChanges::None => {}
            KeyedChanges::Edit {
                removed,
                inserted,
                changed,
            } if removed.is_empty() && inserted.is_empty() => self.refill(props, &changed),
            _ => self.collection.reloadData(),
        }
        self.show_empty(props, Some(&old));
    }

    /// Gives the tiles that have views their new content; the others take it
    /// when the collection view asks for them.
    fn refill(&self, props: &Tiles, changed: &[usize]) {
        let owner = self.source.ivars().data.borrow().owner;
        for &index in changed {
            let path = NSIndexPath::indexPathForItem_inSection(index as NSInteger, 0);
            let view = self
                .collection
                .itemAtIndexPath(&path)
                .and_then(|item| item.view().downcast::<TileView>().ok());
            if let (Some(view), Some(tile)) = (view, props.tiles.get(index)) {
                view.show(tile, owner, props);
            }
        }
    }

    /// Tiles at least `min_width` wide, sharing what a row has left.
    fn size_tiles(&self, props: &Tiles) {
        self.layout
            .setMinimumItemSize(NSSize::new(props.min_width, props.height));
        self.layout
            .setMaximumItemSize(NSSize::new(f64::from(u16::MAX), props.height));
    }

    fn show_empty(&self, props: &Tiles, old: Option<&Tiles>) {
        let empty = props.tiles.is_empty();
        if old.is_none_or(|old| old.tiles.is_empty() != empty || old.empty != props.empty) {
            self.empty.setStringValue(&NSString::from_str(if empty {
                props.empty.as_deref().unwrap_or("")
            } else {
                ""
            }));
            self.empty.setHidden(!empty);
        }
    }
}

impl Drop for TilesHost {
    fn drop(&mut self) {
        carry::cancel_for(&self.collection);
    }
}

pub(crate) use carry::cancel as cancel_carry;

/// Whether the grid's tiles can be dragged to another place.
#[cfg(feature = "test-control")]
pub fn tiles_move(collection: &NSCollectionView) -> bool {
    carry::source_of(collection)
        .is_some_and(|source| source.ivars().data.borrow().tiles.on_move.is_some())
}

/// Drops the `from`th tile before the `to`th, as a finished carry does.
#[cfg(feature = "test-control")]
pub fn drop_tile(collection: &NSCollectionView, from: usize, to: usize) -> Result<(), String> {
    let source = carry::source_of(collection).ok_or("not an interface grid")?;
    let data = source.ivars().data.borrow();
    let tiles = &data.tiles;
    tiles.on_move.as_ref().ok_or("the tiles do not move")?;
    let tile = tiles.tiles.get(from).ok_or("no such tile")?;
    if from < tiles.fixed {
        return Err("the tile keeps its place".into());
    }
    (data.owner.post)(UiEvent::Node {
        id: data.owner.id,
        event: Event::Moved(Move {
            keys: vec![tile.key.clone()],
            to: to.max(tiles.fixed),
        }),
    });
    Ok(())
}

/// Whether a press on `view` is a press on a tile itself.
#[cfg(feature = "test-control")]
pub fn is_tile(view: &NSView) -> bool {
    view.downcast_ref::<TileView>().is_some()
}

#[cfg(feature = "test-control")]
pub use carry::carried;
