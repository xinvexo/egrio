//! The traffic chart's view: GPU-composited `CAShapeLayer` sublayers for the
//! static dashed guides and the four wave paths (download/upload areas and
//! lines), mapped from the chart's 100 × 100 top-left box into Core Animation's
//! bottom-left coordinates. Implicit layer actions are disabled via `actions`
//! so updates coalesce into AppKit's regular run-loop commit without animation
//! frames or premature `CATransaction` flushes.

use std::cell::{Cell, RefCell};

use block2::StackBlock;
use objc2::rc::Retained;
use objc2::runtime::{NSObjectProtocol, ProtocolObject};
use objc2::{define_class, msg_send, DeclaredClass, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSAccessibility, NSAppearanceCustomization, NSColor, NSView, NSViewLayerContentsRedrawPolicy,
};
use objc2_core_graphics::CGMutablePath;
use objc2_foundation::{NSArray, NSDictionary, NSNull, NSNumber, NSRect, NSSize, NSString};
use objc2_quartz_core::{kCALineCapRound, kCALineJoinRound, CAAction, CAShapeLayer};

use egrio_ui::node::{Chart, Path, PathCommand};

pub struct ChartIvars {
    chart: RefCell<Chart>,
    last_size: Cell<NSSize>,
    guides: Retained<CAShapeLayer>,
    download_area: Retained<CAShapeLayer>,
    upload_area: Retained<CAShapeLayer>,
    download_line: Retained<CAShapeLayer>,
    upload_line: Retained<CAShapeLayer>,
}

define_class!(
    #[unsafe(super(NSView))]
    #[name = "EgrioChartView"]
    #[thread_kind = MainThreadOnly]
    #[ivars = ChartIvars]
    pub struct ChartView;

    unsafe impl NSObjectProtocol for ChartView {}

    impl ChartView {
        #[unsafe(method(wantsUpdateLayer))]
        fn wants_update_layer(&self) -> bool {
            true
        }

        #[unsafe(method(layout))]
        fn layout(&self) {
            let _: () = unsafe { msg_send![super(self), layout] };
            let bounds = self.bounds();
            let ivars = self.ivars();
            if ivars.last_size.get() != bounds.size {
                ivars.last_size.set(bounds.size);
                self.sync_geometry(bounds);
            }
        }

        #[unsafe(method(viewDidChangeEffectiveAppearance))]
        fn view_did_change_effective_appearance(&self) {
            let _: () = unsafe { msg_send![super(self), viewDidChangeEffectiveAppearance] };
            self.sync_colors();
        }

        #[unsafe(method(viewDidMoveToWindow))]
        fn view_did_move_to_window(&self) {
            let _: () = unsafe { msg_send![super(self), viewDidMoveToWindow] };
            self.sync_scale();
            self.sync_colors();
        }

        #[unsafe(method(viewDidChangeBackingProperties))]
        fn view_did_change_backing_properties(&self) {
            let _: () = unsafe { msg_send![super(self), viewDidChangeBackingProperties] };
            self.sync_scale();
        }
    }
);

impl ChartView {
    pub fn new(mtm: MainThreadMarker, chart: Chart) -> Retained<Self> {
        let description = chart.description.clone();
        let actions = no_actions();

        let guides = shape_layer(&actions);
        guides.setFillColor(None);
        guides.setLineWidth(0.75);
        let pattern = NSArray::from_retained_slice(&[
            NSNumber::numberWithDouble(1.5),
            NSNumber::numberWithDouble(3.0),
        ]);
        guides.setLineDashPattern(Some(&pattern));

        let download_area = fill_layer(&actions);
        let upload_area = fill_layer(&actions);
        let download_line = stroke_layer(&actions);
        let upload_line = stroke_layer(&actions);

        let this = Self::alloc(mtm).set_ivars(ChartIvars {
            chart: RefCell::new(chart),
            last_size: Cell::new(NSSize::ZERO),
            guides,
            download_area,
            upload_area,
            download_line,
            upload_line,
        });
        let this: Retained<Self> = unsafe { msg_send![super(this), init] };
        this.setWantsLayer(true);
        this.setLayerContentsRedrawPolicy(NSViewLayerContentsRedrawPolicy::Never);
        if let Some(root) = this.layer() {
            // Paths run past the edges so the wave enters and leaves smoothly.
            root.setMasksToBounds(true);
            for layer in this.layers() {
                root.addSublayer(layer);
            }
        }
        this.setAccessibilityLabel(Some(&NSString::from_str(&description)));
        this.sync_scale();
        this.sync_colors();
        this
    }

    pub fn set_chart(&self, chart: Chart) {
        let ivars = self.ivars();
        let old = ivars.chart.replace(chart);
        let chart = ivars.chart.borrow();
        if old.description != chart.description {
            self.setAccessibilityLabel(Some(&NSString::from_str(&chart.description)));
        }
        let bounds = self.bounds();
        if bounds.size.width <= 0.0 || bounds.size.height <= 0.0 {
            return;
        }
        if old.download_area != chart.download_area {
            set_wave_path(&ivars.download_area, &chart.download_area, bounds);
        }
        if old.upload_area != chart.upload_area {
            set_wave_path(&ivars.upload_area, &chart.upload_area, bounds);
        }
        if old.download_line != chart.download_line {
            set_wave_path(&ivars.download_line, &chart.download_line, bounds);
        }
        if old.upload_line != chart.upload_line {
            set_wave_path(&ivars.upload_line, &chart.upload_line, bounds);
        }
    }

    fn layers(&self) -> [&CAShapeLayer; 5] {
        let ivars = self.ivars();
        [
            &ivars.guides,
            &ivars.download_area,
            &ivars.upload_area,
            &ivars.download_line,
            &ivars.upload_line,
        ]
    }

    fn sync_scale(&self) {
        let scale = self
            .window()
            .map(|window| window.backingScaleFactor())
            .unwrap_or(2.0);
        for layer in self.layers() {
            layer.setContentsScale(scale);
        }
    }

    fn sync_colors(&self) {
        let block = StackBlock::new(|| {
            let guide = NSColor::separatorColor().CGColor();
            let accent = NSColor::controlAccentColor();
            let green = NSColor::systemGreenColor();
            let download_fill = accent.colorWithAlphaComponent(0.12).CGColor();
            let upload_fill = green.colorWithAlphaComponent(0.10).CGColor();
            let download_stroke = accent.CGColor();
            let upload_stroke = green.CGColor();
            let ivars = self.ivars();
            ivars.guides.setStrokeColor(Some(&guide));
            ivars.download_area.setFillColor(Some(&download_fill));
            ivars.upload_area.setFillColor(Some(&upload_fill));
            ivars.download_line.setStrokeColor(Some(&download_stroke));
            ivars.upload_line.setStrokeColor(Some(&upload_stroke));
        });
        self.effectiveAppearance()
            .performAsCurrentDrawingAppearance(&block);
    }

    fn sync_geometry(&self, bounds: NSRect) {
        let ivars = self.ivars();
        let chart = ivars.chart.borrow();
        for layer in self.layers() {
            layer.setFrame(bounds);
        }
        set_guides_path(&ivars.guides, bounds);
        set_wave_path(&ivars.download_area, &chart.download_area, bounds);
        set_wave_path(&ivars.upload_area, &chart.upload_area, bounds);
        set_wave_path(&ivars.download_line, &chart.download_line, bounds);
        set_wave_path(&ivars.upload_line, &chart.upload_line, bounds);
    }
}

type ActionMap = NSDictionary<NSString, ProtocolObject<dyn CAAction>>;

fn no_actions() -> Retained<ActionMap> {
    let null = NSNull::null();
    let action: &ProtocolObject<dyn CAAction> = ProtocolObject::from_ref(&*null);
    let keys = [
        NSString::from_str("path"),
        NSString::from_str("bounds"),
        NSString::from_str("position"),
        NSString::from_str("frame"),
        NSString::from_str("fillColor"),
        NSString::from_str("strokeColor"),
        NSString::from_str("contentsScale"),
        NSString::from_str("lineDashPattern"),
    ];
    let key_refs: Vec<&NSString> = keys.iter().map(|key| &**key).collect();
    let values = vec![action; key_refs.len()];
    NSDictionary::from_slices(&key_refs, &values)
}

fn shape_layer(actions: &ActionMap) -> Retained<CAShapeLayer> {
    let layer = CAShapeLayer::new();
    layer.setActions(Some(actions));
    layer
}

fn fill_layer(actions: &ActionMap) -> Retained<CAShapeLayer> {
    let layer = shape_layer(actions);
    layer.setStrokeColor(None);
    layer
}

fn stroke_layer(actions: &ActionMap) -> Retained<CAShapeLayer> {
    let layer = shape_layer(actions);
    layer.setFillColor(None);
    layer.setLineWidth(1.75);
    layer.setLineCap(unsafe { kCALineCapRound });
    layer.setLineJoin(unsafe { kCALineJoinRound });
    layer
}

fn set_guides_path(layer: &CAShapeLayer, bounds: NSRect) {
    if bounds.size.width <= 0.0 || bounds.size.height <= 0.0 {
        layer.setPath(None);
        return;
    }
    let path = CGMutablePath::new();
    for percent in [28.0, 56.0, 84.0] {
        let y = bounds.size.height * (1.0 - percent / 100.0);
        unsafe {
            CGMutablePath::move_to_point(Some(&path), std::ptr::null(), 0.0, y);
            CGMutablePath::add_line_to_point(Some(&path), std::ptr::null(), bounds.size.width, y);
        }
    }
    layer.setPath(Some(&path));
}

fn set_wave_path(layer: &CAShapeLayer, path: &Path, bounds: NSRect) {
    if path.0.is_empty() || bounds.size.width <= 0.0 || bounds.size.height <= 0.0 {
        layer.setPath(None);
        return;
    }
    let scale = |(x, y): (f64, f64)| {
        (
            bounds.size.width * x / 100.0,
            bounds.size.height * (1.0 - y / 100.0),
        )
    };
    let out = CGMutablePath::new();
    for command in &path.0 {
        match *command {
            PathCommand::Move(x, y) => {
                let (x, y) = scale((x, y));
                unsafe { CGMutablePath::move_to_point(Some(&out), std::ptr::null(), x, y) };
            }
            PathCommand::Line(x, y) => {
                let (x, y) = scale((x, y));
                unsafe { CGMutablePath::add_line_to_point(Some(&out), std::ptr::null(), x, y) };
            }
            PathCommand::Curve {
                control1,
                control2,
                to,
            } => {
                let (c1x, c1y) = scale(control1);
                let (c2x, c2y) = scale(control2);
                let (tx, ty) = scale(to);
                unsafe {
                    CGMutablePath::add_curve_to_point(
                        Some(&out),
                        std::ptr::null(),
                        c1x,
                        c1y,
                        c2x,
                        c2y,
                        tx,
                        ty,
                    );
                }
            }
            PathCommand::Close => CGMutablePath::close_subpath(Some(&out)),
        }
    }
    layer.setPath(Some(&out));
}
