//! What the code editor floats beside its text: a native `Popup` holding a
//! bordered surface, placed under the text it belongs to, or over it where
//! the editor has no room below. The popup is a child of the grid that holds
//! the text view, so its offsets are in the text view's coordinates (Popup
//! API reference), and it takes no keyboard focus.

use windows_core::{Interface, Result};

use super::bindings::{Border, Grid, Popup, Rect, RichEditBox, Size, UIElement};
use super::xaml::{self, Element};

pub struct Bubble {
    pub popup: Popup,
    pub border: Border,
}

impl Bubble {
    /// A closed popup in `parent`, the grid that holds the text view.
    pub fn new(parent: &Grid, corner: f64, padding: &str) -> Result<Self> {
        let popup = Popup::new()?;
        let border = Border::new()?;
        border.fe().SetStyle(&xaml::style(
            "Border",
            None,
            &[
                (
                    "Background",
                    xaml::theme("AcrylicInAppFillColorDefaultBrush"),
                ),
                ("BorderBrush", xaml::theme("SurfaceStrokeColorFlyoutBrush")),
                ("BorderThickness", "1".into()),
                ("CornerRadius", corner.to_string()),
                ("Padding", padding.into()),
            ],
        )?)?;
        popup.SetChild(&border)?;
        parent
            .panel()
            .Children()?
            .Append(&popup.cast::<UIElement>()?)?;
        Ok(Self { popup, border })
    }

    /// Opens it `gap` under `anchor`, in the text view's theme and no larger
    /// than `limit`, kept inside the text view.
    pub fn show(
        &self,
        field: &RichEditBox,
        anchor: Rect,
        limit: (f64, f64),
        gap: f64,
    ) -> Result<()> {
        let (width, height) = (field.fe().ActualWidth()?, field.fe().ActualHeight()?);
        self.border
            .fe()
            .SetRequestedTheme(field.fe().ActualTheme()?)?;
        self.border.fe().SetMaxWidth(limit.0)?;
        self.border.fe().SetMaxHeight(limit.1)?;
        self.border.ui().Measure(Size {
            width: limit.0 as f32,
            height: limit.1 as f32,
        })?;
        let size = self.border.ui().DesiredSize()?;
        let size = (
            f64::from(size.width).min(limit.0),
            f64::from(size.height).min(limit.1),
        );
        let below = f64::from(anchor.y + anchor.height) + gap;
        let top = if below + size.1 <= height {
            below
        } else {
            (f64::from(anchor.y) - size.1 - gap).max(0.0)
        };
        self.popup
            .SetHorizontalOffset(f64::from(anchor.x).min(width - size.0).max(0.0))?;
        self.popup.SetVerticalOffset(top)?;
        self.popup.SetIsOpen(true)
    }

    pub fn hide(&self) {
        let _ = self.popup.SetIsOpen(false);
    }
}

impl Drop for Bubble {
    fn drop(&mut self) {
        self.hide();
    }
}
