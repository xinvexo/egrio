//! What a field means, shown under the text the pointer rests on.

use windows_core::Result;

use super::bindings::{Grid, Rect, RichEditBox, TextBlock, TextWrapping};
use super::code_popup::Bubble;
use super::xaml::{self, Element};

const WIDTH: f64 = 480.0;

pub struct Help {
    bubble: Bubble,
    label: TextBlock,
}

impl Help {
    pub fn new(parent: &Grid) -> Result<Self> {
        let bubble = Bubble::new(parent, 4.0, "8,6")?;
        // The pointer reaches the text under it.
        bubble.popup.ui().SetIsHitTestVisible(false)?;
        let label = TextBlock::new()?;
        label.SetTextWrapping(TextWrapping::Wrap)?;
        label.fe().SetStyle(&xaml::style(
            "TextBlock",
            None,
            &[
                ("FontSize", "12".into()),
                ("Foreground", xaml::theme("TextFillColorPrimaryBrush")),
            ],
        )?)?;
        bubble.border.SetChild(&label)?;
        Ok(Self { bubble, label })
    }

    pub fn show(&self, field: &RichEditBox, text: &str, anchor: Rect) -> Result<()> {
        self.label.SetText(text)?;
        let width = field.fe().ActualWidth()?.min(WIDTH);
        self.bubble.show(field, anchor, (width, f64::INFINITY), 4.0)
    }

    pub fn hide(&self) {
        self.bubble.hide();
    }

    #[cfg(feature = "test-control")]
    pub fn is_open(&self) -> Result<bool> {
        self.bubble.popup.IsOpen()
    }
}
