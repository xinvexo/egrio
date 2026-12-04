//! What the editor shows beside and under its text: the line numbers, in a
//! column of their own that stays in place when the text scrolls sideways,
//! and the indentation guides, drawn under the text. Neither is part of the
//! text box; both follow its scrolling. Every line is [`LINE`] high
//! (`rich_edit.rs`), so the line at the top and where each line lies come
//! from the scroll offset alone.
//!
//! The numbers are a stack of rows, one per line that shows, moved up by the
//! part of the top line that is scrolled away; a row centers its number in
//! the line's height. The guides are one `Path` of vertical strokes one
//! device pixel wide, on device pixels so they stay sharp at any display
//! scale ("Move and draw commands syntax").

use std::cell::{Cell, RefCell};
use std::fmt::Write;

use windows_core::{Interface, Result};

use egrio_ui::code::{self, Folding, Highlight, Rgb, INDENT};

use super::bindings::{
    Border, Canvas, ColumnDefinition, FrameworkElement, Grid, IPanel, IShape, Path, Point, Rect,
    RectangleGeometry, Size, StackPanel, TextAlignment, TextBlock, UIElement, Vector3,
    VerticalAlignment, Visibility,
};
use super::rich_edit::LINE;
use super::xaml::{self, Element};

/// The space on each side of the line numbers.
const NUMBER_PADDING: f64 = 8.0;
/// The size of the numbers, smaller than the text's.
const NUMBER_SIZE: f64 = 11.0;
const MARK_WIDTH: f64 = 14.0;
const ELLIPSIS_WIDTH: f32 = 20.0;
const ELLIPSIS_HEIGHT: f32 = 10.0;

/// What shows of the text: where the part that shows lies in the editor's
/// area, how far the text is scrolled, and the size of the part that shows.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct View {
    pub origin: (f64, f64),
    pub offset: (f64, f64),
    pub size: (f64, f64),
}

impl View {
    /// A pointer position in the text box, measured from the document's start.
    pub fn document_point(&self, point: Point) -> Point {
        Point {
            x: (f64::from(point.x) - self.origin.0 + self.offset.0) as f32,
            y: (f64::from(point.y) - self.origin.1 + self.offset.1) as f32,
        }
    }

    /// A document range's rectangle in the text box, where popups are placed.
    pub fn field_rect(&self, rect: Rect) -> Rect {
        Rect {
            x: (f64::from(rect.x) - self.offset.0 + self.origin.0) as f32,
            y: (f64::from(rect.y) - self.offset.1 + self.origin.1) as f32,
            ..rect
        }
    }

    /// The line at the top and the lines that show from it, the last one
    /// perhaps in part.
    pub fn lines(&self) -> (usize, usize) {
        let first = (self.offset.1 / LINE).floor().max(0.0);
        let end = ((self.offset.1 + self.size.1) / LINE).ceil().max(first);
        (first as usize, (end - first) as usize)
    }
}

pub struct Gutter {
    column: Border,
    rows: StackPanel,
    labels: RefCell<Vec<(TextBlock, TextBlock)>>,
    hovered: Cell<bool>,
    overlay: Canvas,
    markers: RefCell<Vec<Border>>,
    marker_rows: RefCell<Vec<(usize, Rect)>>,
    column_clip: RectangleGeometry,
    /// The width of one digit.
    digit: f64,
    digits: Cell<usize>,
    /// Source lines painted in the viewport, each with its optional fold arrow.
    numbered: RefCell<Vec<(usize, Option<bool>)>>,
    canvas: Canvas,
    guides: Path,
    guides_clip: RectangleGeometry,
    /// The strokes the guides were last drawn as.
    drawn: RefCell<String>,
    /// The width of one character of the text.
    cell: f64,
    /// The theme and the display scale the numbers and guides are styled
    /// for; neither before the first drawing.
    dark: Cell<Option<bool>>,
    scale: Cell<f64>,
}

fn hex(Rgb(red, green, blue): Rgb) -> String {
    format!("#{red:02x}{green:02x}{blue:02x}")
}

fn number_style(dark: bool) -> Result<super::bindings::Style> {
    xaml::style(
        "TextBlock",
        None,
        &[
            ("FontFamily", xaml::MONO_FONTS.into()),
            ("FontSize", NUMBER_SIZE.to_string()),
            ("IsTextScaleFactorEnabled", "False".into()),
            ("Foreground", hex(code::faint(dark))),
        ],
    )
}

/// The width of `text` in a font, on one line.
fn measured(text: &str, size: f64) -> Result<f64> {
    let block = TextBlock::new()?;
    block.fe().SetStyle(&xaml::style(
        "TextBlock",
        None,
        &[
            ("FontFamily", xaml::MONO_FONTS.into()),
            ("FontSize", size.to_string()),
            ("IsTextScaleFactorEnabled", "False".into()),
        ],
    )?)?;
    block.SetText(text)?;
    let element = block.ui();
    element.Measure(Size {
        width: f32::INFINITY,
        height: f32::INFINITY,
    })?;
    Ok(f64::from(element.DesiredSize()?.width))
}

impl Gutter {
    /// The numbers and guides of a text in a font of `font_size`.
    pub fn new(font_size: f64) -> Result<Self> {
        let column: Border = xaml::load("Border", "Background='Transparent'", "")?;
        let rows = StackPanel::new()?;
        rows.fe().SetVerticalAlignment(VerticalAlignment::Top)?;
        column.SetChild(&rows)?;
        let column_clip = RectangleGeometry::new()?;
        column.ui().SetClip(&column_clip)?;

        let canvas = Canvas::new()?;
        let guides = Path::new()?;
        canvas
            .cast::<IPanel>()?
            .Children()?
            .Append(&guides.cast::<UIElement>()?)?;
        let guides_clip = RectangleGeometry::new()?;
        canvas.ui().SetClip(&guides_clip)?;
        canvas.ui().SetIsHitTestVisible(false)?;

        // Many characters, so the width of one is known to a fraction.
        const SAMPLE: usize = 64;
        let this = Self {
            column,
            rows,
            labels: RefCell::new(Vec::new()),
            hovered: Cell::new(false),
            overlay: Canvas::new()?,
            markers: RefCell::new(Vec::new()),
            marker_rows: RefCell::new(Vec::new()),
            column_clip,
            digit: measured(&"0".repeat(SAMPLE), NUMBER_SIZE)? / SAMPLE as f64,
            digits: Cell::new(0),
            numbered: RefCell::new(Vec::new()),
            canvas,
            guides,
            guides_clip,
            drawn: RefCell::new(String::new()),
            cell: measured(&"0".repeat(SAMPLE), font_size)? / SAMPLE as f64,
            dark: Cell::new(None),
            scale: Cell::new(0.0),
        };
        this.fit(1)?;
        Ok(this)
    }

    /// The numbers' column, which goes before the text box.
    pub fn column(&self) -> Result<FrameworkElement> {
        xaml::as_element(&self.column)
    }

    /// The guides, which go under the text box and start where it starts.
    pub fn guides(&self) -> Result<FrameworkElement> {
        xaml::as_element(&self.canvas)
    }

    /// Makes room for the digits of `lines` line numbers.
    fn fit(&self, lines: usize) -> Result<()> {
        let digits = code::line_number_digits(lines);
        if self.digits.replace(digits) != digits {
            self.column
                .fe()
                .SetWidth((digits as f64 * self.digit).ceil() + NUMBER_PADDING + MARK_WIDTH)?;
        }
        Ok(())
    }

    /// Takes the colors of a light or a dark theme.
    fn theme(&self, dark: bool) -> Result<()> {
        if self.dark.replace(Some(dark)) != Some(dark) {
            let style = number_style(dark)?;
            for (number, arrow) in self.labels.borrow().iter() {
                number.fe().SetStyle(&style)?;
                arrow.fe().SetStyle(&style)?;
            }
            self.guides.fe().SetStyle(&xaml::style(
                "Path",
                None,
                &[("Stroke", hex(code::faint(dark)))],
            )?)?;
        }
        Ok(())
    }

    /// Shows the numbers and guides of the lines `view` shows, in a light or
    /// a dark theme. `scale` is device pixels per device-independent pixel.
    pub fn show(
        &self,
        view: &View,
        highlight: &Highlight,
        folding: &Folding,
        lines: &[usize],
        scale: f64,
        dark: bool,
    ) -> Result<()> {
        self.theme(dark)?;
        self.fit(highlight.line_starts.len())?;
        let (first, _) = view.lines();
        let numbered: Vec<_> = lines
            .iter()
            .map(|&line| (line, highlight.fold_at(line).map(|_| folding.folded(line))))
            .collect();
        if *self.numbered.borrow() != numbered {
            self.number(&numbered, dark)?;
            *self.numbered.borrow_mut() = numbered;
        }
        // The part of the top line that is scrolled away. The rows lie on
        // whole device pixels, where their numbers are sharp.
        let above = view.offset.1 - first as f64 * LINE;
        self.rows.ui().SetTranslation(Vector3 {
            x: 0.0,
            y: (((view.origin.1 - above) * scale).round() / scale) as f32,
            z: 0.0,
        })?;
        self.column_clip.SetRect(Rect {
            x: 0.0,
            y: view.origin.1 as f32,
            width: self.column.fe().Width()? as f32,
            height: view.size.1 as f32,
        })?;
        self.guides_clip.SetRect(Rect {
            x: view.origin.0 as f32,
            y: view.origin.1 as f32,
            width: view.size.0 as f32,
            height: view.size.1 as f32,
        })?;
        self.draw(view, highlight, first, lines, scale)
    }

    pub fn line_at(&self, point: Point, view: &View) -> Result<Option<usize>> {
        if f64::from(point.x) < self.column.fe().Width()? - MARK_WIDTH
            || f64::from(point.y) < view.origin.1
        {
            return Ok(None);
        }
        let row = ((f64::from(point.y) - view.origin.1 + view.offset.1) / LINE).floor() as usize;
        let (first, _) = view.lines();
        Ok(row
            .checked_sub(first)
            .and_then(|row| self.numbered.borrow().get(row).map(|(line, _)| *line)))
    }

    fn number(&self, lines: &[(usize, Option<bool>)], dark: bool) -> Result<()> {
        let count = lines.len();
        let mut labels = self.labels.borrow_mut();
        if labels.len() < count {
            let style = number_style(dark)?;
            let children = self.rows.panel().Children()?;
            while labels.len() < count {
                let row = Grid::new()?;
                row.fe().SetHeight(LINE)?;
                for width in [xaml::star(), xaml::pixels(MARK_WIDTH)] {
                    let col = ColumnDefinition::new()?;
                    col.SetWidth(width)?;
                    row.ColumnDefinitions()?.Append(&col)?;
                }
                let number = TextBlock::new()?;
                let arrow = TextBlock::new()?;
                number.SetTextAlignment(TextAlignment::Right)?;
                arrow.SetTextAlignment(TextAlignment::Center)?;
                Grid::SetColumn(&arrow, 1)?;
                for block in [&number, &arrow] {
                    block.fe().SetStyle(&style)?;
                    block.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
                    row.panel()
                        .Children()?
                        .Append(&block.cast::<UIElement>()?)?;
                }
                children.Append(&row.cast::<UIElement>()?)?;
                labels.push((number, arrow));
            }
        }
        for (row, (number, arrow)) in labels.iter().enumerate() {
            if let Some((line, folded)) = lines.get(row) {
                number.SetText(&(line + 1).to_string())?;
                arrow.SetText(self.arrow(*folded))?;
            } else {
                number.SetText("")?;
                arrow.SetText("")?;
            }
        }
        Ok(())
    }

    fn arrow(&self, folded: Option<bool>) -> &'static str {
        match folded {
            Some(true) => "›",
            Some(false) if self.hovered.get() => "⌄",
            _ => "",
        }
    }

    pub fn hover(&self, hovered: bool) -> Result<()> {
        if self.hovered.replace(hovered) != hovered {
            for ((_, arrow), (_, folded)) in self
                .labels
                .borrow()
                .iter()
                .zip(self.numbered.borrow().iter())
            {
                arrow.SetText(self.arrow(*folded))?;
            }
        }
        Ok(())
    }

    pub fn overlay(&self) -> Result<UIElement> {
        self.overlay.cast()
    }

    /// Real RichEdit line ends position the marker even for tabs and fallback fonts.
    pub fn markers(
        &self,
        view: &View,
        lines: &[usize],
        shown: &Highlight,
        folds: &Folding,
        doc: &super::rich_edit::Document,
    ) -> Result<()> {
        let mut positions = self.marker_rows.borrow_mut();
        positions.clear();
        for &line in lines.iter().filter(|&&line| folds.folded(line)) {
            let end = shown.line_end(line);
            let row = view.field_rect(doc.rect(end..end)?);
            let x = row.x + 6.0;
            let y = row.y + (row.height - ELLIPSIS_HEIGHT) / 2.0;
            if x < view.origin.0 as f32
                || x + ELLIPSIS_WIDTH > (view.origin.0 + view.size.0) as f32
                || y < view.origin.1 as f32
                || y + ELLIPSIS_HEIGHT > (view.origin.1 + view.size.1) as f32
            {
                continue;
            }
            positions.push((
                line,
                Rect {
                    x,
                    y,
                    width: ELLIPSIS_WIDTH,
                    height: ELLIPSIS_HEIGHT,
                },
            ));
        }
        let mut markers = self.markers.borrow_mut();
        while markers.len() < positions.len() {
            let marker: Border = xaml::load("Border", "CornerRadius='3' Background='{ThemeResource SubtleFillColorSecondaryBrush}'",
                "<Grid><TextBlock Text='•••' FontSize='7' CharacterSpacing='200' Foreground='{ThemeResource TextFillColorSecondaryBrush}' HorizontalAlignment='Center' VerticalAlignment='Center' IsTextScaleFactorEnabled='False'/></Grid>")?;
            marker.fe().SetWidth(f64::from(ELLIPSIS_WIDTH))?;
            marker.fe().SetHeight(f64::from(ELLIPSIS_HEIGHT))?;
            self.overlay
                .panel()
                .Children()?
                .Append(&marker.cast::<UIElement>()?)?;
            markers.push(marker);
        }
        for (index, marker) in markers.iter().enumerate() {
            if let Some((_, rect)) = positions.get(index) {
                marker.ui().SetTranslation(Vector3 {
                    x: rect.x,
                    y: rect.y,
                    z: 0.0,
                })?;
                marker.ui().SetVisibility(Visibility::Visible)?;
            } else {
                marker.ui().SetVisibility(Visibility::Collapsed)?;
            }
        }
        Ok(())
    }

    pub fn marker_at(&self, point: Point) -> Option<usize> {
        self.marker_rows.borrow().iter().find_map(|(line, rect)| {
            ((rect.x..rect.x + rect.width).contains(&point.x)
                && (rect.y..rect.y + rect.height).contains(&point.y))
            .then_some(*line)
        })
    }

    /// Draws the guides of the rows that show: one stroke per level, over
    /// the lines in a row that have it.
    fn draw(
        &self,
        view: &View,
        highlight: &Highlight,
        first: usize,
        lines: &[usize],
        scale: f64,
    ) -> Result<()> {
        if self.scale.replace(scale) != scale {
            // One device pixel wide.
            self.guides
                .cast::<IShape>()?
                .SetStrokeThickness(1.0 / scale)?;
        }
        let count = lines.len();
        let guides = |row: usize| highlight.guides[lines[row - first]];
        let levels = (first..first + count).map(guides).max().unwrap_or(0);
        let mut strokes = String::new();
        for level in 0..levels {
            let x = view.origin.0 + f64::from(level) * INDENT as f64 * self.cell - view.offset.0;
            // The middle of a device pixel.
            let x = ((x * scale).floor() + 0.5) / scale;
            let mut line = first;
            while line < first + count {
                if guides(line) <= level {
                    line += 1;
                    continue;
                }
                let start = line;
                while line < first + count && guides(line) > level {
                    line += 1;
                }
                let top = view.origin.1 + start as f64 * LINE - view.offset.1;
                let bottom = view.origin.1 + line as f64 * LINE - view.offset.1;
                let _ = write!(strokes, "M {x:.3},{top:.2} V {bottom:.2} ");
            }
        }
        if strokes.is_empty() {
            // An empty geometry, so the shape draws nothing.
            strokes.push_str("M 0,0");
        }
        if *self.drawn.borrow() != strokes {
            self.guides.SetData(&xaml::geometry(&strokes)?)?;
            *self.drawn.borrow_mut() = strokes;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_visible_character_and_its_popup_follow_both_scroll_offsets() {
        let view = View {
            origin: (2.0, 8.0),
            offset: (372.0, 360.0),
            size: (767.0, 550.0),
        };
        let character = Rect {
            x: 387.0,
            y: 360.0,
            width: 8.0,
            height: 18.0,
        };
        let anchor = view.field_rect(character);
        assert_eq!((anchor.x, anchor.y), (17.0, 8.0));
        assert_eq!(
            view.document_point(Point { x: 23.0, y: 17.0 }),
            Point { x: 393.0, y: 369.0 }
        );
    }

    #[test]
    fn the_view_names_the_lines_that_show() {
        let view = |offset: f64, height: f64| View {
            origin: (0.0, 0.0),
            offset: (0.0, offset),
            size: (100.0, height),
        };
        assert_eq!(view(0.0, 3.0 * LINE).lines(), (0, 3));
        // A line scrolled half away still shows, and so does the part of
        // one at the bottom.
        assert_eq!(view(LINE / 2.0, 3.0 * LINE).lines(), (0, 4));
        assert_eq!(view(10.0 * LINE, 2.5 * LINE).lines(), (10, 3));
        assert_eq!(view(0.0, 0.0).lines(), (0, 0));
    }
}
