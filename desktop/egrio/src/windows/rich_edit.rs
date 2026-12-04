//! The text of the editor's `RichEditBox` as the code layer counts it. The
//! box keeps its text in a RichEdit document (`RichEditBox.Document`, the
//! `Microsoft.UI.Text` text object model), which counts UTF-16 units, ends
//! every line with one `\r` and always ends with a line break of its own
//! that cannot be deleted (`TextGetOptions.AllowFinalEop`). The code layer
//! reads `\n` for each `\r` and leaves the last one out, so a place is the
//! same number on both sides.
//!
//! A color is character formatting of the document, and the document takes
//! formatting back like typing: with its undo on, Ctrl+Z would undo colors.
//! Nothing public suspends that (the WinRT document answers no classic
//! `ITextDocument`, whose `Undo(tomSuspend)` WinUI's own text box uses), so
//! the document's undo is off (`UndoLimit` 0) and the text view keeps the
//! steps itself (`egrio_ui::code::History`).
//!
//! Every line is exactly [`LINE`] high (`ITextParagraphFormat.SetLineSpacing`
//! with `LineSpacingRule.Exactly`, set as the document's default paragraph
//! format), whatever fonts its characters fall back to, so the line numbers
//! and the indentation guides beside the text know where each line is
//! without asking. The document answers where a character is in whole
//! device-independent pixels from the top left of the text, wherever the
//! text is scrolled to (`PointOptions.ClientCoordinates`).

use std::ops::Range;

use windows_core::{Interface, Result, HSTRING};

use egrio_ui::code::Rgb;

use super::bindings::{
    Color, FormatEffect, ITextRange, LineSpacingRule, Point, PointOptions, Rect, RichEditBox,
    RichEditTextDocument, TextGetOptions, TextRangeUnit, TextSetOptions, CF_UNICODETEXT,
};

/// The height of a line of text, in device-independent pixels.
pub const LINE: f64 = 18.0;

pub struct Document(RichEditTextDocument);

/// While it lives the box does not redraw for what is done to the document
/// (`BatchDisplayUpdates`). The box does not place its caret again when the
/// batch ends, so nothing that moves the caret belongs in one.
pub struct Batch<'a>(&'a Document);

impl Drop for Batch<'_> {
    fn drop(&mut self) {
        let _ = self.0 .0.ApplyDisplayUpdates();
    }
}

impl Document {
    pub fn of(field: &RichEditBox) -> Result<Self> {
        let document = field.Document()?;
        document.SetUndoLimit(0)?;
        let paragraph = document.GetDefaultParagraphFormat()?;
        // Points: a device-independent pixel is 1/96 inch, a point 1/72.
        paragraph.SetLineSpacing(LineSpacingRule::Exactly, (LINE * 72.0 / 96.0) as f32)?;
        document.SetDefaultParagraphFormat(&paragraph)?;
        Ok(Self(document))
    }

    /// Sets a hanging indent on the document's default paragraph format:
    /// continuation lines start `indent_dip` in while the first line starts at 0
    /// (`ITextParagraphFormat.SetIndents` takes points; first-line indent is
    /// relative to left indent and needs left indent set non-zero first when
    /// moving from zero).
    pub fn set_hanging_indent(&self, indent_dip: f64) -> Result<()> {
        let indent = (indent_dip * 72.0 / 96.0) as f32;
        let paragraph = self.0.GetDefaultParagraphFormat()?;
        paragraph.SetIndents(0.0, indent, 0.0)?;
        paragraph.SetIndents(-indent, indent, 0.0)?;
        self.0.SetDefaultParagraphFormat(&paragraph)
    }

    /// The text, its lines ending in `\n`.
    pub fn text(&self) -> Result<String> {
        let mut text = HSTRING::new();
        self.0.GetText(TextGetOptions::AllowFinalEop, &mut text)?;
        Ok(lines(&text))
    }

    /// The selected text, its line breaks as `\n`.
    #[cfg(feature = "test-control")]
    pub fn selected_text(&self) -> Result<String> {
        let mut text = HSTRING::new();
        self.0
            .Selection()?
            .cast::<ITextRange>()?
            .GetText(TextGetOptions::None, &mut text)?;
        Ok(text.to_string_lossy().replace('\r', "\n"))
    }

    /// Puts `text` in place of the whole text, as a new document.
    pub fn set_text(&self, text: &str) -> Result<()> {
        self.0.SetText(TextSetOptions::None, &paragraphs(text))
    }

    /// Puts `text` in place of `range`.
    pub fn replace(&self, range: Range<usize>, text: &str) -> Result<()> {
        self.range(range)?
            .SetText2(TextSetOptions::None, &paragraphs(text))
    }

    pub fn selection(&self) -> Result<Range<usize>> {
        let selection: ITextRange = self.0.Selection()?.cast()?;
        Ok(selection.StartPosition()? as usize..selection.EndPosition()? as usize)
    }

    pub fn select(&self, range: Range<usize>) -> Result<()> {
        let selection: ITextRange = self.0.Selection()?.cast()?;
        selection.SetRange(range.start as i32, range.end as i32)
    }

    /// Whether the clipboard holds text.
    pub fn can_paste(&self) -> Result<bool> {
        self.0
            .Selection()?
            .cast::<ITextRange>()?
            .CanPaste(CF_UNICODETEXT as i32)
    }

    pub fn batch(&self) -> Batch<'_> {
        let _ = self.0.BatchDisplayUpdates();
        Batch(self)
    }

    /// Colors `range` in the editor's current theme.
    pub fn color(&self, range: Range<usize>, Rgb(r, g, b): Rgb) -> Result<()> {
        self.paint(range, Color { a: 255, r, g, b })
    }

    /// Colors `range` with an opaque RGB `Color`.
    pub fn paint(&self, range: Range<usize>, color: Color) -> Result<()> {
        self.range(range)?
            .CharacterFormat()?
            .SetForegroundColor(color)
    }

    pub fn set_hidden(&self, range: Range<usize>, hidden: bool) -> Result<()> {
        let effect = if hidden {
            FormatEffect::On
        } else {
            FormatEffect::Off
        };
        self.range(range)?.CharacterFormat()?.SetHidden(effect)
    }

    /// Where `range` lies, from the top left of the text: an empty range
    /// is the left edge of the character it stands before, on its line.
    pub fn rect(&self, range: Range<usize>) -> Result<Rect> {
        bounds(&self.range(range)?)
    }

    /// RichEdit returns the nearest insertion point. Either adjacent glyph
    /// may contain the pointer, and neither does in the space past a line.
    pub fn character_at(&self, point: Point) -> Result<Option<(usize, Rect)>> {
        let range = self
            .0
            .GetRangeFromPoint(point, PointOptions::ClientCoordinates)?;
        let caret = range.StartPosition()?;
        range.MoveEnd(TextRangeUnit::Cluster, 1)?;
        if let Some(hit) = hit(&range, point)? {
            return Ok(Some(hit));
        }
        range.SetRange(caret, caret)?;
        range.MoveStart(TextRangeUnit::Cluster, -1)?;
        hit(&range, point)
    }

    fn range(&self, range: Range<usize>) -> Result<ITextRange> {
        self.0.GetRange(range.start as i32, range.end as i32)
    }
}

fn bounds(range: &ITextRange) -> Result<Rect> {
    let mut rect = Rect::default();
    let mut hit = 0;
    range.GetRect(
        PointOptions(PointOptions::ClientCoordinates.0 | PointOptions::AllowOffClient.0),
        &mut rect,
        &mut hit,
    )?;
    Ok(rect)
}

/// Copies source text, including invisible folded paragraphs, as plain text.
pub(super) fn copy_text(text: &str) -> Result<()> {
    use super::bindings::{Clipboard, DataPackage};
    let content = DataPackage::new()?;
    content.SetText(&text.replace('\n', "\r\n"))?;
    Clipboard::SetContent(&content)
}

/// Reads CF_UNICODETEXT verbatim. RichEdit's Paste drops a final paragraph break.
/// Copy the locked clipboard object before releasing it (Win32 clipboard API).
pub(super) fn clipboard_text() -> Result<String> {
    use super::bindings::{
        CloseClipboard, GetClipboardData, GlobalLock, GlobalSize, GlobalUnlock, OpenClipboard,
    };
    // SAFETY: this only reads the clipboard on the UI thread. The handle belongs
    // to the clipboard and the UTF-16 slice is bounded by its allocation.
    unsafe {
        // Another clipboard listener may hold the Win32 clipboard briefly;
        // retry twice before giving up.
        let mut opened = OpenClipboard(std::ptr::null_mut()).ok();
        for _ in 0..2 {
            if opened.is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
            opened = OpenClipboard(std::ptr::null_mut()).ok();
        }
        opened?;
        let handle = GetClipboardData(CF_UNICODETEXT as u32);
        let ptr = if handle.is_null() {
            std::ptr::null_mut()
        } else {
            GlobalLock(handle)
        };
        let result = if ptr.is_null() {
            Err(windows_core::Error::from_thread())
        } else {
            let units = std::slice::from_raw_parts(ptr.cast::<u16>(), GlobalSize(handle) / 2);
            let end = units
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(units.len());
            let text = String::from_utf16_lossy(&units[..end]);
            let _ = GlobalUnlock(handle);
            Ok(egrio_ui::editor::lines(text))
        };
        let _ = CloseClipboard();
        result
    }
}

fn hit(range: &ITextRange, point: Point) -> Result<Option<(usize, Rect)>> {
    let rect = bounds(range)?;
    if (rect.x..rect.x + rect.width).contains(&point.x)
        && (rect.y..rect.y + rect.height).contains(&point.y)
    {
        return Ok(Some((range.StartPosition()? as usize, rect)));
    }
    Ok(None)
}

/// The text as the document takes it: each line break one `\r`. The
/// document reads `\r\n` and a lone `\n` as one too, which would leave a
/// place counted differently on the two sides; the editor's text has `\n`
/// alone (`egrio_ui::editor::lines`).
fn paragraphs(text: &str) -> String {
    text.replace('\n', "\r")
}

/// The document's text as the code layer reads it: without the last line
/// break, which is the document's own, and with `\n` for each `\r`.
fn lines(text: &[u16]) -> String {
    let text = text
        .strip_suffix(&[u16::from(b'\r')])
        .expect("RichEdit's final paragraph");
    String::from_utf16_lossy(text).replace('\r', "\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_documents_text_reads_as_lines() {
        let text: Vec<u16> = "a\r名😀\r\r".encode_utf16().collect();
        assert_eq!(lines(&text), "a\n名😀\n");
        assert_eq!(lines(&[u16::from(b'\r')]), "");
        assert_eq!(paragraphs("a\n名\n"), "a\r名\r");
    }
}
