//! Structured composite views (`Facts`, `Fields` and `Placeholder`) inside a
//! [`super::Surface`], updating same-shape fact and field grids in place.

use windows_core::{EventRevoker, Interface, Result};

use egrio_ui::backend::Event;
use egrio_ui::node::{Fact, Facts, Field, Fields, Icon, Placeholder, TextStyle, Tone};

use super::controls::{button_view, label};
use crate::windows::bindings::{
    ColumnDefinition, FontIcon, Grid, HorizontalAlignment, IButtonBase, IPanel, Orientation,
    RowDefinition, StackPanel, TextAlignment, TextBlock, TextWrapping, Thickness, ToolTipService,
    UIElement, VerticalAlignment,
};
use crate::windows::xaml::{self, Element};

/// The facts in a line. Facts of the same shape as the ones shown take
/// their new values in place, so a warning's tooltip under the pointer
/// stays open while the values refresh.
pub(super) struct FactsParts {
    pub(super) panel: StackPanel,
    pub(super) items: Vec<FactParts>,
}

pub(super) struct FactParts {
    name: TextBlock,
    value: TextBlock,
    mark: Option<FontIcon>,
    shown: Fact,
}

impl FactsParts {
    pub(super) fn show(&mut self, facts: &Facts) -> Result<()> {
        if facts.same_shape(self.items.iter().map(|part| &part.shown)) {
            for (part, fact) in self.items.iter_mut().zip(&facts.items) {
                part.show(fact)?;
            }
            return Ok(());
        }
        self.items = fill_facts(&self.panel, facts)?;
        Ok(())
    }
}

impl FactParts {
    /// Updates only the text or warning tooltip that changed.
    fn show(&mut self, fact: &Fact) -> Result<()> {
        let (name, value, mark) = (&self.name, &self.value, &self.mark);
        self.shown.try_update_from(
            fact,
            |label| name.SetText(label),
            |val| value.SetText(val),
            |warning| match mark {
                Some(mark) => ToolTipService::SetToolTip(mark, &xaml::boxed(warning)?),
                None => Ok(()),
            },
        )
    }
}

pub(super) fn fill_facts(panel: &StackPanel, facts: &Facts) -> Result<Vec<FactParts>> {
    panel.SetOrientation(Orientation::Horizontal)?;
    panel.SetSpacing(20.0)?;
    let children = panel.panel().Children()?;
    children.Clear()?;
    let mut items = Vec::with_capacity(facts.items.len());
    for fact in &facts.items {
        let (pair, part) = fact_view(fact)?;
        children.Append(&pair.cast::<UIElement>()?)?;
        items.push(part);
    }
    Ok(items)
}

fn fact_view(fact: &Fact) -> Result<(StackPanel, FactParts)> {
    let pair = StackPanel::new()?;
    pair.SetOrientation(Orientation::Horizontal)?;
    pair.SetSpacing(6.0)?;
    let children = pair.panel().Children()?;
    let name = label(&fact.label, TextStyle::Caption, Tone::Muted)?;
    xaml::framework(&name)?.SetVerticalAlignment(VerticalAlignment::Center)?;
    children.Append(&name.cast::<UIElement>()?)?;
    let value = label(
        &fact.value,
        if fact.mono {
            TextStyle::Mono
        } else {
            TextStyle::Body
        },
        Tone::Default,
    )?;
    xaml::framework(&value)?.SetVerticalAlignment(VerticalAlignment::Center)?;
    children.Append(&value.cast::<UIElement>()?)?;
    let mark = match &fact.warning {
        Some(warning) => {
            let mark = FontIcon::new()?;
            mark.fe()
                .SetStyle(&xaml::icon_style(Tone::Warning, 14.0)?)?;
            mark.SetGlyph(xaml::glyph(Icon::Warning))?;
            ToolTipService::SetToolTip(&mark, &xaml::boxed(warning)?)?;
            children.Append(&mark.cast::<UIElement>()?)?;
            Some(mark)
        }
        None => None,
    };
    Ok((
        pair,
        FactParts {
            name,
            value,
            mark,
            shown: fact.clone(),
        },
    ))
}

/// Labelled values in a grid, updated in place while their shape stays.
pub(super) struct FieldsParts {
    pub(super) grid: Grid,
    pub(super) columns: usize,
    pub(super) items: Vec<FieldParts>,
}

pub(super) struct FieldParts {
    name: TextBlock,
    values: Vec<TextBlock>,
    shown: Field,
}

impl FieldsParts {
    pub(super) fn show(&mut self, fields: &Fields) -> Result<()> {
        let columns = fields.grid_columns();
        if fields.same_shape(self.columns, self.items.iter().map(|part| &part.shown)) {
            for (part, field) in self.items.iter_mut().zip(&fields.items) {
                part.show(field)?;
            }
            return Ok(());
        }
        self.columns = columns;
        self.items = fill_fields(&self.grid, fields)?;
        Ok(())
    }
}

impl FieldParts {
    fn show(&mut self, field: &Field) -> Result<()> {
        let (name, values) = (&self.name, &self.values);
        self.shown.try_update_from(
            field,
            |label| name.SetText(label),
            |index, val| values[index].SetText(val),
        )
    }
}

/// Labelled values in a grid, each label above its value; a wide field takes
/// a row of its own and wraps.
pub(super) fn fill_fields(grid: &Grid, fields: &Fields) -> Result<Vec<FieldParts>> {
    let columns = fields.grid_columns();
    grid.SetColumnSpacing(16.0)?;
    grid.SetRowSpacing(12.0)?;
    let definitions = grid.ColumnDefinitions()?;
    definitions.Clear()?;
    for _ in 0..columns {
        let column = ColumnDefinition::new()?;
        column.SetWidth(xaml::star())?;
        definitions.Append(&column)?;
    }
    let rows = grid.RowDefinitions()?;
    rows.Clear()?;
    let children = grid.cast::<IPanel>()?.Children()?;
    children.Clear()?;
    let mut items = Vec::with_capacity(fields.items.len());
    let mut rows_added = 0usize;
    for placed in fields.placements() {
        while rows_added <= placed.row {
            let definition = RowDefinition::new()?;
            definition.SetHeight(xaml::auto())?;
            rows.Append(&definition)?;
            rows_added += 1;
        }
        let (cell, part) = field_view(placed.field)?;
        items.push(part);
        Grid::SetRow(&cell, placed.row as i32)?;
        Grid::SetColumn(&cell, placed.column as i32)?;
        if placed.span > 1 {
            Grid::SetColumnSpan(&cell, placed.span as i32)?;
        }
        children.Append(&cell.cast::<UIElement>()?)?;
    }
    Ok(items)
}

fn field_view(field: &Field) -> Result<(StackPanel, FieldParts)> {
    let cell = StackPanel::new()?;
    cell.SetSpacing(2.0)?;
    let children = cell.panel().Children()?;
    let name = label(&field.label, TextStyle::Caption, Tone::Muted)?;
    children.Append(&name.cast::<UIElement>()?)?;
    let mut values = Vec::with_capacity(field.values.len());
    for value in &field.values {
        let text = label(
            value,
            if field.mono {
                TextStyle::Mono
            } else {
                TextStyle::Body
            },
            Tone::Default,
        )?;
        text.SetIsTextSelectionEnabled(true)?;
        if field.wide {
            text.SetTextWrapping(TextWrapping::Wrap)?;
        }
        children.Append(&text.cast::<UIElement>()?)?;
        values.push(text);
    }
    Ok((
        cell,
        FieldParts {
            name,
            values,
            shown: field.clone(),
        },
    ))
}

/// A placeholder's text centered in its space, with its action under it.
pub(super) fn fill_placeholder(
    panel: &StackPanel,
    placeholder: &Placeholder,
    node_event: impl Fn(Event) + 'static,
) -> Result<Vec<EventRevoker>> {
    panel.SetSpacing(6.0)?;
    let framework = xaml::framework(panel)?;
    framework.SetHorizontalAlignment(HorizontalAlignment::Center)?;
    framework.SetVerticalAlignment(VerticalAlignment::Center)?;
    let children = panel.panel().Children()?;
    children.Clear()?;
    let title = label(&placeholder.title, TextStyle::Body, Tone::Muted)?;
    title.SetTextAlignment(TextAlignment::Center)?;
    title.SetTextWrapping(TextWrapping::Wrap)?;
    children.Append(&title.cast::<UIElement>()?)?;
    if let Some(detail) = &placeholder.detail {
        let detail = label(detail, TextStyle::Caption, Tone::Faint)?;
        detail.SetTextAlignment(TextAlignment::Center)?;
        detail.SetTextWrapping(TextWrapping::Wrap)?;
        children.Append(&detail.cast::<UIElement>()?)?;
    }
    let mut events = Vec::new();
    if let Some(action) = &placeholder.action {
        let parts = button_view(&action.to_button())?;
        let button = xaml::framework(&parts.button)?;
        button.SetHorizontalAlignment(HorizontalAlignment::Center)?;
        button.SetMargin(Thickness {
            left: 0.0,
            top: 8.0,
            right: 0.0,
            bottom: 0.0,
        })?;
        events.push(
            parts
                .button
                .cast::<IButtonBase>()?
                .Click(move |_, _| node_event(Event::Press))?,
        );
        children.Append(&parts.button.cast::<UIElement>()?)?;
    }
    Ok(events)
}
