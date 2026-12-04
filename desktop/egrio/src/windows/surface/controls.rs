//! Styling and construction of WinUI leaf, interactive and setting-group
//! controls realized inside a [`super::Surface`].

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use windows_core::{EventRevoker, Interface, Result};

use egrio_ui::backend::Event;
use egrio_ui::node::{
    Axis, Badge, Button, ButtonKey, CrossAlign, Flag, Group, Icon, Segmented, Select, SettingRow,
    Switch, Symbol, Text, TextField, TextStyle, Tone,
};

use super::{quietly, Decor, Layout, Part};
use crate::windows::bindings::{
    Border, ColumnDefinition, ComboBox, FontIcon, Grid, HorizontalAlignment, IContentControl,
    IControl, IItemsControl, IPanel, ISelector, IUIElement, Image, ImageSource, Orientation,
    ProgressRing, SelectorBar, SelectorBarItem, StackPanel, TextBlock, TextBox, TextTrimming,
    TextWrapping, Thickness, ToggleSwitch, UIElement, VerticalAlignment, Visibility,
};
use crate::windows::xaml::{self, Element};

/// A busy button's ring, as large as its icon.
const BUSY_RING: f64 = 14.0;
/// A search field's width, as the macOS search field prefers.
const SEARCH_WIDTH: f64 = 240.0;
/// Where the find symbol sits from the field's start, and where its text
/// begins after it.
const SEARCH_GLYPH_INSET: f64 = 10.0;
const SEARCH_TEXT_INSET: f64 = 32.0;
/// Insets inside each `SelectorBarItem`. WinUI's default template
/// (`SelectorBar_themeresources.xaml`) gives `SelectorBar` `0,4` padding and
/// each item `12,10,12,7` padding, making the bar ~48 DIP tall and indenting
/// the first label 12 DIP past surrounding card titles and table columns.
/// Equal left/right padding keeps `PART_SelectionVisual` centered under each
/// label; a matching negative horizontal margin on the `SelectorBar` aligns
/// the first and last labels flush with neighbors.
const SEGMENT_INSET_X: f64 = 8.0;
const SEGMENT_TOP: f64 = 3.0;
const SEGMENT_BOTTOM: f64 = 5.0;
/// The gap `ToggleSwitch`'s template keeps between the switch and its On
/// and Off text: a column of a fixed width (`DefaultToggleSwitchStyle`),
/// there even when the switch has no such text.
pub(super) const SWITCH_TEXT_GAP: f64 = 12.0;

const FLAG_WIDTH: f64 = 16.0;
const FLAG_HEIGHT: f64 = 12.0;

pub struct FlagParts {
    pub(super) root: Grid,
    image: Image,
    fallback: FontIcon,
}

pub struct ButtonParts {
    pub button: crate::windows::bindings::Button,
    /// The key that presses it in a dialog.
    pub(super) key: Option<ButtonKey>,
    /// Whether it can be pressed now, by the pointer or its key.
    pub(super) enabled: Cell<bool>,
    icon: FontIcon,
    spinner: ProgressRing,
    label: TextBlock,
    /// The label, which names the button for assistive technology; an
    /// icon-only button takes its tooltip as its name.
    pub(super) title: Option<String>,
}

pub struct TextInput {
    pub field: TextBox,
    /// The text the field last reported, which the interface's value is
    /// compared with before it is written back.
    reported: Rc<RefCell<String>>,
    quiet: Rc<Cell<bool>>,
}

pub(super) fn container(
    grid: &Grid,
    axis: Axis,
    align: CrossAlign,
    layout: Layout,
    decor: Decor,
) -> Part {
    Part::Container {
        grid: grid.clone(),
        axis,
        align,
        layout,
        decor,
    }
}

pub(super) fn style_card(surface: &Border) -> Result<()> {
    surface.fe().SetStyle(&xaml::style(
        "Border",
        None,
        &[
            (
                "Background",
                xaml::theme("CardBackgroundFillColorDefaultBrush"),
            ),
            ("BorderBrush", xaml::theme("CardStrokeColorDefaultBrush")),
        ],
    )?)?;
    surface.SetBorderThickness(xaml::uniform(1.0))?;
    surface.SetCornerRadius(xaml::corners(8.0))
}

pub fn style_text(block: &TextBlock, text: &Text) -> Result<()> {
    apply_text(block, None, text)
}

pub(super) fn apply_text(block: &TextBlock, old: Option<&Text>, text: &Text) -> Result<()> {
    if old.is_none_or(|old| old.style != text.style || old.tone != text.tone) {
        block
            .fe()
            .SetStyle(&xaml::text_style(text.style, text.tone)?)?;
    }
    if old.is_none_or(|old| old.text != text.text) {
        block.SetText(&text.text)?;
    }
    if old.is_none_or(|old| old.wraps != text.wraps) {
        // One line is cut at its end; a wrapping text takes the lines it
        // needs.
        let (wrapping, trimming) = if text.wraps {
            (TextWrapping::Wrap, TextTrimming::None)
        } else {
            (TextWrapping::NoWrap, TextTrimming::CharacterEllipsis)
        };
        block.SetTextWrapping(wrapping)?;
        block.SetTextTrimming(trimming)?;
    }
    if old.is_none_or(|old| old.selectable != text.selectable) {
        block.SetIsTextSelectionEnabled(text.selectable)?;
    }
    Ok(())
}

/// A text block of a style and tone, for parts the widgets compose.
pub fn label(value: &str, style: TextStyle, tone: Tone) -> Result<TextBlock> {
    let block = TextBlock::new()?;
    block.fe().SetStyle(&xaml::text_style(style, tone)?)?;
    block.SetText(value)?;
    block.SetTextTrimming(TextTrimming::CharacterEllipsis)?;
    Ok(block)
}

pub fn badge_view(badge: &Badge) -> Result<(Border, TextBlock)> {
    let surface = Border::new()?;
    surface.SetCornerRadius(xaml::corners(4.0))?;
    surface.SetPadding(xaml::thickness(6.0, 1.0))?;
    xaml::framework(&surface)?.SetVerticalAlignment(VerticalAlignment::Center)?;
    let label = TextBlock::new()?;
    surface.SetChild(&label)?;
    style_badge(&surface, &label, badge)?;
    Ok((surface, label))
}

pub fn style_badge(surface: &Border, label: &TextBlock, badge: &Badge) -> Result<()> {
    surface.fe().SetStyle(&xaml::tone_surface(badge.tone)?)?;
    label
        .fe()
        .SetStyle(&xaml::text_style(TextStyle::Caption, badge.tone)?)?;
    label.SetText(&badge.text)
}

pub(super) fn style_symbol(icon: &FontIcon, symbol: &Symbol) -> Result<()> {
    icon.fe().SetStyle(&xaml::icon_style(symbol.tone, 16.0)?)?;
    icon.SetGlyph(xaml::glyph(symbol.icon))
}

pub(super) fn flag_view(flag: &Flag) -> Result<FlagParts> {
    let root = Grid::new()?;
    root.fe().SetVerticalAlignment(VerticalAlignment::Center)?;

    let image = Image::new()?;
    image.fe().SetWidth(FLAG_WIDTH)?;
    image.fe().SetHeight(FLAG_HEIGHT)?;
    image.fe().SetVerticalAlignment(VerticalAlignment::Center)?;

    let fallback = FontIcon::new()?;
    style_symbol(
        &fallback,
        &Symbol {
            icon: Icon::Globe,
            tone: Tone::Muted,
        },
    )?;

    let children = root.panel().Children()?;
    children.Append(&image.cast::<UIElement>()?)?;
    children.Append(&fallback.cast::<UIElement>()?)?;

    let parts = FlagParts {
        root,
        image,
        fallback,
    };
    style_flag(&parts, flag)?;
    Ok(parts)
}

pub(super) fn style_flag(parts: &FlagParts, flag: &Flag) -> Result<()> {
    let show_svg = match &flag.svg {
        Some(svg) => {
            let image = parts.image.downgrade()?;
            let fallback = parts.fallback.downgrade()?;
            match crate::windows::images::flag_svg(svg, FLAG_WIDTH, FLAG_HEIGHT, move || {
                if let (Some(image), Some(fallback)) = (image.upgrade(), fallback.upgrade()) {
                    let _ = image.ui().SetVisibility(Visibility::Collapsed);
                    let _ = fallback.ui().SetVisibility(Visibility::Visible);
                }
            }) {
                Ok(Some(source)) => {
                    parts.image.SetSource(&source.cast::<ImageSource>()?)?;
                    true
                }
                _ => false,
            }
        }
        None => false,
    };
    parts.image.ui().SetVisibility(if show_svg {
        Visibility::Visible
    } else {
        Visibility::Collapsed
    })?;
    parts.fallback.ui().SetVisibility(if show_svg {
        Visibility::Collapsed
    } else {
        Visibility::Visible
    })
}

/// A button's content: the icon and the label in a line, and the ring over
/// them while the button is busy.
pub(super) fn button_view(props: &Button) -> Result<ButtonParts> {
    let button = crate::windows::bindings::Button::new()?;
    let content = Grid::new()?;
    let line = StackPanel::new()?;
    line.SetOrientation(Orientation::Horizontal)?;
    line.SetSpacing(8.0)?;
    let icon = FontIcon::new()?;
    let spinner = ProgressRing::new()?;
    let ring = xaml::framework(&spinner)?;
    ring.SetWidth(BUSY_RING)?;
    ring.SetHeight(BUSY_RING)?;
    ring.SetMinWidth(BUSY_RING)?;
    ring.SetMinHeight(BUSY_RING)?;
    ring.SetVerticalAlignment(VerticalAlignment::Center)?;
    let label = TextBlock::new()?;
    let children = line.panel().Children()?;
    children.Append(&icon.cast::<UIElement>()?)?;
    children.Append(&label.cast::<UIElement>()?)?;
    let layers = content.cast::<IPanel>()?.Children()?;
    layers.Append(&line.cast::<UIElement>()?)?;
    layers.Append(&spinner.cast::<UIElement>()?)?;
    button.cast::<IContentControl>()?.SetContent(&content)?;
    let parts = ButtonParts {
        button,
        key: props.key,
        enabled: Cell::new(true),
        icon,
        spinner,
        label,
        title: props.label.clone(),
    };
    style_button(&parts, props)?;
    Ok(parts)
}

pub(super) fn style_button(parts: &ButtonParts, props: &Button) -> Result<()> {
    xaml::framework(&parts.button)?
        .SetStyle(&xaml::button_style(props.style, props.label.is_none())?)?;
    parts.enabled.set(props.enabled && !props.busy);
    parts
        .button
        .cast::<IControl>()?
        .SetIsEnabled(parts.enabled.get())?;
    fn show<T: Interface>(element: &T, shown: bool) -> Result<()> {
        element.cast::<IUIElement>()?.SetVisibility(if shown {
            Visibility::Visible
        } else {
            Visibility::Collapsed
        })
    }
    // A busy button keeps its size: the ring turns where its icon is, or
    // over its label when it has none, and what it covers stays laid out,
    // unseen.
    let busy = props.busy;
    show(&parts.icon, props.icon.is_some())?;
    parts.icon.ui().SetOpacity(if busy { 0.0 } else { 1.0 })?;
    parts
        .label
        .ui()
        .SetOpacity(if busy && props.icon.is_none() {
            0.0
        } else {
            1.0
        })?;
    parts
        .spinner
        .fe()
        .SetHorizontalAlignment(if props.icon.is_some() {
            HorizontalAlignment::Left
        } else {
            HorizontalAlignment::Center
        })?;
    show(&parts.spinner, busy)?;
    parts.spinner.SetIsActive(busy)?;
    if let Some(icon) = props.icon {
        parts
            .icon
            .fe()
            .SetStyle(&xaml::icon_style(props.tone, 14.0)?)?;
        parts.icon.SetGlyph(xaml::glyph(icon))?;
    }
    show(&parts.label, props.label.is_some())?;
    parts.label.SetText(props.label.as_deref().unwrap_or(""))
}

pub(super) fn segmented_bar(options: &[String]) -> Result<SelectorBar> {
    let bar = SelectorBar::new()?;
    bar.cast::<IControl>()?.SetPadding(xaml::uniform(0.0))?;
    bar.fe().SetMargin(Thickness {
        left: -SEGMENT_INSET_X,
        top: 0.0,
        right: -SEGMENT_INSET_X,
        bottom: 0.0,
    })?;
    sync_segmented_items(&bar, options)?;
    Ok(bar)
}

pub(super) fn sync_segmented_items(bar: &SelectorBar, options: &[String]) -> Result<()> {
    let items = bar.Items()?;
    if items.Size()? as usize == options.len() {
        for (index, option) in options.iter().enumerate() {
            items.GetAt(index as u32)?.SetText(option)?;
        }
        return Ok(());
    }
    items.Clear()?;
    for option in options {
        let item = SelectorBarItem::new()?;
        item.cast::<IControl>()?.SetPadding(Thickness {
            left: SEGMENT_INSET_X,
            top: SEGMENT_TOP,
            right: SEGMENT_INSET_X,
            bottom: SEGMENT_BOTTOM,
        })?;
        item.SetText(option)?;
        items.Append(&item)?;
    }
    Ok(())
}

pub(super) fn selected_index(bar: &SelectorBar) -> Result<Option<usize>> {
    let selected = match bar.SelectedItem() {
        Ok(item) => item,
        Err(_) => return Ok(None),
    };
    let items = bar.Items()?;
    let mut index = 0;
    Ok(items
        .IndexOf(&selected, &mut index)?
        .then_some(index as usize))
}

pub(super) fn style_segmented(bar: &SelectorBar, props: &Segmented) -> Result<()> {
    bar.cast::<IControl>()?.SetIsEnabled(props.enabled)?;
    let items = bar.Items()?;
    match props
        .selected
        .filter(|index| (*index as u32) < items.Size().unwrap_or(0))
    {
        Some(index) => {
            if selected_index(bar)? != Some(index) {
                bar.SetSelectedItem(&items.GetAt(index as u32)?)?;
            }
        }
        None => bar.SetSelectedItem(None::<&SelectorBarItem>)?,
    }
    Ok(())
}

pub(super) fn style_switch(toggle: &ToggleSwitch, props: &Switch) -> Result<()> {
    toggle.cast::<IControl>()?.SetIsEnabled(props.enabled)?;
    if toggle.IsOn()? != props.on {
        toggle.SetIsOn(props.on)?;
    }
    Ok(())
}

pub(super) fn style_select(combo: &ComboBox, props: &Select) -> Result<()> {
    let control = combo.cast::<IControl>()?;
    control.SetIsEnabled(props.enabled)?;
    let items = combo.cast::<IItemsControl>()?.Items()?;
    let current: Vec<String> = (0..items.Size()?)
        .filter_map(|index| items.GetAt(index).ok())
        .filter_map(|item| xaml::unboxed(&item))
        .collect();
    if current != props.options {
        items.Clear()?;
        for option in &props.options {
            items.Append(&xaml::boxed(option)?)?;
        }
    }
    let wanted = props.selected.map_or(-1, |index| index as i32);
    let selector = combo.cast::<ISelector>()?;
    if selector.SelectedIndex()? != wanted {
        selector.SetSelectedIndex(wanted)?;
    }
    Ok(())
}

/// A search field with the find symbol at its start, where Windows' own
/// search boxes carry it; the field's own padding leaves the room.
pub(super) fn search_box(field: &TextBox) -> Result<Grid> {
    let grid = Grid::new()?;
    let glyph = FontIcon::new()?;
    glyph.fe().SetStyle(&xaml::icon_style(Tone::Muted, 14.0)?)?;
    // Segoe Fluent's Search, which no interface icon stands for: the
    // symbol belongs to the platform's search box, not to the page.
    glyph.SetGlyph("\u{E721}")?;
    let placed = glyph.fe();
    placed.SetHorizontalAlignment(HorizontalAlignment::Left)?;
    placed.SetVerticalAlignment(VerticalAlignment::Center)?;
    placed.SetMargin(xaml::thickness(SEARCH_GLYPH_INSET, 0.0))?;
    glyph.ui().SetIsHitTestVisible(false)?;
    let children = grid.cast::<IPanel>()?.Children()?;
    children.Append(&field.cast::<UIElement>()?)?;
    children.Append(&glyph.cast::<UIElement>()?)?;
    Ok(grid)
}

pub(super) fn text_input(
    props: &TextField,
    search: bool,
    node_event: impl Fn(Event) + 'static,
) -> Result<(TextInput, Vec<EventRevoker>)> {
    let field = TextBox::new()?;
    field.SetIsSpellCheckEnabled(false)?;
    if search {
        // A search field keeps one width, so typing never moves what sits
        // beside it; Windows' own clear button ends it while there is text.
        field.fe().SetStyle(&xaml::style(
            "TextBox",
            Some("DefaultTextBoxStyle"),
            &[("Padding", format!("{SEARCH_TEXT_INSET},5,6,6"))],
        )?)?;
        field.fe().SetWidth(SEARCH_WIDTH)?;
    }
    let input = TextInput {
        field: field.clone(),
        reported: Rc::new(RefCell::new(props.value.clone())),
        quiet: Rc::new(Cell::new(false)),
    };
    quietly(&input.quiet, || {
        field.SetText(&props.value)?;
        field.SetPlaceholderText(&props.placeholder)?;
        field.cast::<IControl>()?.SetIsEnabled(props.enabled)
    })?;
    let changed = {
        let reported = input.reported.clone();
        let quiet = input.quiet.clone();
        let control = field.clone();
        field.TextChanged(move |_, _| {
            if quiet.get() {
                return;
            }
            if let Ok(text) = control.Text() {
                if *reported.borrow() == text {
                    return;
                }
                *reported.borrow_mut() = text.clone();
                node_event(Event::Changed(text));
            }
        })?
    };
    Ok((input, vec![changed]))
}

/// Writes the interface's text into the field only when it differs from what
/// the field last reported, so typing and an input method's composition are
/// never interrupted.
pub fn style_text_input(
    input: &TextInput,
    value: &str,
    placeholder: &str,
    enabled: bool,
) -> Result<()> {
    quietly(&input.quiet, || {
        input.field.SetPlaceholderText(placeholder)?;
        input.field.cast::<IControl>()?.SetIsEnabled(enabled)?;
        if *input.reported.borrow() != value {
            *input.reported.borrow_mut() = value.to_string();
            input.field.SetText(value)?;
        }
        Ok(())
    })
}

pub(super) fn group_view(group: &Group) -> Result<(StackPanel, Grid, Decor)> {
    let panel = StackPanel::new()?;
    panel.SetSpacing(8.0)?;
    let header = StackPanel::new()?;
    header.SetOrientation(Orientation::Horizontal)?;
    header.SetSpacing(8.0)?;
    let title = label("", TextStyle::Heading, Tone::Default)?;
    let note = label("", TextStyle::Caption, Tone::Muted)?;
    xaml::framework(&note)?.SetVerticalAlignment(VerticalAlignment::Center)?;
    header
        .panel()
        .Children()?
        .Append(&title.cast::<UIElement>()?)?;
    header
        .panel()
        .Children()?
        .Append(&note.cast::<UIElement>()?)?;
    let surface = Border::new()?;
    style_card(&surface)?;
    let rows = Grid::new()?;
    surface.SetChild(&rows)?;
    panel
        .panel()
        .Children()?
        .Append(&header.cast::<UIElement>()?)?;
    panel
        .panel()
        .Children()?
        .Append(&surface.cast::<UIElement>()?)?;
    style_group(&title, &note, group)?;
    Ok((panel, rows, Decor::Group { title, note }))
}

pub(super) fn style_group(title: &TextBlock, note: &TextBlock, group: &Group) -> Result<()> {
    title.SetText(&group.title)?;
    note.SetText(group.note.as_deref().unwrap_or(""))?;
    note.cast::<IUIElement>()?
        .SetVisibility(if group.note.is_some() {
            Visibility::Visible
        } else {
            Visibility::Collapsed
        })
}

pub(super) fn setting_row_view(row: &SettingRow) -> Result<(Border, Grid, Decor)> {
    let surface = Border::new()?;
    surface.fe().SetStyle(&xaml::style(
        "Border",
        None,
        &[("BorderBrush", xaml::theme("CardStrokeColorDefaultBrush"))],
    )?)?;
    surface.SetPadding(xaml::thickness(16.0, 12.0))?;
    let line = Grid::new()?;
    line.SetColumnSpacing(16.0)?;
    let columns = line.ColumnDefinitions()?;
    for length in [xaml::star(), xaml::auto()] {
        let column = ColumnDefinition::new()?;
        column.SetWidth(length)?;
        columns.Append(&column)?;
    }
    let text = StackPanel::new()?;
    text.SetSpacing(2.0)?;
    xaml::framework(&text)?.SetVerticalAlignment(VerticalAlignment::Center)?;
    let name = label("", TextStyle::Body, Tone::Default)?;
    let description = TextBlock::new()?;
    description
        .fe()
        .SetStyle(&xaml::text_style(TextStyle::Caption, Tone::Muted)?)?;
    description.SetTextWrapping(TextWrapping::Wrap)?;
    text.panel()
        .Children()?
        .Append(&name.cast::<UIElement>()?)?;
    text.panel()
        .Children()?
        .Append(&description.cast::<UIElement>()?)?;
    let controls = Grid::new()?;
    controls.SetColumnSpacing(8.0)?;
    xaml::framework(&controls)?.SetVerticalAlignment(VerticalAlignment::Center)?;
    Grid::SetColumn(&controls, 1)?;
    line.cast::<IPanel>()?
        .Children()?
        .Append(&text.cast::<UIElement>()?)?;
    line.cast::<IPanel>()?
        .Children()?
        .Append(&controls.cast::<UIElement>()?)?;
    surface.SetChild(&line)?;
    style_setting_row(&name, &description, row)?;
    Ok((
        surface.clone(),
        controls,
        Decor::Row {
            label: name,
            description,
            surface,
        },
    ))
}

pub(super) fn style_setting_row(
    name: &TextBlock,
    description: &TextBlock,
    row: &SettingRow,
) -> Result<()> {
    name.SetText(&row.label)?;
    description.SetText(row.description.as_deref().unwrap_or(""))?;
    description
        .cast::<IUIElement>()?
        .SetVisibility(if row.description.is_some() {
            Visibility::Visible
        } else {
            Visibility::Collapsed
        })
}
