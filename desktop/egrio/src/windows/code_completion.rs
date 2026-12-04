//! The code editor's completion list: a WinUI ListView in a popup, with
//! focus left in the text view. The shared Suggest owns the choice; moving
//! through the list changes no text.

use std::cell::RefCell;

use windows_core::{EventRevoker, Interface, Result};

use egrio_ui::code::Suggest;

use super::bindings::{
    DataTemplate, Grid, IItemsControl, IListViewBase, ISelector, ListView, ListViewSelectionMode,
    Rect, RichEditBox, ScrollBarVisibility, ScrollViewer,
};
use super::code_popup::Bubble;
use super::xaml::{self, Element};

const WIDTH: f64 = 320.0;
const HEIGHT: f64 = 240.0;

pub struct CompletionPanel {
    bubble: Bubble,
    list: ListView,
    labels: RefCell<Vec<String>>,
}

impl CompletionPanel {
    pub fn new(parent: &Grid) -> Result<Self> {
        let bubble = Bubble::new(parent, 6.0, "4")?;
        let list = ListView::new()?;
        list.fe().SetAllowFocusOnInteraction(false)?;
        list.ui().SetIsTabStop(false)?;
        list.cast::<IListViewBase>()?
            .SetSelectionMode(ListViewSelectionMode::Single)?;
        list.cast::<IListViewBase>()?.SetIsItemClickEnabled(true)?;
        list.cast::<IItemsControl>()?
            .SetItemContainerStyle(&xaml::style(
                "ListViewItem",
                Some("DefaultListViewItemStyle"),
                &[
                    ("AllowFocusOnInteraction", "False".into()),
                    ("IsTabStop", "False".into()),
                    ("MinHeight", "24".into()),
                    ("Padding", "8,4".into()),
                    ("HorizontalContentAlignment", "Stretch".into()),
                ],
            )?)?;
        list.cast::<IItemsControl>()?
            .SetItemTemplate(&xaml::load::<DataTemplate>(
                "DataTemplate",
                "",
                &format!(
                    "<TextBlock Text='{{Binding}}' FontFamily='{}' FontSize='12' \
                     TextWrapping='Wrap'/>",
                    xaml::MONO_FONTS,
                ),
            )?)?;
        ScrollViewer::SetHorizontalScrollBarVisibility(&list, ScrollBarVisibility::Disabled)?;
        ScrollViewer::SetVerticalScrollBarVisibility(&list, ScrollBarVisibility::Auto)?;
        bubble.border.SetChild(&list)?;
        Ok(Self {
            bubble,
            list,
            labels: RefCell::new(Vec::new()),
        })
    }

    /// Calls `choose` with the place in the list of the item the user clicks.
    pub fn on_choose(&self, choose: impl Fn(usize) + 'static) -> Result<EventRevoker> {
        let items = self.list.cast::<IItemsControl>()?.Items()?;
        self.list
            .cast::<IListViewBase>()?
            .ItemClick(move |_, args| {
                let Ok(item) = args.ok().and_then(|args| args.ClickedItem()) else {
                    return;
                };
                let mut index = 0;
                if matches!(items.IndexOf(&item, &mut index), Ok(true)) {
                    choose(index as usize);
                }
            })
    }

    pub fn show(&self, field: &RichEditBox, suggest: &Suggest, anchor: Rect) -> Result<()> {
        let labels: Vec<_> = suggest
            .items()
            .iter()
            .map(|item| item.label.clone())
            .collect();
        let items = self.list.cast::<IItemsControl>()?.Items()?;
        if *self.labels.borrow() != labels {
            items.Clear()?;
            for label in &labels {
                items.Append(&xaml::boxed(label)?)?;
            }
            *self.labels.borrow_mut() = labels;
        }
        self.list
            .cast::<ISelector>()?
            .SetSelectedIndex(suggest.chosen() as i32)?;
        self.list
            .cast::<IListViewBase>()?
            .ScrollIntoView(&items.GetAt(suggest.chosen() as u32)?)?;
        let width = WIDTH.min(field.fe().ActualWidth()?).max(1.0);
        let height = (field.fe().ActualHeight()? / 2.0).clamp(1.0, HEIGHT);
        self.bubble.border.fe().SetWidth(width)?;
        self.bubble.show(field, anchor, (width, height), 2.0)
    }

    pub fn hide(&self) {
        self.bubble.hide();
    }

    #[cfg(feature = "test-control")]
    pub fn is_open(&self) -> bool {
        self.bubble.popup.IsOpen().unwrap_or(false)
    }
}
