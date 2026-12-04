//! Container track layout and batch-deferred relayout flushing for [`Surface`].
//!
//! Stacks are `Grid`s with one track per child: a child that grows gets a star
//! track and takes what the others leave, while the rest size to their content.
//! During a tree build or patch slice, container track updates and yielding
//! text width recalculations are collected in [`DirtyLayout`] and applied once
//! per affected container at the end of the batch.

use windows_core::{IInspectable, Interface, Result};

use egrio_ui::node::{Attrs, Axis, CrossAlign};
use egrio_ui::reconcile::NodeId;

use super::{check, Decor, Layout, Part, SingleHost, Surface};
use crate::windows::bindings::{
    ColumnDefinition, FrameworkElement, Grid, HorizontalAlignment, IContentControl, IPanel,
    IUIElement, RowDefinition, Size, Thickness, UIElement, VerticalAlignment,
};
use crate::windows::xaml;

/// The share of a line a track that may only shrink asks for, against the
/// one share each of the tracks beside it: it is capped at what its text
/// needs, so asking for nearly everything leaves it taking its text's
/// width while the line has room, and shrinking first when it has not.
const GIVES_WAY_SHARE: f64 = 1000.0;

#[derive(Default)]
pub(super) struct DirtyLayout {
    containers: Vec<NodeId>,
    yielding: Vec<(NodeId, NodeId)>,
}

impl DirtyLayout {
    pub(super) fn mark_container(&mut self, id: NodeId) {
        if !self.containers.contains(&id) {
            self.containers.push(id);
        }
    }

    pub(super) fn mark_yielding(&mut self, parent: NodeId, child: NodeId) {
        if !self.containers.contains(&parent) && !self.yielding.contains(&(parent, child)) {
            self.yielding.push((parent, child));
        }
    }
}

/// What an element takes when nothing limits it, which is the most a
/// child that gives way is given.
pub fn natural_width(element: &impl Interface) -> Result<f64> {
    let ui = element.cast::<IUIElement>()?;
    ui.Measure(Size {
        width: f32::INFINITY,
        height: f32::INFINITY,
    })?;
    Ok(f64::from(ui.DesiredSize()?.width))
}

fn horizontal(align: CrossAlign) -> HorizontalAlignment {
    match align {
        CrossAlign::Start => HorizontalAlignment::Left,
        CrossAlign::Center => HorizontalAlignment::Center,
        CrossAlign::End => HorizontalAlignment::Right,
        CrossAlign::Fill => HorizontalAlignment::Stretch,
    }
}

fn vertical(align: CrossAlign) -> VerticalAlignment {
    match align {
        CrossAlign::Start => VerticalAlignment::Top,
        CrossAlign::Center => VerticalAlignment::Center,
        CrossAlign::End => VerticalAlignment::Bottom,
        CrossAlign::Fill => VerticalAlignment::Stretch,
    }
}

impl Surface {
    pub(super) fn flush_layout(&self, dirty: DirtyLayout) {
        for id in &dirty.containers {
            if self.nodes.contains_key(id) {
                check(self.relayout(*id), "relayout a container");
            }
        }
        for (parent, child) in dirty.yielding {
            if !dirty.containers.contains(&parent)
                && self.nodes.contains_key(&parent)
                && self.nodes.contains_key(&child)
            {
                check(
                    self.refresh_yielding_width(parent, child),
                    "refresh a yielding width",
                );
            }
        }
    }

    pub(super) fn insert_child(
        &mut self,
        parent: NodeId,
        index: usize,
        child: NodeId,
        dirty: &mut DirtyLayout,
    ) -> Result<()> {
        let element: UIElement = self.nodes[&child].element.cast()?;
        if let Some(child_native) = self.nodes.get_mut(&child) {
            child_native.parent = Some(parent);
        }
        let Some(native) = self.nodes.get_mut(&parent) else {
            return Ok(());
        };
        let index = index.min(native.children.len());
        native.children.insert(index, child);
        match &native.part {
            Part::Container { grid, .. } => {
                grid.cast::<IPanel>()?
                    .Children()?
                    .InsertAt(index as u32, &element)?;
                dirty.mark_container(parent);
            }
            Part::Single(SingleHost::Scroll(scroll)) => {
                scroll.cast::<IContentControl>()?.SetContent(&element)?;
            }
            Part::Single(SingleHost::Popover(parts)) => parts.set_content(&element)?,
            _ => {}
        }
        Ok(())
    }

    pub(super) fn detach_child(
        &mut self,
        parent: NodeId,
        child: NodeId,
        dirty: &mut DirtyLayout,
    ) -> Result<()> {
        let Some(element) = self.nodes.get(&child).map(|native| native.element.clone()) else {
            return Ok(());
        };
        if let Some(child_native) = self.nodes.get_mut(&child) {
            child_native.parent = None;
        }
        let Some(native) = self.nodes.get_mut(&parent) else {
            return Ok(());
        };
        native.children.retain(|id| *id != child);
        match &native.part {
            Part::Container { grid, .. } => {
                let children = grid.cast::<IPanel>()?.Children()?;
                let mut index = 0;
                if children.IndexOf(&element.cast::<UIElement>()?, &mut index)? {
                    children.RemoveAt(index)?;
                }
                dirty.mark_container(parent);
            }
            Part::Single(SingleHost::Scroll(scroll)) => scroll
                .cast::<IContentControl>()?
                .SetContent(None::<&IInspectable>)?,
            Part::Single(SingleHost::Popover(parts)) => parts.clear_content()?,
            _ => {}
        }
        Ok(())
    }

    fn refresh_yielding_width(&self, parent: NodeId, child: NodeId) -> Result<()> {
        let Some(parent_native) = self.nodes.get(&parent) else {
            return Ok(());
        };
        let Part::Container {
            grid,
            axis: Axis::Horizontal,
            layout: Layout::Stack,
            ..
        } = &parent_native.part
        else {
            return Ok(());
        };
        let Some(index) = parent_native.children.iter().position(|id| *id == child) else {
            return Ok(());
        };
        let Some(child_native) = self.nodes.get(&child) else {
            return Ok(());
        };
        let columns = grid.ColumnDefinitions()?;
        if let Ok(column) = columns.GetAt(index as u32) {
            column.SetMaxWidth(natural_width(&child_native.element)?)?;
        }
        Ok(())
    }

    /// Gives a container's children their tracks and places, and their
    /// alignment across its axis.
    fn relayout(&self, id: NodeId) -> Result<()> {
        let Some(native) = self.nodes.get(&id) else {
            return Ok(());
        };
        let Part::Container {
            grid,
            axis,
            align,
            layout,
            ..
        } = &native.part
        else {
            return Ok(());
        };
        let children: Vec<(&FrameworkElement, &Attrs, bool)> = native
            .children
            .iter()
            .filter_map(|child| self.nodes.get(child))
            .map(|child| (&child.element, &child.attrs, child.yields))
            .collect();
        let rows = grid.RowDefinitions()?;
        let columns = grid.ColumnDefinitions()?;
        rows.Clear()?;
        columns.Clear()?;
        for (index, (element, attrs, yields)) in children.iter().enumerate() {
            // A child that gives way takes a share of the line rather than
            // the width it asks for, so a long text is cut instead of
            // pushing what follows out; the cap keeps it from growing past
            // its text when the line has room to spare.
            let gives_way = *yields && !attrs.grow && *axis == Axis::Horizontal;
            let length = match layout {
                Layout::Split(leading) if index == 0 => xaml::pixels(*leading),
                Layout::Split(_) => xaml::star(),
                _ if gives_way => xaml::weighted_star(GIVES_WAY_SHARE),
                _ if attrs.grow => xaml::star(),
                _ => xaml::auto(),
            };
            let framework = xaml::framework(*element)?;
            match axis {
                Axis::Vertical => {
                    let row = RowDefinition::new()?;
                    row.SetHeight(length)?;
                    rows.Append(&row)?;
                    Grid::SetRow(*element, index as i32)?;
                    Grid::SetColumn(*element, 0)?;
                    framework.SetHorizontalAlignment(horizontal(*align))?;
                    framework.SetVerticalAlignment(VerticalAlignment::Stretch)?;
                }
                Axis::Horizontal => {
                    let column = ColumnDefinition::new()?;
                    column.SetWidth(length)?;
                    if gives_way {
                        column.SetMaxWidth(natural_width(*element)?)?;
                    }
                    columns.Append(&column)?;
                    Grid::SetColumn(*element, index as i32)?;
                    Grid::SetRow(*element, 0)?;
                    framework.SetVerticalAlignment(vertical(*align))?;
                    framework.SetHorizontalAlignment(HorizontalAlignment::Stretch)?;
                }
            }
        }
        if *layout == Layout::Rows {
            self.refresh_separators(&native.children)?;
        }
        Ok(())
    }

    /// Hides the line above a group's first row.
    fn refresh_separators(&self, rows: &[NodeId]) -> Result<()> {
        for (index, row) in rows.iter().enumerate() {
            if let Some(Part::Container {
                decor: Decor::Row { surface, .. },
                ..
            }) = self.nodes.get(row).map(|native| &native.part)
            {
                let top = if index == 0 { 0.0 } else { 1.0 };
                surface.SetBorderThickness(Thickness {
                    left: 0.0,
                    top,
                    right: 0.0,
                    bottom: 0.0,
                })?;
            }
        }
        Ok(())
    }
}
