//! The editor's context menu uses the same history and text operations as
//! its keys. StandardUICommand supplies Windows' localized edit labels,
//! icons and shortcut text; MenuFlyoutItem asks whether each can execute.

use std::rc::Rc;

use windows_core::{EventRevoker, Interface, Result};

use super::bindings::{
    IFlyoutBase, IXamlUICommand, MenuFlyout, MenuFlyoutItem, RichEditBox, StandardUICommand,
    StandardUICommandKind,
};
use super::surface::check;
use super::xaml::Element;

#[derive(Clone, Copy)]
pub enum Action {
    Undo,
    Redo,
    Cut,
    Copy,
    Paste,
    SelectAll,
}

pub fn attach(
    field: &RichEditBox,
    can: impl Fn(Action) -> Result<bool> + 'static,
    execute: impl Fn(Action) -> Result<()> + 'static,
) -> Result<Vec<EventRevoker>> {
    let can = Rc::new(can);
    let execute = Rc::new(execute);
    let flyout = MenuFlyout::new()?;
    let mut commands = Vec::new();
    let mut events = Vec::new();
    events.push(super::floating::menu(field, &flyout)?);
    for (action, kind) in [
        (Action::Undo, StandardUICommandKind::Undo),
        (Action::Redo, StandardUICommandKind::Redo),
        (Action::Cut, StandardUICommandKind::Cut),
        (Action::Copy, StandardUICommandKind::Copy),
        (Action::Paste, StandardUICommandKind::Paste),
        (Action::SelectAll, StandardUICommandKind::SelectAll),
    ] {
        let command = StandardUICommand::new()?;
        command.SetKind(kind)?;
        let command: IXamlUICommand = command.cast()?;
        let can = can.clone();
        events.push(command.CanExecuteRequested(move |_, args| {
            if let Ok(args) = args.ok() {
                check(
                    can(action).and_then(|can| args.SetCanExecute(can)),
                    "enable an editor command",
                );
            }
        })?);
        let execute = execute.clone();
        events.push(command.ExecuteRequested(move |_, _| {
            check(execute(action), "execute an editor command");
        })?);
        let item = MenuFlyoutItem::new()?;
        item.SetCommand(&command.cast::<super::bindings::ICommand>()?)?;
        flyout.Items()?.Append(&item)?;
        commands.push(command);
    }
    events.push(flyout.cast::<IFlyoutBase>()?.Opening(move |_, _| {
        // Selection, history and the clipboard may have changed since the
        // last opening, including while this window was inactive.
        for command in &commands {
            check(
                command.NotifyCanExecuteChanged(),
                "refresh an editor command",
            );
        }
    })?);
    field.ui().SetContextFlyout(&flyout)?;
    Ok(events)
}
