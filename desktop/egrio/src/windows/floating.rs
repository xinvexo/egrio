//! A flyout's content is a visual tree of its own, which does not take the
//! theme set on the window's root: each flyout's presenter takes the theme
//! of the control that opens it, when it opens
//! ("FrameworkElement.RequestedTheme", "Flyout.FlyoutPresenterStyle").

use windows_core::{EventRevoker, Interface, Result};

use super::bindings::{ElementTheme, Flyout, IFlyoutBase, IFrameworkElement, MenuFlyout, Style};
use super::surface::check;
use super::xaml::{self, Element};

pub fn flyout(owner: &impl Element, flyout: &Flyout) -> Result<EventRevoker> {
    let owner = owner.fe();
    let opened = flyout.clone();
    flyout.cast::<IFlyoutBase>()?.Opening(move |_, _| {
        check(
            presenter(&owner, "FlyoutPresenter")
                .and_then(|style| opened.SetFlyoutPresenterStyle(&style)),
            "set the flyout's theme",
        );
    })
}

pub fn menu(owner: &impl Element, menu: &MenuFlyout) -> Result<EventRevoker> {
    let owner = owner.fe();
    let opened = menu.clone();
    menu.cast::<IFlyoutBase>()?.Opening(move |_, _| {
        check(
            presenter(&owner, "MenuFlyoutPresenter")
                .and_then(|style| opened.SetMenuFlyoutPresenterStyle(&style)),
            "set the menu's theme",
        );
    })
}

fn presenter(owner: &IFrameworkElement, target: &str) -> Result<Style> {
    let theme = match owner.ActualTheme()? {
        ElementTheme::Light => "Light",
        _ => "Dark",
    };
    xaml::style(target, None, &[("RequestedTheme", theme.into())])
}
