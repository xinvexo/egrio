//! The tray: a StatusNotifierItem with its menu over dbusmenu on the session
//! bus ("StatusNotifierItem" in the freedesktop specifications), served by
//! ksni on the desktop tokio runtime. GNOME shows such items through the
//! AppIndicator extension, which Ubuntu enables; libappindicator is built on
//! GTK 3 and cannot load in a GTK 4 process. A left click opens the menu.
//!
//! The menu is described again only when something it shows changed; ksni
//! then sends just the changed items' properties while the menu keeps its
//! structure, and a new layout otherwise. dbusmenu has no column for a
//! member's latency, so it follows the member's name, and the host closes
//! the menu when an item is chosen, the group's latency test too.

use std::sync::Arc;

use egrio_ui::backend::{TrayAction, TrayGroup, TrayItem, TrayView};
use ksni::menu::{CheckmarkItem, StandardItem, SubMenu};
use ksni::{MenuItem, TrayMethods};

/// The symbolic icons by the names the panel looks them up under: capture on
/// and capture off. The panel fills their shapes with its own foreground.
const ICON_ON: &str = "egrio-tray-on-symbolic";
const ICON_OFF: &str = "egrio-tray-off-symbolic";
const ICONS: [(&str, &[u8]); 2] = [
    (
        ICON_ON,
        include_bytes!("../../linux/icons/scalable/status/egrio-tray-on-symbolic.svg"),
    ),
    (
        ICON_OFF,
        include_bytes!("../../linux/icons/scalable/status/egrio-tray-off-symbolic.svg"),
    ),
];

/// The theme the panel finds them in ("Icon Theme Specification"): one
/// directory of scalable status icons.
const ICON_THEME: &str = "\
[Icon Theme]
Name=Egrio
Directories=scalable/status

[scalable/status]
Size=16
Type=Scalable
MinSize=8
MaxSize=256
Context=Status
";

/// Minimum interval between consecutive `ksni` menu updates so bursts of
/// latency-probe completions coalesce into the latest `TrayView` snapshot.
const TRAY_COALESCE: std::time::Duration = std::time::Duration::from_millis(80);

pub struct Tray {
    sender: tokio::sync::watch::Sender<TrayView>,
}

struct Item {
    view: TrayView,
    icon_directory: String,
}

impl ksni::Tray for Item {
    const MENU_ON_ACTIVATE: bool = true;

    fn id(&self) -> String {
        "egrio".into()
    }

    fn title(&self) -> String {
        "Egrio".into()
    }

    fn icon_theme_path(&self) -> String {
        self.icon_directory.clone()
    }

    fn icon_name(&self) -> String {
        if self.view.connected {
            ICON_ON
        } else {
            ICON_OFF
        }
        .into()
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: self.view.tooltip.clone(),
            ..Default::default()
        }
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        items(&self.view.items)
    }
}

impl Tray {
    pub fn new(view: &TrayView) -> Result<Self, String> {
        // The panel is another process, which cannot read the app's
        // GResources: it is given a directory that holds the theme.
        let directory = egrio_desktop::app_paths::app_data_dir()?.join("tray-icons");
        let theme = directory.join("hicolor");
        let status = theme.join("scalable/status");
        std::fs::create_dir_all(&status)
            .and_then(|()| std::fs::write(theme.join("index.theme"), ICON_THEME))
            .and_then(|()| {
                ICONS.iter().try_for_each(|(name, svg)| {
                    std::fs::write(status.join(format!("{name}.svg")), svg)
                })
            })
            .map_err(|error| format!("write the icons to {}: {error}", directory.display()))?;
        let (sender, mut receiver) = tokio::sync::watch::channel(view.clone());
        let item = Item {
            view: view.clone(),
            icon_directory: directory.to_string_lossy().into_owned(),
        };
        egrio_desktop::async_runtime::spawn(async move {
            // At login the app may start before the shell shows trays: the
            // item waits for the host instead of failing.
            let handle = match item.assume_sni_available(true).spawn().await {
                Ok(handle) => handle,
                Err(error) => {
                    log::warn!("the tray is not shown: {error}");
                    return;
                }
            };
            while receiver.changed().await.is_ok() {
                let latest = receiver.borrow_and_update().clone();
                handle.update(|item| item.view = latest).await;
                tokio::time::sleep(TRAY_COALESCE).await;
            }
            handle.shutdown().await;
        });
        Ok(Self { sender })
    }

    pub fn update(&self, view: &TrayView) {
        let _ = self.sender.send(view.clone());
    }
}

/// dbusmenu reads `_` as the mark of an access key and `__` as an underscore.
fn label(text: &str) -> String {
    text.replace('_', "__")
}

/// Hands what a chosen item does to the main thread, with the activation
/// token the host gave for the click, which lets a window come forward on
/// Wayland. `action` names it when the item is chosen: a member of a group
/// is one of thousands and holds no action of its own.
fn choose(
    action: impl Fn() -> Option<TrayAction> + Send + 'static,
) -> Box<dyn Fn(&mut Item) + Send> {
    Box::new(move |_| {
        let token = ksni::current_xdg_activation_token();
        let Some(action) = action() else {
            if let Some(token) = token {
                super::on_main(move || super::discard_token(token));
            }
            return;
        };
        super::on_main(move || super::tray_event(action, token));
    })
}

fn items(menu: &[TrayItem]) -> Vec<MenuItem<Item>> {
    menu.iter()
        .map(|item| match item {
            TrayItem::Command {
                label: text,
                action,
                enabled,
                checked,
            } => {
                let chosen = action.clone();
                let activate = choose(move || Some(chosen.clone()));
                if action.is_checkable() {
                    CheckmarkItem {
                        label: label(text),
                        enabled: *enabled,
                        checked: *checked,
                        activate,
                        ..Default::default()
                    }
                    .into()
                } else {
                    StandardItem {
                        label: label(text),
                        enabled: *enabled,
                        activate,
                        ..Default::default()
                    }
                    .into()
                }
            }
            TrayItem::Submenu {
                label: text,
                enabled,
                items: inner,
            } => SubMenu {
                label: label(text),
                enabled: *enabled,
                submenu: items(inner),
                ..Default::default()
            }
            .into(),
            TrayItem::Group(group) => SubMenu {
                label: label(&group.label),
                enabled: group.enabled,
                submenu: group_items(group),
                ..Default::default()
            }
            .into(),
            TrayItem::Separator => MenuItem::Separator,
        })
        .collect()
}

/// A group's submenu: its latency test, a separator and its members, each
/// with its latency after its name.
fn group_items(group: &Arc<TrayGroup>) -> Vec<MenuItem<Item>> {
    let tested = group.clone();
    let test = StandardItem {
        label: label(group.test_label),
        enabled: group.test_enabled,
        activate: choose(move || Some(tested.test())),
        ..Default::default()
    };
    let members = group.members.iter().enumerate().map(|(index, member)| {
        let chosen = group.clone();
        CheckmarkItem {
            label: label(&match member.latency {
                Some(latency) => format!("{}    {}", member.label(), latency.text()),
                None => member.label().into_owned(),
            }),
            enabled: member.enabled,
            checked: member.checked,
            activate: choose(move || {
                let member = chosen.members.get(index)?;
                Some(chosen.select(member))
            }),
            ..Default::default()
        }
        .into()
    });
    [test.into(), MenuItem::Separator]
        .into_iter()
        .chain(members)
        .collect()
}

#[cfg(test)]
mod tests {
    use egrio_ui::backend::{TrayLatency, TrayMember};

    use super::*;

    /// An item as a host reads it: its label, whether it can be chosen and
    /// its check mark; a submenu's items in a list of their own.
    #[derive(Debug, PartialEq)]
    enum Shown {
        Item(String, bool),
        Check(String, bool, bool),
        Menu(String, bool, Vec<Shown>),
        Separator,
    }

    fn shown(items: &[MenuItem<Item>]) -> Vec<Shown> {
        items
            .iter()
            .map(|item| match item {
                MenuItem::Standard(item) => Shown::Item(item.label.clone(), item.enabled),
                MenuItem::Checkmark(item) => {
                    Shown::Check(item.label.clone(), item.enabled, item.checked)
                }
                MenuItem::SubMenu(menu) => {
                    Shown::Menu(menu.label.clone(), menu.enabled, shown(&menu.submenu))
                }
                MenuItem::Separator => Shown::Separator,
                other => panic!("{other:?} in the tray's menu"),
            })
            .collect()
    }

    #[test]
    fn a_groups_submenu_is_its_test_a_separator_and_its_members() {
        let member = |name: &str, enabled: bool, checked, latency| TrayMember {
            name: name.into(),
            badge: (!enabled).then_some("Unsupported"),
            enabled,
            checked,
            latency,
        };
        let group = Arc::new(TrayGroup {
            label: "Proxy · TW".into(),
            enabled: true,
            profile_id: "p".into(),
            group_id: "group-Proxy".into(),
            test_label: "Test Latency",
            test_enabled: false,
            members: vec![
                member("H_K", true, false, Some(TrayLatency::Ready(42))),
                member("TW", true, true, None),
                member("VMess", false, false, None),
            ],
        });
        let menu = items(&[
            TrayItem::Command {
                label: "Quit".into(),
                action: TrayAction::Quit,
                enabled: true,
                checked: false,
            },
            TrayItem::Separator,
            TrayItem::Group(group),
        ]);
        let check = |label: &str, enabled, checked| Shown::Check(label.into(), enabled, checked);
        assert_eq!(
            shown(&menu),
            [
                Shown::Item("Quit".into(), true),
                Shown::Separator,
                Shown::Menu(
                    "Proxy · TW".into(),
                    true,
                    vec![
                        // A test that runs cannot be chosen again.
                        Shown::Item("Test Latency".into(), false),
                        Shown::Separator,
                        // An underscore is doubled, and the latency follows
                        // the name.
                        check("H__K    42 ms", true, false),
                        check("TW", true, true),
                        check("VMess · Unsupported", false, false),
                    ]
                )
            ]
        );
    }
}
