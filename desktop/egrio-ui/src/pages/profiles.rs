//! The profiles page: the saved profiles as tiles, the most recently changed
//! first. Over them a caption counts them, and at the end of its row are the
//! reapply of the profile in use and the new profile. A tile shows the
//! profile's name over its counts and when its file last changed; pressing
//! it uses the profile, which the accent edge and the check mark tell from
//! the press on. Each tile ends in two buttons: one opens the profile's file
//! in the editor, the other the edit dialog, which renames the profile and
//! deletes it, asking before it does. The add dialog imports a profile from a
//! link or a file, each a local copy that never updates itself, or starts a
//! blank one in the editor.

use std::rc::Rc;

use egrio_desktop::profile_store::SavedProfileSummary;

use super::form::{action_row, actions, labelled};
use super::nodes::{plain_tile, TILE_HEIGHT};
use crate::msg::{EditorMsg, Msg, ProfilesMsg};
use crate::node::{
    button, caption, card, column, heading, icon_button, placeholder, placeholder_with_action, row,
    spacer, text_field, tiles, ButtonKey, ButtonStyle, Handler, Icon, Node, Tile, TileButton,
    Tiles,
};
use crate::state::{Remote, State};

/// The narrowest a profile's tile gets: its counts and its file's age on one
/// line with the two buttons.
const TILE_MIN_WIDTH: f64 = 300.0;
const DIALOG_WIDTH: f64 = 460.0;

/// The add dialog's draft.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AddProfile {
    pub name: String,
    pub url: String,
}

/// The edit dialog's draft: a saved profile's name, and its deletion.
#[derive(Debug, Clone, PartialEq)]
pub struct EditProfile {
    /// The profile it is of.
    pub id: String,
    pub name: String,
    /// The delete button was pressed once; the next press deletes.
    pub confirming_delete: bool,
}

impl EditProfile {
    pub fn new(profile: &SavedProfileSummary) -> Self {
        Self {
            id: profile.id.clone(),
            name: profile.name.clone(),
            confirming_delete: false,
        }
    }

    pub fn can_save(&self) -> bool {
        !self.name.trim().is_empty()
    }
}

/// The name an import from `url` gets when the user gave none: its host.
pub fn name_from_url(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = if host.starts_with('[') {
        host.split_once(']').map(|(host, _)| &host[1..])?
    } else {
        host.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_string())
}

/// A profile's tile: its counts and when its file last changed under its
/// name; the one in use is selected, and the others take a press unless a
/// change runs long.
fn profile_tile(state: &State, profile: &SavedProfileSummary, now: i64) -> Tile {
    let text = state.text();
    let mut tile = plain_tile(
        &profile.id,
        &profile.name,
        text.profile_stats(profile.proxies, profile.groups, profile.rules),
    );
    tile.detail = text.updated_at(profile.updated_at_unix, now);
    tile.selected = state.profile_in_use() == Some(profile.id.as_str());
    tile.pressable = !tile.selected && !state.transition_slow();
    tile.buttons = true;
    tile
}

pub fn view(state: &State) -> Node {
    let text = state.text();
    let profiles = match &state.profiles {
        Remote::Ready(profiles) => profiles,
        Remote::Failed(_) => return card(vec![placeholder(text.fetch_failed(), None)]).grow(),
        Remote::Loading => return card(vec![placeholder(text.loading(), None)]).grow(),
    };
    if profiles.is_empty() {
        return card(vec![placeholder_with_action(
            text.profiles_empty(),
            text.add_profile(),
            Some(Icon::Add),
            Msg::Profiles(ProfilesMsg::OpenAdd),
        )
        .grow()])
        .grow();
    }
    let header = row(
        8.0,
        vec![
            caption(text.profiles_caption(profiles.len())),
            spacer(),
            icon_button(Icon::Reapply)
                .enabled(state.profile_in_use().is_some() && !state.transition_slow())
                .busy(state.reapplying())
                .on_press(Msg::Profiles(ProfilesMsg::Reapply))
                .tooltip(Some(text.reapply().into())),
            icon_button(Icon::Add)
                .on_press(Msg::Profiles(ProfilesMsg::OpenAdd))
                .tooltip(Some(text.add_profile().into())),
        ],
    );
    let now = crate::format::now_unix();
    let grid = tiles(Tiles {
        tiles: Rc::new(
            profiles
                .iter()
                .map(|profile| Rc::new(profile_tile(state, profile, now)))
                .collect(),
        ),
        min_width: TILE_MIN_WIDTH,
        height: TILE_HEIGHT,
        empty: None,
        check: true,
        on_press: Some(Handler::new(|id| Msg::Profiles(ProfilesMsg::Apply(id)))),
        buttons: vec![
            TileButton {
                icon: Icon::Edit,
                label: text.edit_file().into(),
                on_press: Handler::new(|id| Msg::Editor(EditorMsg::Edit(id))),
            },
            TileButton {
                icon: Icon::Settings,
                label: text.edit_profile().into(),
                on_press: Handler::new(|id| Msg::Profiles(ProfilesMsg::Edit(id))),
            },
        ],
        buttons_below: true,
        on_move: None,
        fixed: 0,
    })
    .key("profiles")
    .grow();
    column(8.0, vec![header, grid]).grow()
}

/// The add dialog: an optional name, a link to download, or a file.
pub fn add_dialog(state: &State, draft: &AddProfile, pending: bool) -> Node {
    let text = state.text();
    let open = !pending;
    column(
        14.0,
        vec![
            heading(text.add_profile()),
            text_field(draft.name.clone(), text.name_placeholder(), open, |name| {
                Msg::Profiles(ProfilesMsg::AddName(name))
            }),
            row(
                8.0,
                vec![
                    text_field(draft.url.clone(), text.url_placeholder(), open, |url| {
                        Msg::Profiles(ProfilesMsg::AddUrl(url))
                    })
                    .grow(),
                    button(text.download(), ButtonStyle::Primary)
                        .icon(Icon::Download)
                        .key(ButtonKey::Return)
                        .busy(pending)
                        .enabled(!draft.url.trim().is_empty())
                        .on_press(Msg::Profiles(ProfilesMsg::Download)),
                ],
            ),
            row(
                8.0,
                vec![
                    button(text.import_file(), ButtonStyle::Secondary)
                        .enabled(open)
                        .on_press(Msg::Profiles(ProfilesMsg::ChooseFile)),
                    button(text.new_blank(), ButtonStyle::Secondary)
                        .enabled(open)
                        .on_press(Msg::Profiles(ProfilesMsg::NewBlank)),
                    spacer(),
                ],
            ),
            action_row(
                None,
                vec![button(text.cancel(), ButtonStyle::Plain)
                    .key(ButtonKey::Escape)
                    .enabled(open)
                    .on_press(Msg::CloseDialog)],
            ),
        ],
    )
    .width(DIALOG_WIDTH)
}

/// The edit dialog: the profile's name, which a save renames it to, and its
/// deletion, which asks first and waits while the editor has the profile's
/// file open.
pub fn edit_dialog(state: &State, draft: &EditProfile, pending: bool) -> Node {
    let text = state.text();
    let open = !pending;
    let editing = state
        .editor
        .as_ref()
        .and_then(|editor| editor.profile.as_deref())
        == Some(draft.id.as_str());
    let delete = button(
        if !draft.confirming_delete {
            text.delete()
        } else if state.stop_before_deleting(&draft.id) {
            text.stop_and_delete()
        } else {
            text.confirm_delete_entry()
        },
        ButtonStyle::Destructive,
    )
    .enabled(open && !editing)
    .on_press(Msg::Profiles(ProfilesMsg::Delete))
    .tooltip(editing.then(|| text.delete_while_editing().into()));
    column(
        14.0,
        vec![
            heading(text.edit_profile()),
            labelled(
                text.field_name(),
                text_field(draft.name.clone(), text.field_required(), open, |name| {
                    Msg::Profiles(ProfilesMsg::EditName(name))
                }),
            ),
            actions(
                text,
                Some(delete),
                pending,
                draft.can_save(),
                Msg::Profiles(ProfilesMsg::Rename),
            ),
        ],
    )
    .width(DIALOG_WIDTH)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::editor::Editor;
    use crate::latency::tests::profile_summary;
    use crate::node::Kind;
    use crate::pages::form::buttons;
    use crate::state::{Change, Running};
    use crate::text::Lang;

    fn profile(id: &str, name: &str) -> SavedProfileSummary {
        SavedProfileSummary {
            proxies: 4,
            groups: 2,
            rules: 9,
            ..profile_summary(id, name)
        }
    }

    /// A state with the profiles `a` (Home), in use, and `b` (Work).
    fn state() -> State {
        let mut state = State::new(Lang::En);
        let profiles = vec![profile("a", "Home"), profile("b", "Work")];
        state.active_profile = Remote::Ready(Some(profiles[0].clone()));
        state.profiles = Remote::Ready(profiles);
        state
    }

    fn running(change: Change, slow: bool) -> Option<Running> {
        Some(Running {
            change,
            id: 1,
            slow,
        })
    }

    fn grid(state: &State) -> Tiles {
        let Kind::Tiles(tiles) = &view(state).children[1].kind else {
            panic!("the page is its header over the tiles");
        };
        tiles.clone()
    }

    /// The header's reapply button.
    fn reapply(state: &State) -> crate::node::Button {
        let Kind::Button(button) = &view(state).children[0].children[2].kind else {
            panic!("the reapply follows the caption and the space");
        };
        button.clone()
    }

    #[test]
    fn an_import_without_a_name_is_named_after_its_host() {
        assert_eq!(
            name_from_url("https://example.com/clash.yaml").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            name_from_url("https://user:pw@sub.example.org:8443/a?b").as_deref(),
            Some("sub.example.org")
        );
        assert_eq!(
            name_from_url("http://[2001:db8::1]:80/x").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(name_from_url("https:///nothing"), None);
    }

    #[test]
    fn add_dialog_ends_with_cancel_and_no_inline_error() {
        let state = State::new(Lang::En);
        let draft = AddProfile::default();
        let tree = add_dialog(&state, &draft, false);
        assert_eq!(buttons(&tree), ["Cancel"]);
    }

    #[test]
    fn every_profile_is_a_tile_and_a_press_uses_it() {
        let state = state();
        let tree = view(&state);
        let Kind::Text(caption) = &tree.children[0].children[0].kind else {
            panic!("the header starts with the caption");
        };
        assert_eq!(caption.text, "Profiles 2");
        let grid = grid(&state);
        let shown: Vec<_> = grid
            .tiles
            .iter()
            .map(|tile| (tile.key.as_str(), tile.title.as_str(), tile.selected))
            .collect();
        assert_eq!(
            shown,
            [("a", "Home", true), ("b", "Work", false)],
            "in the order they were read in, the one in use where it is"
        );
        assert!(grid.check, "the one in use carries the check mark");
        assert_eq!(grid.tiles[0].kind, "4 nodes · 2 groups · 9 rules");
        assert!(!grid.tiles[0].pressable && grid.tiles[1].pressable);
        let press = grid.on_press.as_ref().unwrap().call("b".into());
        assert!(matches!(press, Msg::Profiles(ProfilesMsg::Apply(ref id)) if id == "b"));
        assert!(reapply(&state).enabled);
    }

    #[test]
    fn a_tile_ends_in_its_files_editor_and_its_edit_dialog() {
        let grid = grid(&state());
        assert!(grid.tiles.iter().all(|tile| tile.buttons));
        assert!(grid.buttons_below);
        let [file, configure] = grid.buttons.as_slice() else {
            panic!("a profile's tile has two buttons");
        };
        assert_eq!((file.icon, file.label.as_str()), (Icon::Edit, "Edit File"));
        let pressed = file.on_press.call("b".into());
        assert!(matches!(pressed, Msg::Editor(EditorMsg::Edit(ref id)) if id == "b"));
        assert_eq!(
            (configure.icon, configure.label.as_str()),
            (Icon::Settings, "Edit Profile")
        );
        let pressed = configure.on_press.call("b".into());
        assert!(matches!(pressed, Msg::Profiles(ProfilesMsg::Edit(ref id)) if id == "b"));
    }

    #[test]
    fn a_profile_shows_in_use_from_the_press_on_and_a_long_change_holds_the_others() {
        let mut state = state();
        state.change = running(Change::Profile("b".into()), false);
        let grid = self::grid(&state);
        assert!(!grid.tiles[0].selected && grid.tiles[1].selected);
        assert!(grid.tiles[0].pressable, "a quick change dims nothing");
        state.change = running(Change::Profile("b".into()), true);
        assert!(self::grid(&state).tiles.iter().all(|tile| !tile.pressable));
        assert!(!reapply(&state).enabled);

        state.change = running(Change::Reapply, false);
        assert!(self::grid(&state).tiles[0].selected);
        let reapply = reapply(&state);
        assert!(reapply.busy && reapply.enabled);

        state.change = None;
        state.active_profile = Remote::Ready(None);
        assert!(self::grid(&state).tiles.iter().all(|tile| tile.pressable));
        assert!(!self::reapply(&state).enabled, "nothing to apply again");
    }

    #[test]
    fn the_edit_dialog_renames_and_asks_before_it_deletes() {
        let mut state = state();
        let mut draft = EditProfile::new(&profile("b", "Work"));
        assert_eq!(
            buttons(&edit_dialog(&state, &draft, false)),
            ["Delete", "Cancel", "Save"]
        );
        assert!(draft.can_save());
        draft.name = "  ".into();
        assert!(!draft.can_save(), "a profile needs a name");
        draft.name = "Office".into();
        draft.confirming_delete = true;
        assert_eq!(
            buttons(&edit_dialog(&state, &draft, false)),
            ["Confirm Delete", "Cancel", "Save"]
        );
        state.capture = Some(egrio_desktop::operations::capture::CaptureStatus {
            running_profile_id: Some("b".into()),
            layers: egrio_platform::CaptureLayers::NONE,
            support: egrio_platform::capture_support_for_os(std::env::consts::OS),
            tun_interruption: None,
            preparation: None,
        });
        assert_eq!(
            buttons(&edit_dialog(&state, &draft, false)),
            ["Stop and delete", "Cancel", "Save"],
            "the previous profile still serves after its replacement failed"
        );
        draft.id = "a".into();
        assert_eq!(
            buttons(&edit_dialog(&state, &draft, false)),
            ["Stop and delete", "Cancel", "Save"],
            "deleting the one in use stops it first"
        );
        let saving = edit_dialog(&state, &draft, true);
        let save = saving.children.last().unwrap().children.last().unwrap();
        assert!(matches!(&save.kind, Kind::Button(button) if button.busy && !button.enabled));

        let delete = |state: &State, draft: &EditProfile| {
            let tree = edit_dialog(state, draft, false);
            let delete = &tree.children.last().unwrap().children[0];
            let Kind::Button(button) = &delete.kind else {
                panic!("the row of buttons starts with the delete");
            };
            (button.enabled, delete.attrs.tooltip.clone())
        };
        assert_eq!(delete(&state, &draft), (true, None));
        state.editor = Some(Editor::existing(1, "a".into(), "Home".into()));
        assert_eq!(
            delete(&state, &draft),
            (false, Some("Being edited".into())),
            "a profile is not deleted from under its editor"
        );
    }

    #[test]
    fn edit_dialog_marks_name_field_required() {
        let state = state();
        let draft = EditProfile::new(&profile("b", "Work"));
        let tree = edit_dialog(&state, &draft, false);
        let Kind::TextField(name_field) = &tree.children[1].children[1].kind else {
            panic!("the edit dialog has a name field");
        };
        assert_eq!(name_field.placeholder, "Required");
    }
}
