//! The pages of the main window, one module each.

pub mod activity;
pub mod connections;
pub mod dns_form;
pub mod entry_form;
pub mod form;
pub mod group_form;
pub mod logs;
pub mod node_form;
pub mod nodes;
pub mod policies;
pub mod profiles;
pub mod rules;
pub mod settings;
pub mod tun_form;

use crate::node::Node;
use crate::state::{Section, State};

/// The content of the shown section.
pub fn view(state: &State) -> Node {
    match state.section {
        Section::Activity => activity::view(state),
        Section::Nodes => nodes::view(state),
        Section::Policies => policies::view(state),
        Section::Connections => connections::view(state),
        Section::Logs => logs::view(state),
        Section::Settings => settings::view(state),
        Section::Profiles => profiles::view(state),
        Section::Rules => rules::view(state),
    }
}
