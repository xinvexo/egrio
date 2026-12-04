//! What the dialogs' forms share: a control under its label, and the row of
//! buttons a form ends in.

use crate::msg::Msg;
use crate::node::{
    button, caption, column, row, select, spacer, switch, text, ButtonKey, ButtonStyle, Node,
    TextStyle, Tone,
};
use crate::text::Text;

/// A form's control under its label.
pub(super) fn labelled(label: &str, control: Node) -> Node {
    column(6.0, vec![caption(label), control])
}

/// A menu of `options` with `current` prepended when non-empty and absent,
/// shown through `label` and reporting the chosen option's value.
pub fn choice(
    mut options: Vec<String>,
    current: &str,
    label: impl Fn(&str) -> String,
    enabled: bool,
    on_select: impl Fn(String) -> Msg + 'static,
) -> Node {
    if !current.is_empty() && !options.iter().any(|option| option == current) {
        options.insert(0, current.to_string());
    }
    let selected = options.iter().position(|option| option == current);
    let shown = options.iter().map(|option| label(option)).collect();
    select(shown, selected, enabled, move |index| {
        on_select(options.get(index).cloned().unwrap_or_default())
    })
}

/// A labelled switch across one row.
pub fn flag(
    label: impl Into<String>,
    on: bool,
    enabled: bool,
    on_toggle: impl Fn(bool) -> Msg + 'static,
) -> Node {
    row(
        8.0,
        vec![
            text(label, TextStyle::Body, Tone::Default),
            spacer(),
            switch(on, enabled, on_toggle),
        ],
    )
}

/// The row a form ends in: what the form does besides saving on the left,
/// then cancel on Escape and `save` on Return. A `pending` write shows on
/// the save button and holds the others.
pub(super) fn actions(
    words: Text,
    leading: Option<Node>,
    pending: bool,
    can_save: bool,
    save: Msg,
) -> Node {
    action_row(
        leading,
        vec![
            button(words.cancel(), ButtonStyle::Plain)
                .key(ButtonKey::Escape)
                .enabled(!pending)
                .on_press(Msg::CloseDialog),
            button(words.save(), ButtonStyle::Primary)
                .key(ButtonKey::Return)
                .busy(pending)
                .enabled(!pending && can_save)
                .on_press(save),
        ],
    )
}

/// A dialog's final button row. Import has only Cancel here; forms put Save
/// and optionally Delete here too.
pub(super) fn action_row(leading: Option<Node>, buttons: Vec<Node>) -> Node {
    let mut children: Vec<Node> = leading.into_iter().collect();
    children.push(spacer());
    children.extend(buttons);
    row(8.0, children)
}

/// The labels of the buttons a dialog ends in.
#[cfg(test)]
pub(crate) fn buttons(tree: &Node) -> Vec<String> {
    let actions = tree
        .children
        .last()
        .expect("the dialog ends in its buttons");
    actions
        .children
        .iter()
        .filter_map(|child| match &child.kind {
            crate::node::Kind::Button(button) => button.label.clone(),
            _ => None,
        })
        .collect()
}
