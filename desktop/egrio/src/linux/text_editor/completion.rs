//! The completion list of the profile editor's text view: a popover of the
//! view that does not hide by itself, which is the kind that takes neither
//! the keyboard nor the pointer (`gtkpopover.c`, `gtk_popover_set_autohide`:
//! only one that hides by itself is modal and moves the focus into it). The
//! keys stay with the text; the view shows the list under the caret, steps
//! through it and closes it, and a click on a row accepts that one.

use std::cell::RefCell;

use gtk::prelude::*;
use gtk::{gdk, pango};

use super::CodeView;

/// The most rows that show at once.
const ROWS: usize = 8;
const WIDTH: i32 = 320;

pub struct CompletionList {
    popover: gtk::Popover,
    scroll: gtk::ScrolledWindow,
    list: gtk::ListBox,
    /// What the rows say.
    labels: RefCell<Vec<String>>,
}

impl CompletionList {
    pub fn new(view: &CodeView) -> Self {
        let list = gtk::ListBox::new();
        list.set_selection_mode(gtk::SelectionMode::Browse);
        list.set_can_focus(false);
        let weak = view.downgrade();
        list.connect_row_activated(move |_, row| {
            if let (Some(view), Ok(index)) = (weak.upgrade(), usize::try_from(row.index())) {
                view.choose_completion(index);
            }
        });
        let scroll = gtk::ScrolledWindow::new();
        scroll.set_propagate_natural_height(true);
        scroll.set_size_request(WIDTH, -1);
        scroll.set_child(Some(&list));
        let popover = gtk::Popover::new();
        popover.set_autohide(false);
        popover.set_has_arrow(false);
        popover.set_position(gtk::PositionType::Bottom);
        popover.set_halign(gtk::Align::Start);
        popover.set_offset(0, 2);
        popover.set_can_focus(false);
        popover.add_css_class("egrio-completion");
        popover.set_child(Some(&scroll));
        popover.set_parent(view);
        Self {
            popover,
            scroll,
            list,
            labels: RefCell::default(),
        }
    }

    /// Shows `labels` under `anchor` of the view, the one at `chosen`
    /// selected and in sight.
    pub fn show(&self, labels: Vec<String>, chosen: usize, anchor: &gdk::Rectangle) {
        let rows = || (0..).map_while(|index| self.list.row_at_index(index));
        // The list gives a row the least height its label needs at the
        // list's width (`gtk_list_box_size_allocate`).
        let height = |row: gtk::ListBoxRow| row.measure(gtk::Orientation::Vertical, WIDTH).0;
        if *self.labels.borrow() != labels {
            self.list.remove_all();
            for label in &labels {
                self.list.append(&row(label));
            }
            // A scrolled window that may show a scroll bar is never lower
            // than the bar (`gtk_scrolled_window_measure`), which is more
            // than a row or two.
            let bar = if labels.len() > ROWS {
                gtk::PolicyType::Automatic
            } else {
                gtk::PolicyType::Never
            };
            self.scroll.set_policy(gtk::PolicyType::Never, bar);
            self.scroll
                .set_max_content_height(rows().take(ROWS).map(height).sum());
            self.scroll.vadjustment().set_value(0.0);
            *self.labels.borrow_mut() = labels;
        }
        self.list
            .select_row(self.list.row_at_index(chosen as i32).as_ref());
        self.popover.set_pointing_to(Some(anchor));
        self.popover.popup();
        let top: i32 = rows().take(chosen).map(height).sum();
        let bottom = top + rows().nth(chosen).map_or(0, height);
        self.scroll
            .vadjustment()
            .clamp_page(f64::from(top), f64::from(bottom));
    }

    pub fn hide(&self) {
        self.popover.popdown();
    }

    /// Lays the list out: a popover is laid out when the widget it belongs
    /// to is (`gtk_popover_present`).
    pub fn present(&self) {
        self.popover.present();
    }

    pub fn unparent(&self) {
        self.popover.unparent();
    }
}

/// A row of the list. It takes no focus when it is pressed
/// (`gtk_list_box_update_cursor` gives a pressed row the focus), which
/// would take the keyboard from the text.
fn row(label: &str) -> gtk::ListBoxRow {
    let text = gtk::Label::new(Some(label));
    text.set_xalign(0.0);
    text.set_wrap(true);
    text.set_wrap_mode(pango::WrapMode::WordChar);
    text.add_css_class("monospace");
    let row = gtk::ListBoxRow::new();
    row.set_focusable(false);
    row.set_child(Some(&text));
    row
}
