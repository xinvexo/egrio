//! The model a table and a tile grid give their views: a list store with one
//! object for each item, which holds the item's key.

use std::cell::RefCell;
use std::collections::HashMap;

use gtk::prelude::*;
use gtk::{gio, glib};

/// The object for the item with a key.
pub(super) fn object(key: &str) -> glib::BoxedAnyObject {
    glib::BoxedAnyObject::new(key.to_owned())
}

/// The key of the item an object stands for.
pub(super) fn key_of(object: &glib::Object) -> Option<String> {
    let boxed = object.downcast_ref::<glib::BoxedAnyObject>()?;
    let key = boxed.borrow::<String>();
    Some(key.clone())
}

/// Puts a store's items in the order of `keys` where the view is: each
/// object takes the key of the item now at its place, and what the store has
/// too many or too few of goes or comes at its end. `places` are the places
/// the items had. The widgets that show the items, `bound`, stay where they
/// are and so show other items, which the caller draws in them.
///
/// New objects in place of the old would have the view build every widget
/// anew, the one with the keyboard focus too; the focus then moves on into
/// the view's first item and the view scrolls there (`gtk_list_base_focus`).
pub(super) fn reorder<W>(
    store: &gio::ListStore,
    bound: &RefCell<HashMap<String, Vec<W>>>,
    places: &HashMap<String, usize>,
    keys: &[impl AsRef<str>],
) {
    let kept = (store.n_items() as usize).min(keys.len());
    let shown = bound.take();
    *bound.borrow_mut() = shown
        .into_iter()
        .filter_map(|(key, widgets)| {
            let now = keys[..kept].get(*places.get(&key)?)?;
            Some((now.as_ref().to_owned(), widgets))
        })
        .collect();
    let objects = store.iter::<glib::BoxedAnyObject>().flatten();
    for (object, key) in objects.zip(keys) {
        key.as_ref().clone_into(&mut object.borrow_mut::<String>());
    }
    let rest: Vec<glib::BoxedAnyObject> = keys[kept..]
        .iter()
        .map(|key| object(key.as_ref()))
        .collect();
    store.splice(kept as u32, store.n_items() - kept as u32, &rest);
}
