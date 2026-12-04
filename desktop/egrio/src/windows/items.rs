//! What the table's `ListView` and the tile grid's `GridView` share as list
//! views (`ListViewBase`). Each of their items is the key of the row or tile
//! its container shows, so a view is given its items, and asked for them, by
//! key. Both leave dragging items into another order to the list view
//! ("ListViewBase.CanReorderItems": `CanReorderItems` with `AllowDrop`, and
//! `CanDragItems` for the events of the drag): it carries the pressed item,
//! makes room where the item would land, scrolls near its edges and puts
//! the items in their new order itself when the drag ends as a move, which
//! is read back here as the `Move` the interface is told.

use std::collections::HashMap;

use windows_core::{EventRevoker, IInspectable, Interface, Result};

use egrio_ui::order::Move;

use super::bindings::{
    ContainerContentChangingEventArgs, DataPackageOperation, IItemsControl, IListViewBase,
    IUIElement, VirtualKey,
};
use super::surface::check;
use super::xaml;

/// The keys these items stand for.
pub fn keys(items: impl IntoIterator<Item = IInspectable>) -> Vec<String> {
    items
        .into_iter()
        .filter_map(|item| xaml::unboxed(&item))
        .collect()
}

/// The one of `items` a container is to show: the one whose key the
/// container's list item is. It is where the list has that item, except
/// from the moment the list puts its items in another order until it tells
/// of the drag: it lays them out again as the drag is dropped
/// (`ListViewBase::OnReorderDrop`), which fills the containers of what moved
/// before `DragItemsCompleted`.
pub fn shown<'a, T>(
    items: &'a [T],
    key: impl Fn(&T) -> &str,
    args: &ContainerContentChangingEventArgs,
) -> Option<&'a T> {
    let shown = xaml::unboxed(&args.Item().ok()?)?;
    let place = usize::try_from(args.ItemIndex().ok()?).ok();
    place
        .and_then(|place| items.get(place))
        .filter(|item| key(item) == shown)
        .or_else(|| items.iter().find(|item| key(item) == shown))
}

/// Maximum number of out-of-order items moved in place before falling back to
/// [`set`] (`Clear` + `Append`). Small rank swaps (such as active connections
/// trading places when sorted by download bytes) move only a few items; a full
/// sort-direction flip reloads in bulk.
const MAX_REORDER_MOVES: usize = 64;
const MAX_REORDER_OPS_DIVISOR: usize = 4;

/// A bounded move-and-splice plan transforming `old` keys into `new` keys
/// while leaving their longest increasing subsequence untouched in place.
#[derive(Debug, PartialEq, Eq)]
pub struct ReorderPlan {
    /// Indexes into `old` to remove (caller removes in reverse order), paired
    /// with whether the removed item also appears in `new` so its boxed WinRT
    /// string can be reused on re-insertion.
    pub remove_old: Vec<(usize, bool)>,
    /// Indexes into `new` to insert in ascending order; every other index in
    /// `0..new.len()` stayed in the longest increasing subsequence.
    pub insert_new: Vec<usize>,
    /// Mask of length `new.len()`: `true` where the item stayed in the longest
    /// increasing subsequence and kept its existing `ListViewItem` container.
    pub kept_in_place: Vec<bool>,
}

/// Plans an incremental `RemoveAt`/`InsertAt` update from `old` to `new` when
/// only a small fraction of items moved; returns `None` when a bulk [`set`]
/// reload is cheaper.
pub fn plan_reorder(old: &[&str], new: &[&str]) -> Option<ReorderPlan> {
    if old.is_empty() || new.is_empty() {
        return None;
    }
    let new_pos: HashMap<&str, usize> = new
        .iter()
        .enumerate()
        .map(|(index, &key)| (key, index))
        .collect();
    let mut kept: Vec<(usize, usize)> = Vec::with_capacity(old.len().min(new.len()));
    for (old_idx, &key) in old.iter().enumerate() {
        if let Some(&new_idx) = new_pos.get(key) {
            kept.push((old_idx, new_idx));
        }
    }
    if kept.is_empty() {
        return None;
    }

    let mut tails: Vec<usize> = Vec::new();
    let mut prev = vec![usize::MAX; kept.len()];
    for i in 0..kept.len() {
        let pos = kept[i].1;
        let at = tails.partition_point(|&idx| kept[idx].1 < pos);
        if at > 0 {
            prev[i] = tails[at - 1];
        }
        if at == tails.len() {
            tails.push(i);
        } else {
            tails[at] = i;
        }
    }

    let deleted = old.len() - kept.len();
    let moves = kept.len() - tails.len();
    let inserted = new.len() - kept.len();
    let ops = deleted + 2 * moves + inserted;
    let max_ops = (new.len() / MAX_REORDER_OPS_DIVISOR).max(8);
    if moves > MAX_REORDER_MOVES || ops > max_ops {
        return None;
    }

    let mut in_lis_old = vec![false; old.len()];
    let mut kept_in_place = vec![false; new.len()];
    if let Some(&last) = tails.last() {
        let mut cur = last;
        while cur != usize::MAX {
            let (old_idx, new_idx) = kept[cur];
            in_lis_old[old_idx] = true;
            kept_in_place[new_idx] = true;
            cur = prev[cur];
        }
    }

    let mut remove_old = Vec::with_capacity(deleted + moves);
    for (old_idx, &key) in old.iter().enumerate() {
        if !in_lis_old[old_idx] {
            remove_old.push((old_idx, new_pos.contains_key(key)));
        }
    }
    let insert_new: Vec<usize> = (0..new.len())
        .filter(|&new_idx| !kept_in_place[new_idx])
        .collect();

    Some(ReorderPlan {
        remove_old,
        insert_new,
        kept_in_place,
    })
}

/// Applies `plan` to `list`'s `Items`, reusing the already-boxed WinRT items
/// of moved keys so small rank swaps neither clear the list nor box strings.
pub fn apply_reorder(
    list: &impl Interface,
    old: &[&str],
    new: &[&str],
    plan: &ReorderPlan,
) -> Result<()> {
    let items = list.cast::<IItemsControl>()?.Items()?;
    let mut reused: HashMap<&str, IInspectable> = HashMap::with_capacity(plan.insert_new.len());
    for &(old_idx, reuse_boxed) in plan.remove_old.iter().rev() {
        if reuse_boxed {
            reused.insert(old[old_idx], items.GetAt(old_idx as u32)?);
        }
        items.RemoveAt(old_idx as u32)?;
    }
    for &new_idx in &plan.insert_new {
        let key = new[new_idx];
        let boxed = match reused.remove(key) {
            Some(existing) => existing,
            None => xaml::boxed(key)?,
        };
        items.InsertAt(new_idx as u32, &boxed)?;
    }
    Ok(())
}

/// Gives the list the items of these keys in place of its own and keeps it
/// scrolled where it was, as a list whose content changes in place would
/// stay: the list lays its new items out at once and scrolls back before it
/// draws.
pub fn set(list: &impl Interface, keys: impl IntoIterator<Item = impl AsRef<str>>) -> Result<()> {
    let scroll = xaml::scroll_viewer(list);
    let offset = scroll
        .as_ref()
        .and_then(|scroll| scroll.VerticalOffset().ok())
        .filter(|offset| *offset > 0.0);
    let items = list.cast::<IItemsControl>()?.Items()?;
    items.Clear()?;
    for key in keys {
        items.Append(&xaml::boxed(key.as_ref())?)?;
    }
    if let (Some(scroll), Some(offset)) = (scroll, offset) {
        list.cast::<IUIElement>()?.UpdateLayout()?;
        scroll.ChangeViewWithOptionalAnimation(None, Some(offset), None, true)?;
    }
    Ok(())
}

/// Lets the list's items be dragged into another order within it, or not.
pub fn set_movable(list: &impl Interface, movable: bool) -> Result<()> {
    let base = list.cast::<IListViewBase>()?;
    base.SetCanDragItems(movable)?;
    base.SetCanReorderItems(movable)?;
    list.cast::<IUIElement>()?.SetAllowDrop(movable)
}

/// Tells `dropped` of each drag that ended as a move within the list: the
/// keys of the items dragged, and those of all the items in the order the
/// list has put them in.
pub fn on_dropped(
    list: &impl Interface,
    dropped: impl Fn(&[String], &[String]) + 'static,
) -> Result<EventRevoker> {
    list.cast::<IListViewBase>()?
        .DragItemsCompleted(move |list, args| {
            let (Ok(list), Ok(args)) = (list.ok(), args.ok()) else {
                return;
            };
            if args.DropResult() != Ok(DataPackageOperation::Move) {
                return;
            }
            let order = list.cast::<IItemsControl>().and_then(|items| items.Items());
            if let (Ok(dragged), Ok(order)) = (args.Items(), order) {
                dropped(&keys(dragged), &keys(&*order));
            }
        })
}

/// Puts the `from`th of the list's items before its `to`th the way the list
/// view does when a drag is dropped there: the item is taken out and put
/// back in (`ListViewBase::ReorderItemsTo`) and the list laid out at once
/// (`ListViewBase::OnReorderDrop`). The keys a drag would tell `on_dropped`
/// of: the item's, and those of all the items in their new order.
#[cfg(feature = "test-control")]
pub fn drop_item(
    list: &impl Interface,
    from: usize,
    to: usize,
) -> Result<(Vec<String>, Vec<String>)> {
    let items = list.cast::<IItemsControl>()?.Items()?;
    let item = items.GetAt(from as u32)?;
    let to = if from < to { to - 1 } else { to };
    if to != from {
        items.RemoveAt(from as u32)?;
        items.InsertAt(to as u32, &item)?;
    }
    list.cast::<IUIElement>()?.UpdateLayout()?;
    Ok((keys([item]), keys(&*items)))
}

/// Keeps a list's items where they are on Alt and Shift with an arrow key.
/// A list view that reorders its items moves the focused one on those keys
/// with no drag, and so with none of a drag's events
/// (`ListViewBaseItem::OnKeyDown` and `ListViewBase::OnKeyboardReorder` in
/// microsoft-ui-xaml): its items would be in an order the interface was
/// never told. The keys are taken in `PreviewKeyDown`, which is raised
/// before the item's own key handling; on a list view that does not reorder
/// they do nothing either.
pub fn without_key_moves(list: &impl Interface) -> Result<EventRevoker> {
    list.cast::<IUIElement>()?.PreviewKeyDown(|_, args| {
        let Ok(args) = args.ok() else { return };
        let arrow = matches!(
            args.Key(),
            Ok(VirtualKey::Left | VirtualKey::Right | VirtualKey::Up | VirtualKey::Down)
        );
        let moves = arrow
            && xaml::held(VirtualKey::Menu)
            && xaml::held(VirtualKey::Shift)
            && !xaml::held(VirtualKey::Control);
        if moves {
            check(args.SetHandled(true), "keep an item where it is");
        }
    })
}

/// The move a drag of `dragged` made `after` of `before` by: the items
/// dragged, in the order they had, before the first item after them that
/// stayed. The list view drops what it carried in one place and in its
/// order (`ListViewBase::ReorderItemsTo`). `None` when nothing moved.
pub fn moved(before: &[String], after: &[String], dragged: &[String]) -> Option<Move> {
    if before == after {
        return None;
    }
    let first = after.iter().position(|key| dragged.contains(key))?;
    let to = match after[first..].iter().find(|key| !dragged.contains(key)) {
        Some(next) => before.iter().position(|key| key == next)?,
        None => before.len(),
    };
    Some(Move {
        keys: before
            .iter()
            .filter(|key| dragged.contains(key))
            .cloned()
            .collect(),
        to,
    })
}

/// `items` in the order `order` names their keys in.
pub fn in_order<T: Clone>(items: &[T], key: impl Fn(&T) -> &str, order: &[String]) -> Vec<T> {
    let by_key: HashMap<&str, &T> = items.iter().map(|item| (key(item), item)).collect();
    order
        .iter()
        .filter_map(|key| by_key.get(key.as_str()))
        .map(|item| (*item).clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{in_order, moved};

    fn keys(text: &str) -> Vec<String> {
        text.chars().map(String::from).collect()
    }

    #[test]
    fn dropped_items_go_before_the_next_item_that_stayed() {
        let before = keys("abcd");
        let dropped = |after: &str, dragged: &str| {
            moved(&before, &keys(after), &keys(dragged))
                .map(|moved| (moved.keys.concat(), moved.to))
        };
        assert_eq!(dropped("acdb", "b"), Some(("b".into(), 4)));
        assert_eq!(dropped("dabc", "d"), Some(("d".into(), 0)));
        assert_eq!(dropped("bcad", "a"), Some(("a".into(), 3)));
        assert_eq!(dropped("cabd", "ba"), Some(("ab".into(), 3)));
        assert_eq!(dropped("abcd", "b"), None);
    }

    #[test]
    fn the_move_makes_the_lists_order_of_the_one_shown() {
        let before = keys("abcde");
        for (after, dragged) in [
            ("acdeb", "b"),
            ("eabcd", "e"),
            ("cabde", "ab"),
            ("acbde", "c"),
        ] {
            let moved = moved(&before, &keys(after), &keys(dragged)).expect("the items moved");
            assert_eq!(moved.reorder(&before), keys(after), "{after}");
        }
    }

    #[test]
    fn items_follow_the_order_of_their_keys() {
        let items = keys("abc");
        assert_eq!(
            in_order(&items, |item| item.as_str(), &keys("cab")),
            keys("cab")
        );
    }

    #[test]
    fn plan_reorder_moves_only_swapped_rows_and_falls_back_on_bulk_sort() {
        use super::plan_reorder;

        let apply_sim = |old: &[&str], new: &[&str]| -> Option<(Vec<String>, usize)> {
            let plan = plan_reorder(old, new)?;
            let mut sim: Vec<String> = old.iter().map(|s| (*s).to_string()).collect();
            let mut boxed_allocs = 0;
            let mut reused = std::collections::HashMap::new();
            for &(old_idx, keep) in plan.remove_old.iter().rev() {
                let removed = sim.remove(old_idx);
                if keep {
                    reused.insert(old[old_idx], removed);
                }
            }
            for &new_idx in &plan.insert_new {
                let key = new[new_idx];
                let val = reused.remove(key).unwrap_or_else(|| {
                    boxed_allocs += 1;
                    key.to_string()
                });
                sim.insert(new_idx, val);
            }
            Some((sim, boxed_allocs))
        };

        // 5,000 rows where two adjacent rows trade places: 1 move, 0 string boxings,
        // 4,999 rows kept in place.
        let base: Vec<String> = (0..5_000).map(|i| format!("c-{i}")).collect();
        let mut swapped = base.clone();
        swapped.swap(12, 13);
        let old_refs: Vec<&str> = base.iter().map(String::as_str).collect();
        let new_refs: Vec<&str> = swapped.iter().map(String::as_str).collect();
        let plan = plan_reorder(&old_refs, &new_refs).expect("small swap uses incremental plan");
        assert_eq!(plan.remove_old.len(), 1);
        assert_eq!(plan.insert_new.len(), 1);
        assert_eq!(plan.kept_in_place.iter().filter(|&&k| k).count(), 4_999);
        let (result, allocs) = apply_sim(&old_refs, &new_refs).unwrap();
        assert_eq!(result, swapped);
        assert_eq!(allocs, 0);

        // Mixed removals, insertions, and rank swaps produce the exact target order.
        let mut mixed = swapped.clone();
        mixed.remove(4_999);
        mixed.remove(0);
        mixed.swap(50, 200);
        mixed.insert(0, "c-new-0".into());
        mixed.insert(25, "c-new-1".into());
        let mixed_refs: Vec<&str> = mixed.iter().map(String::as_str).collect();
        let (result, allocs) = apply_sim(&old_refs, &mixed_refs).expect("bounded mixed edit");
        assert_eq!(result, mixed);
        assert_eq!(allocs, 2);

        // Reversing all 5,000 rows (column-header sort flip) falls back to bulk reload.
        let mut reversed = base.clone();
        reversed.reverse();
        let rev_refs: Vec<&str> = reversed.iter().map(String::as_str).collect();
        assert!(plan_reorder(&old_refs, &rev_refs).is_none());
    }
}
