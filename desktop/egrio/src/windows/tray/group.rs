//! A policy group in the tray's menu: a sub item and the rows of its menu,
//! the latency test's, a separator and the members'.
//!
//! A profile from a subscription lists every node in most of its groups, so
//! a group has rows only once its menu is about to open, and until the
//! tray's menu has closed. WinUI opens a sub item's menu a moment after the
//! pointer has come over it, on a press and on Right, Enter and Space, and
//! raises nothing before it does (`CascadingMenuHelper` in
//! microsoft-ui-xaml). So the rows are made when the pointer comes over the
//! sub item, which the control marks handled and is therefore heard with
//! handled events too (`UIElement.AddHandler`), and when one of those keys
//! comes down on it, in `PreviewKeyDown`, which is raised before the
//! control's own key handling. Rows put into a menu that has opened would
//! arrive in it a moment later (`MenuFlyoutSubItem::QueueRefreshItemsSource`).
//!
//! A member's row is a `ToggleMenuFlyoutItem` with a template of its own:
//! the stock one's check mark and text (`DefaultToggleMenuFlyoutItemStyle`
//! in the SDK's `generic.xaml`), and a column at the end for the latency.
//! The row carries the latency in `KeyboardAcceleratorTextOverride`, the
//! text a menu item has for its last column, and the latency's color is the
//! row's `Foreground`, which one style per tone sets.
//!
//! Choosing the latency test keeps the menu open, where its results come
//! in. A `MenuFlyoutItem` closes its menu whenever it is invoked
//! (`MenuFlyoutItem::Invoke`; what would prevent it is not public), and it
//! is invoked by the release of a press it has taken and of Enter or Space
//! that came down on it. So the test's row takes them first: the press in
//! the root of its template, below the control, and the keys in
//! `PreviewKeyDown`; both mark the event handled, which has the control
//! leave it alone. Invoked any other way, through UI Automation, the row
//! runs the test and its menu closes.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use windows_collections::IMap;
use windows_core::{EventRevoker, IInspectable, Interface, Result};

use egrio_ui::backend::{TrayGroup, TrayMember, UiEvent};
use egrio_ui::node::Tone;

use super::super::bindings::{
    DispatcherQueueTimer, IControl, IMenuFlyoutItem, MenuFlyoutItem, MenuFlyoutSeparator,
    MenuFlyoutSubItem, Style, Thickness, ToggleMenuFlyoutItem, UIElement, VirtualKey,
    VisualTreeHelper,
};
use super::super::routed_pointer::Listener;
use super::super::surface::Post;
use super::super::xaml::{self, Element};

/// The tones a latency is rated with.
const TONES: [Tone; 4] = [Tone::Muted, Tone::Success, Tone::Warning, Tone::Danger];

/// A member's row: the stock toggle item's template with its icon, its
/// accelerator text and its padding states left out, the text cut with an
/// ellipsis, and a column for the latency as wide and as far from the text
/// as the macOS rows' (54 and 14). The latency keeps its tone's color
/// whatever state the row is in. The style that carries the template keeps
/// a row as wide as a macOS row may be, 180 to 420, so that one long name
/// does not make the menu as wide as the screen.
const TEMPLATE: &str = "\
<ControlTemplate TargetType='ToggleMenuFlyoutItem'>\
<Grid x:Name='LayoutRoot' Padding='{TemplateBinding Padding}' \
Background='{TemplateBinding Background}' BorderBrush='{TemplateBinding BorderBrush}' \
Margin='{StaticResource MenuFlyoutItemMargin}' CornerRadius='{TemplateBinding CornerRadius}'>\
<VisualStateManager.VisualStateGroups>\
<VisualStateGroup x:Name='CommonStates'>\
<VisualState x:Name='Normal'/>\
<VisualState x:Name='PointerOver'><VisualState.Setters>\
<Setter Target='LayoutRoot.Background' Value='{ThemeResource MenuFlyoutSubItemBackgroundPointerOver}'/>\
<Setter Target='Title.Foreground' Value='{ThemeResource MenuFlyoutItemForegroundPointerOver}'/>\
<Setter Target='CheckGlyph.Foreground' Value='{ThemeResource MenuFlyoutItemForegroundPointerOver}'/>\
</VisualState.Setters></VisualState>\
<VisualState x:Name='Pressed'><VisualState.Setters>\
<Setter Target='LayoutRoot.Background' Value='{ThemeResource MenuFlyoutSubItemBackgroundPressed}'/>\
<Setter Target='Title.Foreground' Value='{ThemeResource MenuFlyoutSubItemForegroundPressed}'/>\
<Setter Target='CheckGlyph.Foreground' Value='{ThemeResource MenuFlyoutSubItemForegroundPressed}'/>\
</VisualState.Setters></VisualState>\
<VisualState x:Name='Disabled'><VisualState.Setters>\
<Setter Target='Title.Foreground' Value='{ThemeResource MenuFlyoutSubItemForegroundDisabled}'/>\
<Setter Target='CheckGlyph.Foreground' Value='{ThemeResource MenuFlyoutSubItemForegroundDisabled}'/>\
</VisualState.Setters></VisualState>\
</VisualStateGroup>\
<VisualStateGroup x:Name='CheckStates'>\
<VisualState x:Name='Unchecked'/>\
<VisualState x:Name='Checked'><VisualState.Setters>\
<Setter Target='CheckGlyph.Opacity' Value='1'/>\
</VisualState.Setters></VisualState>\
</VisualStateGroup>\
</VisualStateManager.VisualStateGroups>\
<Grid.ColumnDefinitions>\
<ColumnDefinition Width='Auto'/><ColumnDefinition Width='*'/><ColumnDefinition Width='Auto'/>\
</Grid.ColumnDefinitions>\
<FontIcon x:Name='CheckGlyph' FontFamily='{ThemeResource SymbolThemeFontFamily}' Glyph='&#xE73E;' \
FontSize='12' Foreground='{ThemeResource MenuFlyoutSubItemChevron}' Opacity='0' Margin='0,0,16,0'/>\
<TextBlock x:Name='Title' Grid.Column='1' Text='{TemplateBinding Text}' \
TextTrimming='CharacterEllipsis' Foreground='{ThemeResource MenuFlyoutItemForeground}' \
HorizontalAlignment='{TemplateBinding HorizontalContentAlignment}' \
VerticalAlignment='{TemplateBinding VerticalContentAlignment}'/>\
<TextBlock x:Name='Latency' Grid.Column='2' Text='{TemplateBinding KeyboardAcceleratorTextOverride}' \
Foreground='{TemplateBinding Foreground}' Width='54' Margin='14,0,0,0' FontSize='12' \
TextAlignment='Right' Typography.NumeralAlignment='Tabular' \
VerticalAlignment='{TemplateBinding VerticalContentAlignment}' \
AutomationProperties.AccessibilityView='Raw'/>\
</Grid>\
</ControlTemplate>";

thread_local! {
    static STYLES: RefCell<Option<Rc<Styles>>> = const { RefCell::new(None) };
}

pub(super) fn clear_tls() {
    STYLES.with(|styles| *styles.borrow_mut() = None);
}

/// The styles of a member's row, one per tone of its latency. They share
/// the template, so a row whose latency changes its tone keeps its parts.
struct Styles(Vec<(Tone, Style)>);

impl Styles {
    /// The styles, parsed once.
    fn shared() -> Result<Rc<Self>> {
        if let Some(styles) = STYLES.with(|styles| styles.borrow().clone()) {
            return Ok(styles);
        }
        let mut body = format!(
            "<Style x:Key='Member' TargetType='ToggleMenuFlyoutItem' \
             BasedOn='{{StaticResource DefaultToggleMenuFlyoutItemStyle}}'>\
             <Setter Property='Padding' Value='{{StaticResource MenuFlyoutItemThemePaddingNarrow}}'/>\
             <Setter Property='MinWidth' Value='180'/><Setter Property='MaxWidth' Value='420'/>\
             <Setter Property='Template'><Setter.Value>{TEMPLATE}</Setter.Value></Setter>\
             </Style>"
        );
        for tone in TONES {
            let brush = xaml::tone_brush(tone);
            body.push_str(&format!(
                "<Style x:Key='{brush}' TargetType='ToggleMenuFlyoutItem' \
                 BasedOn='{{StaticResource Member}}'>\
                 <Setter Property='Foreground' Value='{}'/>\
                 </Style>",
                xaml::theme(brush)
            ));
        }
        let parsed: IMap<IInspectable, IInspectable> = xaml::load("ResourceDictionary", "", &body)?;
        let styles = TONES
            .iter()
            .map(|tone| {
                let key = xaml::boxed(xaml::tone_brush(*tone))?;
                Ok((*tone, parsed.Lookup(&key)?.cast()?))
            })
            .collect::<Result<Vec<_>>>()?;
        let styles = Rc::new(Self(styles));
        STYLES.with(|slot| *slot.borrow_mut() = Some(styles.clone()));
        Ok(styles)
    }

    /// The style of a row whose member shows `member`'s latency; one
    /// without a latency has the first, whose color then shows on nothing.
    fn of(&self, member: &TrayMember) -> &Style {
        let tone = tone(member);
        let place = TONES.iter().position(|known| *known == tone).unwrap_or(0);
        &self.0[place].1
    }
}

/// The tone a member's latency is rated with.
fn tone(member: &TrayMember) -> Tone {
    member.latency.map_or(TONES[0], |latency| latency.tone())
}

/// Gives a member's row what the member shows: a row just made, enabled,
/// unchecked and without a latency, all of it; one that showed `before`,
/// what has changed since.
fn show_member(
    row: &ToggleMenuFlyoutItem,
    before: Option<&TrayMember>,
    member: &TrayMember,
    styles: &Styles,
) -> Result<()> {
    if before.map_or(true, |before| before.enabled) != member.enabled {
        row.cast::<IControl>()?.SetIsEnabled(member.enabled)?;
    }
    if before.is_some_and(|before| before.checked) != member.checked {
        row.SetIsChecked(member.checked)?;
    }
    if before.map(tone) != Some(tone(member)) {
        row.fe().SetStyle(styles.of(member))?;
    }
    if before.and_then(|before| before.latency) != member.latency {
        let text = member.latency.map(|latency| latency.text());
        row.cast::<IMenuFlyoutItem>()?
            .SetKeyboardAcceleratorTextOverride(text.as_deref().unwrap_or(""))?;
    }
    Ok(())
}

/// The rows of a group's menu.
struct Rows {
    test: MenuFlyoutItem,
    members: Vec<ToggleMenuFlyoutItem>,
    styles: Rc<Styles>,
    /// What takes the pointer's press on the test's row, once the row has
    /// its template.
    press: RefCell<Option<[EventRevoker; 3]>>,
    _events: Vec<EventRevoker>,
}

/// How long the pointer rests on a group item before building its rows (80 ms
/// in 100 ns units): shorter than `CascadingMenuHelper`'s submenu delay so the
/// rows are ready before the submenu opens, while sweeping past groups on the
/// way to Quit builds nothing.
const HOVER_FILL_DELAY_100NS: i64 = 800_000;

pub struct Group {
    item: MenuFlyoutSubItem,
    post: Post,
    /// The padding of the menu's items (`menu.rs`).
    padding: Thickness,
    /// The group the sub item and the rows show.
    shown: RefCell<Arc<TrayGroup>>,
    /// None until the sub item's menu is about to open.
    rows: RefCell<Option<Rows>>,
    hover: DispatcherQueueTimer,
    /// What tells that it is: pointer enter/exit/press, timer tick and keys.
    opening: RefCell<Option<([Listener; 3], [EventRevoker; 2])>>,
}

impl Drop for Group {
    fn drop(&mut self) {
        let _ = self.hover.Stop();
    }
}

impl Group {
    pub fn new(group: &Arc<TrayGroup>, post: Post, padding: Thickness) -> Result<Rc<Self>> {
        let item = MenuFlyoutSubItem::new()?;
        item.SetText(&group.label)?;
        let control: IControl = item.cast()?;
        control.SetIsEnabled(group.enabled)?;
        control.SetPadding(padding)?;
        let hover = super::super::QUEUE
            .get()
            .expect("the UI queue")
            .CreateTimer()?;
        hover.SetIsRepeating(false)?;
        hover.SetInterval(windows_time::TimeSpan {
            duration: HOVER_FILL_DELAY_100NS,
        })?;
        let this = Rc::new(Self {
            item,
            post,
            padding,
            shown: RefCell::new(group.clone()),
            rows: RefCell::new(None),
            hover,
            opening: RefCell::new(None),
        });
        let entered = {
            let weak = Rc::downgrade(&this);
            Listener::new(
                &this.item.ui(),
                UIElement::PointerEnteredEvent()?,
                move |_| {
                    if let Some(group) = weak.upgrade() {
                        if group.rows.borrow().is_none() {
                            let _ = group.hover.Start();
                        }
                    }
                },
            )?
        };
        let exited = {
            let weak = Rc::downgrade(&this);
            Listener::new(
                &this.item.ui(),
                UIElement::PointerExitedEvent()?,
                move |_| {
                    if let Some(group) = weak.upgrade() {
                        let _ = group.hover.Stop();
                    }
                },
            )?
        };
        let pressed = {
            let weak = Rc::downgrade(&this);
            Listener::new(
                &this.item.ui(),
                UIElement::PointerPressedEvent()?,
                move |_| {
                    if let Some(group) = weak.upgrade() {
                        let _ = group.hover.Stop();
                        group.fill();
                    }
                },
            )?
        };
        let tick = {
            let weak = Rc::downgrade(&this);
            this.hover.Tick(move |_, _| {
                if let Some(group) = weak.upgrade() {
                    group.fill();
                }
            })?
        };
        let key = {
            let weak = Rc::downgrade(&this);
            this.item.ui().PreviewKeyDown(move |_, args| {
                let opens = args.ok().is_ok_and(|args| {
                    matches!(
                        args.Key(),
                        Ok(VirtualKey::Right | VirtualKey::Enter | VirtualKey::Space)
                    )
                });
                if let (true, Some(group)) = (opens, weak.upgrade()) {
                    let _ = group.hover.Stop();
                    group.fill();
                }
            })?
        };
        *this.opening.borrow_mut() = Some(([entered, exited, pressed], [tick, key]));
        Ok(this)
    }

    /// The sub item, which the tray's menu holds.
    pub fn item(&self) -> &MenuFlyoutSubItem {
        &self.item
    }

    /// Makes the rows, unless the group has them.
    fn fill(self: &Rc<Self>) {
        if self.rows.borrow().is_some() {
            return;
        }
        match self.rows_of(&self.shown.borrow()) {
            Ok(rows) => *self.rows.borrow_mut() = Some(rows),
            Err(error) => {
                log::warn!("WinUI fill a group of the tray's menu: {error}");
                // No row is left that does nothing.
                if let Ok(items) = self.item.Items() {
                    let _ = items.Clear();
                }
            }
        }
    }

    fn rows_of(self: &Rc<Self>, group: &TrayGroup) -> Result<Rows> {
        let styles = Styles::shared()?;
        let items = self.item.Items()?;
        let mut events = Vec::with_capacity(group.members.len() + 3);

        let test = MenuFlyoutItem::new()?;
        test.SetText(group.test_label)?;
        let control: IControl = test.cast()?;
        control.SetIsEnabled(group.test_enabled)?;
        control.SetPadding(self.padding)?;
        events.push({
            let weak = Rc::downgrade(self);
            test.Click(move |_, _| {
                if let Some(group) = weak.upgrade() {
                    group.test();
                }
            })?
        });
        events.push({
            let weak = Rc::downgrade(self);
            test.ui().PreviewKeyDown(move |_, args| {
                let Ok(args) = args.ok() else { return };
                if !matches!(args.Key(), Ok(VirtualKey::Enter | VirtualKey::Space)) {
                    return;
                }
                let _ = args.SetHandled(true);
                // A key that is held down comes again; the test starts once.
                let held = args.KeyStatus().map_or(true, |status| status.was_key_down);
                if let (false, Some(group)) = (held, weak.upgrade()) {
                    group.test();
                }
            })?
        });
        events.push({
            let weak = Rc::downgrade(self);
            test.fe().Loaded(move |_, _| {
                if let Some(group) = weak.upgrade() {
                    group.take_presses();
                }
            })?
        });
        items.Append(&test)?;
        items.Append(&MenuFlyoutSeparator::new()?)?;

        let mut members = Vec::with_capacity(group.members.len());
        for (index, member) in group.members.iter().enumerate() {
            let row = ToggleMenuFlyoutItem::new()?;
            let entry: IMenuFlyoutItem = row.cast()?;
            entry.SetText(&member.label())?;
            events.push({
                let weak = Rc::downgrade(self);
                entry.Click(move |_, _| {
                    if let Some(group) = weak.upgrade() {
                        group.choose(index);
                    }
                })?
            });
            show_member(&row, None, member, &styles)?;
            items.Append(&row)?;
            members.push(row);
        }
        Ok(Rows {
            test,
            members,
            styles,
            press: RefCell::new(None),
            _events: events,
        })
    }

    /// Has the test's row, which now has its template, take the pointer's
    /// press.
    fn take_presses(self: &Rc<Self>) {
        let rows = self.rows.borrow();
        let Some(rows) = rows.as_ref() else { return };
        if rows.press.borrow().is_some() {
            return;
        }
        match self.presses(&rows.test) {
            Ok(press) => *rows.press.borrow_mut() = Some(press),
            Err(error) => log::warn!("WinUI take the latency test's press: {error}"),
        }
    }

    /// Listens in the root of the test row's template: a press of the left
    /// button, and of what stands for it, is marked handled, and its
    /// release there runs the test.
    fn presses(self: &Rc<Self>, test: &MenuFlyoutItem) -> Result<[EventRevoker; 3]> {
        let root: UIElement = VisualTreeHelper::GetChild(test, 0)?.cast()?;
        let root = root.ui();
        let armed = Rc::new(Cell::new(false));
        let pressed = {
            let armed = armed.clone();
            root.PointerPressed(move |_, args| {
                let Ok(args) = args.ok() else { return };
                let left = args
                    .GetCurrentPoint(None::<&UIElement>)
                    .and_then(|point| point.Properties())
                    .and_then(|properties| properties.IsLeftButtonPressed());
                if matches!(left, Ok(true)) {
                    let _ = args.SetHandled(true);
                    armed.set(true);
                }
            })?
        };
        let released = {
            let (armed, weak) = (armed.clone(), Rc::downgrade(self));
            root.PointerReleased(move |_, _| {
                if let (true, Some(group)) = (armed.replace(false), weak.upgrade()) {
                    group.test();
                }
            })?
        };
        // A press that leaves the row is given up, as a menu item's is.
        let exited = root.PointerExited(move |_, _| armed.set(false))?;
        Ok([pressed, released, exited])
    }

    /// Takes the group as it now is: the sub item its title and state, and
    /// rows that stand for the same members what has changed. `false` when
    /// the rows stand for other members, which they go on showing.
    pub fn show(&self, group: &Arc<TrayGroup>) -> Result<bool> {
        let before = self.shown.borrow().clone();
        if Arc::ptr_eq(&before, group) {
            return Ok(true);
        }
        if let Some(rows) = self.rows.borrow().as_ref() {
            let same_members = before.members.len() == group.members.len()
                && before
                    .members
                    .iter()
                    .zip(&group.members)
                    .all(|(old, new)| old.name == new.name && old.badge == new.badge);
            if !same_members {
                return Ok(false);
            }
            if before.test_label != group.test_label {
                rows.test.SetText(group.test_label)?;
            }
            if before.test_enabled != group.test_enabled {
                rows.test
                    .cast::<IControl>()?
                    .SetIsEnabled(group.test_enabled)?;
            }
            for ((row, old), new) in rows.members.iter().zip(&before.members).zip(&group.members) {
                if old != new {
                    show_member(row, Some(old), new, &rows.styles)?;
                }
            }
        }
        if before.label != group.label {
            self.item.SetText(&group.label)?;
        }
        if before.enabled != group.enabled {
            self.item.cast::<IControl>()?.SetIsEnabled(group.enabled)?;
        }
        *self.shown.borrow_mut() = group.clone();
        Ok(true)
    }

    /// Runs the group's latency test.
    fn test(&self) {
        let action = self.shown.borrow().test();
        (self.post)(UiEvent::Tray(action));
    }

    /// Chooses the member at `index`, whose row the control has just given
    /// the mark of a toggle: it keeps the one the interface gave it.
    fn choose(&self, index: usize) {
        let group = self.shown.borrow().clone();
        let Some(member) = group.members.get(index) else {
            return;
        };
        if let Some(row) = self
            .rows
            .borrow()
            .as_ref()
            .and_then(|rows| rows.members.get(index))
        {
            let _ = row.SetIsChecked(member.checked);
        }
        (self.post)(UiEvent::Tray(group.select(member)));
    }
}

/// What the test control channel reads and does in a group.
#[cfg(feature = "test-control")]
mod test {
    use std::rc::Rc;

    use windows_core::Interface;

    use super::super::super::bindings::{FrameworkElement, IMenuFlyoutItem, UIElement};
    use super::super::menu::{enabled, line, loaded};
    use super::Group;

    impl Group {
        /// The sub item and its rows as they are, one per line: a group with
        /// rows is marked, and again while its menu is open. One without
        /// rows lists what its rows would show.
        pub fn describe(&self, depth: usize, lines: &mut Vec<String>) {
            let title = format!("{} ▸", self.item.Text().unwrap_or_default());
            let mut text = line(depth, false, &title, None, enabled(&self.item));
            let separator = format!("{}—", "  ".repeat(depth + 1));
            let Some(rows) = &*self.rows.borrow() else {
                let group = self.shown.borrow();
                lines.push(text);
                lines.push(line(
                    depth + 1,
                    false,
                    group.test_label,
                    None,
                    group.test_enabled,
                ));
                lines.push(separator);
                for member in &group.members {
                    let latency = member.latency.map(|latency| latency.text());
                    lines.push(line(
                        depth + 1,
                        member.checked,
                        &member.label(),
                        latency.as_deref(),
                        member.enabled,
                    ));
                }
                return;
            };
            text.push_str(" rows");
            if loaded(&rows.test) {
                text.push_str(" open");
            }
            lines.push(text);
            lines.push(line(
                depth + 1,
                false,
                &rows.test.Text().unwrap_or_default(),
                None,
                enabled(&rows.test),
            ));
            lines.push(separator);
            for row in &rows.members {
                let (title, latency) = row
                    .cast::<IMenuFlyoutItem>()
                    .map(|entry| {
                        (
                            entry.Text().unwrap_or_default(),
                            entry.KeyboardAcceleratorTextOverride().unwrap_or_default(),
                        )
                    })
                    .unwrap_or_default();
                lines.push(line(
                    depth + 1,
                    row.IsChecked().unwrap_or(false),
                    &title,
                    Some(&latency),
                    enabled(row),
                ));
            }
        }

        /// The first enabled control titled `title` that is shown: the sub
        /// item, which gets its rows as it does before its menu opens, or a
        /// row of its open menu.
        pub fn find(self: &Rc<Self>, title: &str) -> Option<UIElement> {
            let shown = |entry: &IMenuFlyoutItem| {
                entry.Text().is_ok_and(|text| text == title) && enabled(entry) && loaded(entry)
            };
            if self.item.Text().is_ok_and(|text| text == title)
                && enabled(&self.item)
                && loaded(&self.item)
            {
                self.fill();
                return self.item.cast().ok();
            }
            let rows = self.rows.borrow();
            let rows = rows.as_ref()?;
            if shown(&rows.test) {
                return rows.test.cast().ok();
            }
            rows.members.iter().find_map(|row| {
                let entry: IMenuFlyoutItem = row.cast().ok()?;
                shown(&entry).then(|| row.cast().ok()).flatten()
            })
        }

        /// The test's row while the group's menu is open.
        pub fn first_row(&self) -> Option<FrameworkElement> {
            let rows = self.rows.borrow();
            let test = &rows.as_ref()?.test;
            loaded(test).then(|| test.cast().ok()).flatten()
        }
    }
}
