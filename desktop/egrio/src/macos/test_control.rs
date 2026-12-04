//! The test control channel, only in builds with the `test-control` feature
//! and never in a release package: a Unix socket in the data directory,
//! owner-only, taking one command per line and answering `ok` or an error.
//! System tests drive the app through it the way a user would, and the app
//! renders its own window to a PNG, which needs no screen-recording
//! permission. Commands act on the window a user works in: an open
//! popover, the editor window while it is open, otherwise the main window.
//!
//! Commands: `show`, `navigate <section>`, `messages` (the toolbar's message
//! button), `press <title>` (the first button with that title in the window a
//! user works in, else in the main window or its dialog), `type <n> <text>` (into the `n`th editable text
//! field), `answer-file <path>` (the answer to the open panel, or to the last one), `scroll <n>
//! <fraction>` (the `n`th scroll view with something to scroll, 0 at its
//! top and 1 at its end), `snapshot-dialog
//! <path>`, `switch <n>`, `choose <n> <item>` and `segment <n> <segment>`
//! (the `n`th switch, pop-up or segmented control in view order), `key
//! [shift-][ctrl-][opt-][cmd-]<key>` (a key press, which goes to a menu
//! while one tracks: `escape`, `return`, `space`,
//! `tab`, `backspace`, `delete`, `f5`, `up`, `down`, `left`, `right` or one
//! of `a f g q s v x z /`), `click <x> <y>` and
//! `double-click <x> <y>` (in points from the window's top left),
//! `drop <n> <from> <to>` (the `from`th row or tile of the `n`th table or
//! grid whose rows or tiles move, in view order, dropped before its `to`th),
//! `carry down|to|up <x> <y>` (a tile pressed at a point, the pointer
//! dragged on to another, and let go there) and `carried` (the key of the
//! tile the pointer carries), `drag down|to|up <x> <y>` (the button pressed at
//! a point, the pointer dragged on to another, and let go there, for a
//! selection in text), `log <level> <message>` (a record of the app's log),
//! `tray` (whether the tray's icon is dimmed, the run loop's mode, then the
//! tray's menu as it is: each item's check, title and, for a row of a
//! group, latency, whether it is disabled and whether it is lit; a group
//! whose submenu has its rows is marked `rows`, and one without them lists
//! what they would show), `tray-choose <title>` (what choosing the first
//! enabled tray item with that title does),
//! `tray-open` and `tray-close` (the tray's menu opened or closed), `replace-text <text>` and
//! `append-text <text>` (at the end) and `insert-text <text>` (at the caret,
//! `\n` for a new line), `menu save|revert|close` (a menu item's action through the
//! responder chain), `close-main` (the main window's close button), `compose <text>`
//! (marked text, as an input method composes it), `editor-text` (the text
//! editor's selection and text), `editor-undo` (the steps its undo and redo
//! have, the open groups, and whether typing still joins the last step),
//! `editor-list` (the shown completion list), `editor-folds` (the regions
//! that fold, the lines and the text the folded ones hide, and what the
//! layout hides), `editor-lines` (the lines that show, each with the top and
//! the height of its row),
//! `editor-point <location> [window]` (a character's screen or window rectangle),
//! `appearance system|light|dark` (only this instance), `select <location> <length>` (its
//! selection), `move <x> <y>` (the pointer moved there), `windows` (the
//! app's visible windows) and `capture window <number> <path>` (one of
//! them), `capture completion <path>` (the completion list),
//! `click-window <number> <x> <y>` and `move-window <number> <x> <y>` (a
//! click, or the pointer moved, in a listed window), `marked` (whether the
//! text being typed still composes, and where its selection is), `resize <width> <height>` (the window's content
//! size), `snapshot <path>` and `capture <path>` (the window as a PNG;
//! `capture help <path>` the hover help that shows),
//! `snapshot-class <class> <path>` (the first view of that class), `dump
//! [main]` (the view tree of the window's open dialog, else the window's, or
//! the main window's, with what each button and text field shows, the frame
//! a cut text's expansion tooltip takes, which controls are disabled, the
//! hover help a view shows and where a clip view is scrolled to) and `quit`.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::mpsc;

use dispatch2::DispatchQueue;
use objc2::runtime::NSObjectProtocol;
use objc2::{AnyThread, ClassType, MainThreadMarker};
use objc2_app_kit::{
    NSApplication, NSBitmapImageFileType, NSEvent, NSEventModifierFlags, NSEventType,
};
use objc2_foundation::{NSDictionary, NSPoint, NSString};

use egrio_ui::backend::{ToolbarAction, TrayAction, UiEvent};
use egrio_ui::state::Section;

pub fn start(directory: PathBuf) {
    let path = directory.join("test-control.sock");
    let _ = std::fs::remove_file(&path);
    let listener = match UnixListener::bind(&path) {
        Ok(listener) => listener,
        Err(error) => {
            log::warn!("test control is off: {error}");
            return;
        }
    };
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    log::info!("test control listens on {}", path.display());
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut writer = match stream.try_clone() {
                Ok(writer) => writer,
                Err(_) => continue,
            };
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                let answer = run(line);
                let _ = writeln!(writer, "{answer}");
            }
        }
    });
}

/// Runs one command on the main thread and waits for its answer.
fn run(command: String) -> String {
    let (reply, answer) = mpsc::channel();
    DispatchQueue::main().exec_async(move || {
        let _ = reply.send(execute(&command));
    });
    answer.recv().unwrap_or_else(|_| "error: no answer".into())
}

fn execute(command: &str) -> String {
    let (verb, argument) = command.split_once(' ').unwrap_or((command, ""));
    let event = match verb {
        "show" => UiEvent::Tray(TrayAction::ShowMainWindow),
        "quit" => UiEvent::Tray(TrayAction::Quit),
        "messages" => UiEvent::Toolbar(ToolbarAction::Messages),
        "navigate" => match Section::named(argument) {
            Some(section) => UiEvent::Navigate(section),
            None => return format!("error: unknown section {argument}"),
        },
        "snapshot" => {
            return snapshot(argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "dump" => return dump(argument == "main"),
        "log" => {
            let (level, message) = argument.split_once(' ').unwrap_or((argument, ""));
            return match level.parse::<log::Level>() {
                Ok(level) => {
                    log::log!(level, "{message}");
                    "ok".into()
                }
                Err(_) => "error: usage: log <level> <message>".into(),
            };
        }
        "key" => {
            return key(argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "replace-text" | "append-text" | "insert-text" => {
            return edit_text(verb, argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "compose" => {
            return compose(argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "marked" => return marked().unwrap_or_else(|error| format!("error: {error}")),
        "editor-text" => return editor_text().unwrap_or_else(|error| format!("error: {error}")),
        "editor-undo" => return editor_undo().unwrap_or_else(|error| format!("error: {error}")),
        "copied" => return copied().unwrap_or_else(|error| format!("error: {error}")),
        "editor-list" => {
            return editor_view(MainThreadMarker::new().expect("main thread"))
                .map(|view| {
                    view.downcast_ref::<super::text_editor::CodeTextView>()
                        .map_or_else(|| "none".into(), |view| view.suggestions())
                })
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "editor-folds" | "editor-lines" => {
            return editor_view(MainThreadMarker::new().expect("main thread"))
                .map(|view| {
                    view.downcast_ref::<super::text_editor::CodeTextView>()
                        .map_or_else(
                            || "none".into(),
                            |view| match verb {
                                "editor-folds" => view.folds(),
                                _ => view.lines(),
                            },
                        )
                })
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "select" => {
            return select(argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "click-window" | "move-window" => {
            return in_window(verb == "click-window", argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"));
        }
        "move" => {
            return points(argument, 2, "usage: move <x> <y>")
                .and_then(|at| mouse(&[(NSEventType::MouseMoved, at[0], at[1], 0)]))
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "editor-point" => {
            return editor_point(argument).unwrap_or_else(|error| format!("error: {error}"));
        }
        "appearance" => {
            use objc2_app_kit::{NSAppearance, NSAppearanceNameAqua, NSAppearanceNameDarkAqua};
            let appearance = match argument {
                "system" => None,
                "light" => NSAppearance::appearanceNamed(unsafe { NSAppearanceNameAqua }),
                "dark" => NSAppearance::appearanceNamed(unsafe { NSAppearanceNameDarkAqua }),
                _ => return "error: usage: appearance system|light|dark".into(),
            };
            NSApplication::sharedApplication(MainThreadMarker::new().expect("main thread"))
                .setAppearance(appearance.as_deref());
            return "ok".into();
        }
        "windows" => return windows(),
        "close-main" => {
            return close_main()
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "menu" => {
            return menu(argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "click" => {
            return click(argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "resize" => {
            return resize(argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "type" => {
            return type_text(argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "answer-file" => {
            return answer_file(argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "capture" => {
            return capture(argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "snapshot-dialog" => {
            return snapshot_dialog(argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "tray" => return tray_menu(),
        "tray-choose" => {
            return tray_choose(argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "tray-open" | "tray-close" => {
            return tray_track(verb == "tray-open")
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "double-click" => {
            return double_click(argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "drop" => {
            return drop_moved(argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "carry" => {
            return carry(argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "carried" => return super::tiles::carried().unwrap_or_else(|| "none".into()),
        "drag" => {
            return drag(argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "scroll" => {
            return scroll(argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "switch" | "choose" | "segment" => {
            return control(verb, argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "press" => {
            return press(argument)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"))
        }
        "snapshot-class" => {
            let (class, path) = argument.split_once(' ').unwrap_or((argument, ""));
            return snapshot_class(class, path)
                .map(|()| "ok".into())
                .unwrap_or_else(|error| format!("error: {error}"));
        }
        _ => return format!("error: unknown command {verb}"),
    };
    super::post(event);
    "ok".into()
}

/// Gives the main window's content `<width> <height>` points, as dragging its
/// edge would, within its minimum size.
fn resize(argument: &str) -> Result<(), String> {
    let (width, height) = argument
        .split_once(' ')
        .and_then(|(width, height)| Some((width.parse::<f64>().ok()?, height.parse::<f64>().ok()?)))
        .ok_or("usage: resize <width> <height>")?;
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let window = front_window(mtm).ok_or("no main window")?;
    window.setContentSize(objc2_foundation::NSSize::new(width, height));
    Ok(())
}

/// Uses the `n`th control of a kind in the window a user types into (an
/// open dialog, else the front window), counted in view order from 0: `switch <n>` flips a switch, `choose <n> <item>` picks a
/// pop-up's item, `segment <n> <segment>` picks a segmented control's
/// segment. Each sends its action as a click does.
fn control(verb: &str, argument: &str) -> Result<(), String> {
    let mut words = argument
        .split_whitespace()
        .map(|word| word.parse::<usize>());
    let index = words
        .next()
        .and_then(Result::ok)
        .ok_or("usage: switch <n> | choose <n> <item> | segment <n> <segment>")?;
    let choice = words.next().and_then(Result::ok);
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let window = key_window(mtm)?;
    let frame = window
        .contentView()
        .and_then(|content| unsafe { content.superview() })
        .ok_or("no frame view")?;
    let class = match verb {
        "switch" => objc2_app_kit::NSSwitch::class(),
        "choose" => objc2_app_kit::NSPopUpButton::class(),
        _ => objc2_app_kit::NSSegmentedControl::class(),
    };
    let mut found = Vec::new();
    collect(&frame, class, &mut found);
    let view = found
        .get(index)
        .ok_or_else(|| format!("no {verb} control {index}"))?;
    if let Some(switch) = view.downcast_ref::<objc2_app_kit::NSSwitch>() {
        unsafe { switch.performClick(None) };
    } else if let Some(popup) = view.downcast_ref::<objc2_app_kit::NSPopUpButton>() {
        popup.selectItemAtIndex(choice.ok_or("which item?")? as isize);
        send_action(popup);
    } else if let Some(segmented) = view.downcast_ref::<objc2_app_kit::NSSegmentedControl>() {
        segmented.setSelectedSegment(choice.ok_or("which segment?")? as isize);
        send_action(segmented);
    }
    Ok(())
}

/// Scrolls the `n`th scroll view in view order that has something to
/// scroll, to `fraction` of the way down: 0 is the top, 1 the end.
fn scroll(argument: &str) -> Result<(), String> {
    let usage = "usage: scroll <n> <fraction>";
    let (index, fraction) = argument.split_once(' ').ok_or(usage)?;
    let index: usize = index.parse().map_err(|_| usage)?;
    let fraction: f64 = fraction.parse().map_err(|_| usage)?;
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let window = front_window(mtm).ok_or("no main window")?;
    let frame = window
        .contentView()
        .and_then(|content| unsafe { content.superview() })
        .ok_or("no frame view")?;
    let mut found = Vec::new();
    collect(&frame, objc2_app_kit::NSScrollView::class(), &mut found);
    let scrolls: Vec<_> = found
        .iter()
        .filter_map(|view| view.downcast_ref::<objc2_app_kit::NSScrollView>())
        .filter_map(|scroll| {
            let document = scroll.documentView()?;
            let room = document.frame().size.height - scroll.contentView().bounds().size.height;
            (room > 0.0).then_some((scroll, room, document.isFlipped()))
        })
        .collect();
    let (scroll, room, flipped) = scrolls
        .get(index)
        .ok_or_else(|| format!("no scrollable view {index}"))?;
    let down = room * fraction.clamp(0.0, 1.0);
    let clip = scroll.contentView();
    // Only down: across, the view stays where it is, which is not at zero
    // where a ruler lies over the start of the clip view.
    clip.scrollToPoint(objc2_foundation::NSPoint::new(
        clip.bounds().origin.x,
        if *flipped { down } else { room - down },
    ));
    scroll.reflectScrolledClipView(&clip);
    Ok(())
}

fn send_action(control: &objc2_app_kit::NSControl) {
    if let Some(action) = control.action() {
        unsafe { control.sendAction_to(Some(action), control.target().as_deref()) };
    }
}

fn collect(
    view: &objc2_app_kit::NSView,
    class: &objc2::runtime::AnyClass,
    found: &mut Vec<objc2::rc::Retained<objc2_app_kit::NSView>>,
) {
    if view.isKindOfClass(class) {
        found.push(objc2::Message::retain(view));
    }
    for child in view.subviews().iter() {
        collect(&child, class, found);
    }
}

/// The window a user works in: the editor window while it is open,
/// otherwise the main window.
fn front_window(mtm: MainThreadMarker) -> Option<objc2::rc::Retained<objc2_app_kit::NSWindow>> {
    use objc2_app_kit::NSUserInterfaceItemIdentification;
    let windows = NSApplication::sharedApplication(mtm).windows();
    // An open popover takes the keyboard and the pointer while it shows.
    let popover = windows.iter().find(|window| {
        window.isVisible()
            && window
                .contentView()
                .is_some_and(|content| holds(&content, super::popover::IDENTIFIER))
    });
    if popover.is_some() {
        return popover;
    }
    let editor = windows.iter().find(|window| {
        window.isVisible()
            && window
                .identifier()
                .is_some_and(|identifier| identifier.to_string() == super::editor::IDENTIFIER)
    });
    editor.or_else(|| {
        windows
            .iter()
            .find(|window| window.isVisible() && window.contentViewController().is_some())
    })
}

/// Whether `view` or one under it has `identifier`.
fn holds(view: &objc2_app_kit::NSView, identifier: &str) -> bool {
    use objc2_app_kit::NSUserInterfaceItemIdentification;
    view.identifier()
        .is_some_and(|own| own.to_string() == identifier)
        || view
            .subviews()
            .iter()
            .any(|child| holds(&child, identifier))
}

fn innermost_sheet(
    mut window: objc2::rc::Retained<objc2_app_kit::NSWindow>,
) -> objc2::rc::Retained<objc2_app_kit::NSWindow> {
    while let Some(sheet) = window.attachedSheet() {
        window = sheet;
    }
    window
}

fn top_sheet(
    window: &objc2_app_kit::NSWindow,
) -> Option<objc2::rc::Retained<objc2_app_kit::NSWindow>> {
    let mut sheet = window.attachedSheet()?;
    while let Some(next) = sheet.attachedSheet() {
        sheet = next;
    }
    Some(sheet)
}

/// The window the user types into: the front window's topmost sheet when one
/// is open, else the front window.
fn key_window(
    mtm: MainThreadMarker,
) -> Result<objc2::rc::Retained<objc2_app_kit::NSWindow>, String> {
    let window = front_window(mtm).ok_or("no main window")?;
    Ok(innermost_sheet(window))
}

/// Types `text` into the `n`th editable text field, through its field
/// editor as the keyboard would: `type <n> <text>`.
fn type_text(argument: &str) -> Result<(), String> {
    let (index, text) = argument.split_once(' ').ok_or("usage: type <n> <text>")?;
    let index: usize = index.parse().map_err(|_| "usage: type <n> <text>")?;
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let window = key_window(mtm)?;
    let content = window.contentView().ok_or("no content")?;
    let mut fields = Vec::new();
    collect(&content, objc2_app_kit::NSTextField::class(), &mut fields);
    let field = fields
        .iter()
        .filter_map(|view| view.downcast_ref::<objc2_app_kit::NSTextField>())
        .filter(|field| field.isEditable())
        .nth(index)
        .ok_or_else(|| format!("no editable text field {index}"))?;
    window.makeFirstResponder(Some(field));
    let editor = field
        .currentEditor()
        .ok_or("the field did not start editing")?;
    unsafe {
        let _: () = objc2::msg_send![&*editor, insertText: &*NSString::from_str(text)];
    }
    Ok(())
}

/// Types `text` into the window's text editor as the keyboard would, in
/// place of its whole text or at its end.
fn edit_text(mode: &str, text: &str) -> Result<(), String> {
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let window = key_window(mtm)?;
    window.makeKeyAndOrderFront(None);
    let content = window.contentView().ok_or("no content")?;
    let mut views = Vec::new();
    collect(&content, objc2_app_kit::NSTextView::class(), &mut views);
    let view = views
        .iter()
        .find_map(|view| view.downcast_ref::<objc2_app_kit::NSTextView>())
        .ok_or("no text editor")?;
    window.makeFirstResponder(Some(view));
    let text = NSString::from_str(&text.replace("\\n", "\n"));
    unsafe {
        if mode == "append-text" {
            let _: () =
                objc2::msg_send![view, moveToEndOfDocument: None::<&objc2::runtime::AnyObject>];
        } else if mode == "replace-text" {
            let _: () = objc2::msg_send![view, selectAll: None::<&objc2::runtime::AnyObject>];
        }
        let _: () = objc2::msg_send![view, insertText: &*text];
    }
    Ok(())
}

/// The text view taking the keyboard in the window a user works in: a text
/// editor, or the field editor of the text field being edited.
fn typing_view(
    mtm: MainThreadMarker,
) -> Result<objc2::rc::Retained<objc2_app_kit::NSTextView>, String> {
    key_window(mtm)?
        .firstResponder()
        .and_then(|responder| responder.downcast::<objc2_app_kit::NSTextView>().ok())
        .ok_or_else(|| "nothing takes the keyboard".into())
}

/// The selection of the window's text editor and its text.
fn editor_text() -> Result<String, String> {
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let view = editor_view(mtm)?;
    let selected = view.selectedRange();
    Ok(format!(
        "selected {}+{} {:?}",
        selected.location,
        selected.length,
        view.string().to_string()
    ))
}

/// What a copy of the selection in the window's text view writes: the
/// types and the string. `NSTextView.h`: "To implement new mechanisms that
/// cause data to be written to the pasteboard you can call
/// writablePasteboardTypes and writeSelectionToPasteboard:types:". The
/// pasteboard is one made for this, so the general one keeps what it has.
fn copied() -> Result<String, String> {
    use objc2_app_kit::{NSPasteboard, NSPasteboardTypeString};
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let view = editor_view(mtm)?;
    let board = NSPasteboard::pasteboardWithUniqueName();
    let written = view.writeSelectionToPasteboard_types(&board, &view.writablePasteboardTypes());
    let types: Vec<String> = board
        .types()
        .map(|types| types.iter().map(|kind| kind.to_string()).collect())
        .unwrap_or_default();
    let text = board
        .stringForType(unsafe { NSPasteboardTypeString })
        .map(|text| text.to_string());
    let _: () = unsafe { objc2::msg_send![&board, releaseGlobally] };
    Ok(format!("written {written} types {types:?} text {text:?}"))
}

/// What the text editor's undo manager holds: the steps undo and redo
/// have (`NSUndoManager.h`, `undoCount` and `redoCount`, macOS 14.4), the
/// groups that are open, and whether typing still joins the last step.
fn editor_undo() -> Result<String, String> {
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let view = editor_view(mtm)?;
    let undo = view.undoManager().ok_or("no undo manager")?;
    let steps = if undo.respondsToSelector(objc2::sel!(undoCount)) {
        format!("undo {} redo {}", undo.undoCount(), undo.redoCount())
    } else {
        format!("undo {} redo {}", undo.canUndo(), undo.canRedo())
    };
    Ok(format!(
        "{steps} open {} joining {}",
        undo.groupingLevel(),
        view.isCoalescingUndo()
    ))
}

/// Selects `<location> <length>` of the window's text editor, in UTF-16
/// units.
fn select(argument: &str) -> Result<(), String> {
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let range = points(argument, 2, "usage: select <location> <length>")?;
    let view = editor_view(mtm)?;
    if let Some(window) = view.window() {
        window.makeKeyAndOrderFront(None);
        window.makeFirstResponder(Some(&view));
    }
    view.setSelectedRange(objc2_foundation::NSRange::new(
        range[0] as usize,
        range[1] as usize,
    ));
    Ok(())
}

fn editor_view(
    mtm: MainThreadMarker,
) -> Result<objc2::rc::Retained<objc2_app_kit::NSTextView>, String> {
    let content = key_window(mtm)?.contentView().ok_or("no content")?;
    let mut views = Vec::new();
    collect(&content, objc2_app_kit::NSTextView::class(), &mut views);
    views
        .into_iter()
        .find_map(|view| view.downcast::<objc2_app_kit::NSTextView>().ok())
        .ok_or_else(|| "no text editor".into())
}

/// The screen rectangle of a character (AppKit screen coordinates).
fn editor_point(argument: &str) -> Result<String, String> {
    use objc2_app_kit::NSTextInputClient;
    let mut arguments = argument.split_whitespace();
    let at: usize = arguments
        .next()
        .and_then(|at| at.parse().ok())
        .ok_or("usage: editor-point <offset> [window]")?;
    let local = arguments.next() == Some("window");
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let view = editor_view(mtm)?;
    let mut rect = unsafe {
        view.firstRectForCharacterRange_actualRange(
            objc2_foundation::NSRange::new(at, 1),
            std::ptr::null_mut(),
        )
    };
    if local {
        let window = view.window().ok_or("the editor has no window")?;
        rect = window.convertRectFromScreen(rect);
        rect.origin.y = window.frame().size.height - rect.max().y;
    }
    Ok(format!(
        "{} {} {} {}",
        rect.origin.x, rect.origin.y, rect.size.width, rect.size.height
    ))
}

/// The app's visible windows: each one's number, class, title and frame,
/// from the screen's bottom left.
fn windows() -> String {
    let Some(mtm) = MainThreadMarker::new() else {
        return "error: not on the main thread".into();
    };
    NSApplication::sharedApplication(mtm)
        .windows()
        .iter()
        .filter(|window| window.isVisible())
        .map(|window| {
            let frame = window.frame();
            format!(
                "{} {} {:?} {},{} {}x{}",
                window.windowNumber(),
                window.class().name().to_string_lossy(),
                window.title().to_string(),
                frame.origin.x,
                frame.origin.y,
                frame.size.width,
                frame.size.height
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Composes `text` as an input method does, as marked text at the caret
/// that is not yet committed.
fn compose(text: &str) -> Result<(), String> {
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let view = typing_view(mtm)?;
    let marked = NSString::from_str(text);
    let length = marked.length();
    unsafe {
        let _: () = objc2::msg_send![
            &*view,
            setMarkedText: &*marked,
            selectedRange: objc2_foundation::NSRange::new(length, 0),
            replacementRange: objc2_foundation::NSRange::new(objc2_foundation::NSNotFound as usize, 0),
        ];
    }
    Ok(())
}

/// Whether the text view taking the keyboard still composes, and its text.
fn marked() -> Result<String, String> {
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let view = typing_view(mtm)?;
    let composing: bool = unsafe { objc2::msg_send![&*view, hasMarkedText] };
    let range: objc2_foundation::NSRange = unsafe { objc2::msg_send![&*view, markedRange] };
    let selected = view.selectedRange();
    Ok(format!(
        "marked {composing} {}+{} selected {}+{} {:?}",
        range.location,
        range.length,
        selected.location,
        selected.length,
        view.string().to_string()
    ))
}

/// Closes the main window as its close button does.
fn close_main() -> Result<(), String> {
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let window = NSApplication::sharedApplication(mtm)
        .windows()
        .iter()
        .find(|window| window.isVisible() && window.contentViewController().is_some())
        .ok_or("no main window")?;
    window.performClose(None);
    Ok(())
}

/// Sends a File menu item's action to the first responder, as the menu does.
fn menu(item: &str) -> Result<(), String> {
    let action = match item {
        "save" => objc2::sel!(saveDocument:),
        "revert" => objc2::sel!(revertDocumentToSaved:),
        "close" => objc2::sel!(performClose:),
        _ => return Err(format!("unknown menu item {item}")),
    };
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let sent =
        unsafe { NSApplication::sharedApplication(mtm).sendAction_to_from(action, None, None) };
    if sent {
        Ok(())
    } else {
        Err(format!("nothing took {item}"))
    }
}

/// Answers the open panel with `path`, as if the user picked it there.
fn answer_file(path: &str) -> Result<(), String> {
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    for window in NSApplication::sharedApplication(mtm).windows().iter() {
        if let Some(panel) = window.downcast_ref::<objc2_app_kit::NSOpenPanel>() {
            if panel.isVisible() {
                unsafe { panel.cancel(None) };
            }
        }
    }
    super::post(UiEvent::FileChosen {
        purpose: super::panels::asked(),
        path: Some(PathBuf::from(path)),
    });
    Ok(())
}

/// Writes the main window as the window server composites it, materials
/// and all, as a PNG at `path`.
fn capture(argument: &str) -> Result<(), String> {
    // Deprecated for ScreenCaptureKit, which needs the screen recording
    // permission; a window of this process needs none.
    #[allow(deprecated)]
    use objc2_core_graphics::{CGWindowImageOption, CGWindowListCreateImage, CGWindowListOption};
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    // `capture help <path>` writes the hover help that shows.
    let numbered = argument.strip_prefix("window ").and_then(|rest| {
        let (number, path) = rest.split_once(' ')?;
        let number: isize = number.parse().ok()?;
        let window = NSApplication::sharedApplication(mtm)
            .windows()
            .iter()
            .find(|window| window.windowNumber() == number)?;
        Some((window, path))
    });
    let (window, path) = if let Some(numbered) = numbered {
        numbered
    } else if let Some(path) = argument.strip_prefix("completion ") {
        let view = editor_view(mtm)?;
        let window = view
            .downcast_ref::<super::text_editor::CodeTextView>()
            .and_then(|view| view.completion_window())
            .ok_or("no completion list shows")?;
        (window, path)
    } else if let Some(path) = argument.strip_prefix("help ") {
        (
            super::hover_help::shown_window().ok_or("no hover help shows")?,
            path,
        )
    } else {
        (front_window(mtm).ok_or("no main window")?, argument)
    };
    #[allow(deprecated)]
    let image = CGWindowListCreateImage(
        // `CGRectNull`: the window's own bounds.
        objc2_foundation::NSRect::new(
            NSPoint::new(f64::INFINITY, f64::INFINITY),
            objc2_foundation::NSSize::new(0.0, 0.0),
        ),
        CGWindowListOption::OptionIncludingWindow,
        window.windowNumber() as u32,
        CGWindowImageOption::BoundsIgnoreFraming | CGWindowImageOption::BestResolution,
    );
    // The window server gives no image of a menu's window: its views draw
    // themselves instead, without the material behind them.
    let Some(image) = image else {
        let frame = window
            .contentView()
            .map(|content| unsafe { content.superview() }.unwrap_or(content))
            .ok_or("the window has no views")?;
        return write_png(&frame, path);
    };
    let rep = objc2_app_kit::NSBitmapImageRep::initWithCGImage(
        objc2_app_kit::NSBitmapImageRep::alloc(),
        &image,
    );
    let data = unsafe {
        rep.representationUsingType_properties(NSBitmapImageFileType::PNG, &NSDictionary::new())
    }
    .ok_or("PNG encoding failed")?;
    if data.writeToFile_atomically(&NSString::from_str(path), true) {
        Ok(())
    } else {
        Err(format!("cannot write {path}"))
    }
}

/// Writes the main window's topmost open dialog or alert sheet as a PNG at `path`.
fn snapshot_dialog(path: &str) -> Result<(), String> {
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let window = front_window(mtm).ok_or("no main window")?;
    let sheet = top_sheet(&window).ok_or("no dialog")?;
    let frame = sheet
        .contentView()
        .and_then(|content| unsafe { content.superview() })
        .ok_or("no frame view")?;
    write_png(&frame, path)
}

/// Clicks the first button titled `title`, or with that tooltip, in the
/// main window, or in its dialog while one is open.
fn press(title: &str) -> Result<(), String> {
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    // The window a user works in first, then the main window and its dialog.
    let main = NSApplication::sharedApplication(mtm)
        .windows()
        .iter()
        .find(|window| window.isVisible() && window.contentViewController().is_some());
    let windows = [
        Some(key_window(mtm)?),
        main.as_deref().and_then(top_sheet),
        main,
    ];
    let button = windows
        .iter()
        .flatten()
        .filter_map(|window| {
            window
                .contentView()
                .and_then(|content| unsafe { content.superview() })
        })
        .find_map(|frame| find_button(&frame, title))
        .ok_or_else(|| format!("no button titled {title}"))?;
    unsafe { button.performClick(None) };
    Ok(())
}

fn find_button(
    view: &objc2_app_kit::NSView,
    title: &str,
) -> Option<objc2::rc::Retained<objc2_app_kit::NSButton>> {
    if let Some(button) = view.downcast_ref::<objc2_app_kit::NSButton>() {
        // A symbol-only button goes by its hover help.
        let help = super::hover_help::of(button);
        if button.title().to_string() == title || help.as_deref() == Some(title) {
            return Some(objc2::Message::retain(button));
        }
    }
    view.subviews()
        .iter()
        .find_map(|child| find_button(&child, title))
}

/// Queues a key press for the front window, which arrives as a typed key
/// does: a key's name with the modifiers held before it, as in
/// `shift-opt-cmd-left`.
fn key(name: &str) -> Result<(), String> {
    let unknown = || format!("unknown key {name}");
    let (held, base) = name.rsplit_once('-').unwrap_or(("", name));
    let mut modifiers = NSEventModifierFlags::empty();
    for modifier in held.split('-').filter(|modifier| !modifier.is_empty()) {
        modifiers |= match modifier {
            "shift" => NSEventModifierFlags::Shift,
            "ctrl" => NSEventModifierFlags::Control,
            "opt" => NSEventModifierFlags::Option,
            "cmd" => NSEventModifierFlags::Command,
            _ => return Err(unknown()),
        };
    }
    let shift = modifiers.contains(NSEventModifierFlags::Shift);
    let plain = NSEventModifierFlags::empty();
    let function = NSEventModifierFlags::Function;
    let arrow = NSEventModifierFlags::NumericPad | function;
    // The key codes are HIToolbox's (`Events.h`, `kVK_Escape` and its
    // neighbours). A key without a character types AppKit's: the function
    // keys of `NSEvent.h` (`NSUpArrowFunctionKey`, `NSDeleteFunctionKey`,
    // `NSF5FunctionKey`) and `NSBackTabCharacter` and `NSDeleteCharacter`
    // of `NSText.h`.
    let (characters, code, kind) = match base {
        "escape" => ("\u{1b}", 0x35, plain),
        "return" => ("\r", 0x24, plain),
        "space" => (" ", 0x31, plain),
        "tab" if shift => ("\u{19}", 0x30, plain),
        "tab" => ("\t", 0x30, plain),
        "backspace" => ("\u{7f}", 0x33, plain),
        "delete" => ("\u{f728}", 0x75, function),
        "f5" => ("\u{f708}", 0x60, function),
        // The arrow keys are function keys of the numeric pad.
        "up" => ("\u{f700}", 0x7E, arrow),
        "down" => ("\u{f701}", 0x7D, arrow),
        "left" => ("\u{f702}", 0x7B, arrow),
        "right" => ("\u{f703}", 0x7C, arrow),
        "a" => ("a", 0x00, plain),
        "x" => ("x", 0x07, plain),
        "v" => ("v", 0x09, plain),
        "s" => ("s", 0x01, plain),
        "f" => ("f", 0x03, plain),
        "g" => ("g", 0x05, plain),
        "z" => ("z", 0x06, plain),
        "q" => ("q", 0x0C, plain),
        "/" => ("/", 0x2C, plain),
        _ => return Err(unknown()),
    };
    let modifiers = modifiers | kind;
    // Shift types a letter's capital.
    let characters = if shift {
        characters.to_uppercase()
    } else {
        characters.to_owned()
    };
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let app = NSApplication::sharedApplication(mtm);
    // A menu that tracks takes the keys itself, whatever window is in
    // front and with none open.
    let window = if menu_tracks() {
        0
    } else {
        let front = front_window(mtm).ok_or("no main window")?;
        front.makeKeyAndOrderFront(None);
        key_window(mtm)?.windowNumber()
    };
    let characters = NSString::from_str(&characters);
    let event = NSEvent::keyEventWithType_location_modifierFlags_timestamp_windowNumber_context_characters_charactersIgnoringModifiers_isARepeat_keyCode(
        NSEventType::KeyDown,
        NSPoint::new(0.0, 0.0),
        modifiers,
        0.0,
        window,
        None,
        &characters,
        &characters,
        false,
        code,
    )
    .ok_or("cannot make the key event")?;
    app.postEvent_atStart(&event, false);
    Ok(())
}

/// Whether a menu tracks now: the run loop is in its tracking mode, in
/// which this command runs then.
fn menu_tracks() -> bool {
    objc2_foundation::NSRunLoop::mainRunLoop()
        .currentMode()
        .is_some_and(|mode| mode.to_string() == "NSEventTrackingRunLoopMode")
}

/// Queues a mouse click for the main window at `x y`, in points from the
/// window's top left, which arrives as a click of the mouse does.
/// Points from the window's top left, as numbers in `argument`.
fn points(argument: &str, count: usize, usage: &str) -> Result<Vec<f64>, String> {
    let numbers: Vec<f64> = argument
        .split_whitespace()
        .map(|word| word.parse::<f64>())
        .collect::<Result<_, _>>()
        .map_err(|_| usage.to_string())?;
    if numbers.len() == count {
        Ok(numbers)
    } else {
        Err(usage.into())
    }
}

/// Posts mouse events at points from the front window's top left.
fn mouse(events: &[(NSEventType, f64, f64, isize)]) -> Result<(), String> {
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let window = front_window(mtm).ok_or("no main window")?;
    mouse_in(&window, events)
}

fn mouse_in(
    window: &objc2_app_kit::NSWindow,
    events: &[(NSEventType, f64, f64, isize)],
) -> Result<(), String> {
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let app = NSApplication::sharedApplication(mtm);
    // Times as AppKit's own events carry them, a little apart.
    let start = objc2_foundation::NSProcessInfo::processInfo().systemUptime();
    for (index, &event) in events.iter().enumerate() {
        let event = mouse_event(window, event, start + index as f64 * 0.016)?;
        app.postEvent_atStart(&event, false);
    }
    Ok(())
}

/// A mouse event at a point from a window's top left.
fn mouse_event(
    window: &objc2_app_kit::NSWindow,
    (kind, x, y, clicks): (NSEventType, f64, f64, isize),
    time: f64,
) -> Result<objc2::rc::Retained<NSEvent>, String> {
    // Window coordinates start at the bottom left.
    let at = NSPoint::new(x, window.frame().size.height - y);
    NSEvent::mouseEventWithType_location_modifierFlags_timestamp_windowNumber_context_eventNumber_clickCount_pressure(
        kind,
        at,
        NSEventModifierFlags::empty(),
        time,
        window.windowNumber(),
        None,
        0,
        clicks,
        1.0,
    )
    .ok_or_else(|| "cannot make the mouse event".into())
}

fn click(argument: &str) -> Result<(), String> {
    let at = points(argument, 2, "usage: click <x> <y>")?;
    mouse(&[
        (NSEventType::LeftMouseDown, at[0], at[1], 1),
        (NSEventType::LeftMouseUp, at[0], at[1], 1),
    ])
}

/// One step of a drag in the front window, as a posted event: `down` presses
/// the button at a point, `to` drags the pointer on to another and `up` lets
/// go there. For a selection in text, whose view tracks the pointer between
/// the press and the release; over a table the press would start AppKit's
/// drag session under the real pointer.
fn drag(argument: &str) -> Result<(), String> {
    let usage = "usage: drag down|to|up <x> <y>";
    let (step, at) = argument.split_once(' ').ok_or(usage)?;
    let at = points(at, 2, usage)?;
    let kind = match step {
        "down" => NSEventType::LeftMouseDown,
        "to" => NSEventType::LeftMouseDragged,
        "up" => NSEventType::LeftMouseUp,
        _ => return Err(usage.into()),
    };
    mouse(&[(kind, at[0], at[1], 1)])
}

/// A click at a point of a listed window, or the pointer moved there.
fn in_window(click: bool, argument: &str) -> Result<(), String> {
    let at = points(
        argument,
        3,
        "usage: click-window|move-window <number> <x> <y>",
    )?;
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let window = NSApplication::sharedApplication(mtm)
        .windows()
        .iter()
        .find(|window| window.windowNumber() == at[0] as isize)
        .ok_or("no such window")?;
    if click {
        mouse_in(
            &window,
            &[
                (NSEventType::LeftMouseDown, at[1], at[2], 1),
                (NSEventType::LeftMouseUp, at[1], at[2], 1),
            ],
        )
    } else {
        mouse_in(&window, &[(NSEventType::MouseMoved, at[1], at[2], 0)])
    }
}

fn double_click(argument: &str) -> Result<(), String> {
    let at = points(argument, 2, "usage: double-click <x> <y>")?;
    mouse(&[
        (NSEventType::LeftMouseDown, at[0], at[1], 1),
        (NSEventType::LeftMouseUp, at[0], at[1], 1),
        (NSEventType::LeftMouseDown, at[0], at[1], 2),
        (NSEventType::LeftMouseUp, at[0], at[1], 2),
    ])
}

/// Reads the tray, which the backend holds.
fn with_tray<R>(read: impl FnOnce(&super::tray::Tray) -> R) -> Result<R, String> {
    let mut answer = Err("no tray".to_string());
    super::with_ui(|ui| {
        if let Some(tray) = ui.backend().tray.as_ref() {
            answer = Ok(read(tray));
        }
    });
    answer
}

/// The tray's icon (`connected` or `disconnected`), the run loop's mode, which
/// tells whether a menu tracks now, then the tray's menu as it is, one item per
/// line: a check, the title, a row's latency in brackets, `disabled` and
/// `lit`. A group whose submenu has rows is marked `rows` and lists them;
/// one without rows lists what its rows would show.
fn tray_menu() -> String {
    let Some(mtm) = MainThreadMarker::new() else {
        return "error: not on the main thread".into();
    };
    let described = with_tray(|tray| (tray.connected(), tray.describe(mtm)));
    match described {
        Ok((connected, menu)) => {
            let mode = objc2_foundation::NSRunLoop::mainRunLoop()
                .currentMode()
                .map(|mode| mode.to_string())
                .unwrap_or_default();
            let mut lines = vec![
                format!(
                    "icon {}",
                    if connected {
                        "connected"
                    } else {
                        "disconnected"
                    }
                ),
                format!("mode {mode}"),
            ];
            lines.extend(menu);
            lines.join("\\n")
        }
        Err(error) => format!("error: {error}"),
    }
}

/// Does what choosing the first enabled tray item titled `title` does, as
/// the interface described the menu; the menu itself is driven with
/// `tray-open`, `key`, `move-window` and `click-window`.
fn tray_choose(title: &str) -> Result<(), String> {
    let action = with_tray(|tray| tray.choice(title))?
        .ok_or_else(|| format!("no enabled tray item {title}"))?;
    super::post(UiEvent::Tray(action));
    Ok(())
}

/// Opens the tray's menu as a click on its icon does, or closes it. The
/// click runs from a timer, so the menu's tracking starts outside this
/// command and later commands still run while it is open.
fn tray_track(open: bool) -> Result<(), String> {
    use objc2_foundation::NSObjectNSDelayedPerforming;
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let item = with_tray(|tray| objc2::Message::retain(tray.status_item()))?;
    if open {
        let button = item.button(mtm).ok_or("no tray button")?;
        unsafe {
            button.performSelector_withObject_afterDelay(objc2::sel!(performClick:), None, 0.0)
        };
    } else {
        item.menu(mtm).ok_or("no tray menu")?.cancelTracking();
    }
    Ok(())
}

/// The tables whose rows move and the grids whose tiles move, in view
/// order.
fn movable(
    view: &objc2_app_kit::NSView,
    found: &mut Vec<objc2::rc::Retained<objc2_app_kit::NSView>>,
) {
    let table = view.downcast_ref::<objc2_app_kit::NSTableView>();
    let grid = view.downcast_ref::<objc2_app_kit::NSCollectionView>();
    if table.is_some_and(super::table::rows_move) || grid.is_some_and(super::tiles::tiles_move) {
        found.push(objc2::Message::retain(view));
    }
    for child in view.subviews().iter() {
        movable(&child, found);
    }
}

/// Drops the `from`th row or tile of the `n`th table or grid that lets them
/// move before its `to`th, as a drag that ends there does: a table's drag is
/// AppKit's session, which follows the real pointer, so a posted one cannot
/// drop.
fn drop_moved(argument: &str) -> Result<(), String> {
    let at = points(argument, 3, "usage: drop <n> <from> <to>")?;
    let (from, to) = (at[1] as usize, at[2] as usize);
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let window = front_window(mtm).ok_or("no main window")?;
    let frame = window
        .contentView()
        .and_then(|content| unsafe { content.superview() })
        .ok_or("no frame view")?;
    let mut found = Vec::new();
    movable(&frame, &mut found);
    let view = found
        .get(at[0] as usize)
        .ok_or("no such table or grid whose rows or tiles move")?;
    match view.downcast_ref::<objc2_app_kit::NSCollectionView>() {
        Some(grid) => super::tiles::drop_tile(grid, from, to),
        None => {
            let table = view.downcast_ref::<objc2_app_kit::NSTableView>();
            super::table::drop_rows(table.ok_or("not a table")?, from, to)
        }
    }
}

thread_local! {
    /// The tile `carry down` pressed, until `carry up` lets go of it.
    static PRESSED: std::cell::RefCell<Option<objc2::rc::Retained<objc2_app_kit::NSView>>> =
        const { std::cell::RefCell::new(None) };
}

/// Carries a tile as a pointer does: `down` presses the tile at a point of
/// the window, `to` drags the pointer on to another and `up` lets go there.
/// A tile takes no first mouse, so a press posted to a window that is not
/// key would only ask for the window: the press, and the drag up to where
/// the tile is carried, go to the tile itself. From there on the events are
/// posted, for the carry's monitor to take. Only a tile is pressed this
/// way: a table's drag is AppKit's session, which a posted press would
/// start under the real pointer.
fn carry(argument: &str) -> Result<(), String> {
    let usage = "usage: carry down|to|up <x> <y>";
    let (step, at) = argument.split_once(' ').ok_or(usage)?;
    let at = points(at, 2, usage)?;
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let window = front_window(mtm).ok_or("no main window")?;
    let now = objc2_foundation::NSProcessInfo::processInfo().systemUptime();
    let event = |kind| mouse_event(&window, (kind, at[0], at[1], 1), now);
    match step {
        "down" => {
            let frame = window
                .contentView()
                .and_then(|content| unsafe { content.superview() })
                .ok_or("no frame view")?;
            // The frame view has no superview: its points are the window's.
            let hit = frame.hitTest(NSPoint::new(at[0], window.frame().size.height - at[1]));
            let tile = hit
                .filter(|view| super::tiles::is_tile(view))
                .ok_or("no tile there")?;
            let down = event(NSEventType::LeftMouseDown)?;
            tile.mouseDown(&down);
            PRESSED.with(|pressed| pressed.replace(Some(tile)));
        }
        "to" | "up" => {
            let up = step == "up";
            let event = event(if up {
                NSEventType::LeftMouseUp
            } else {
                NSEventType::LeftMouseDragged
            })?;
            let pressed = if up {
                PRESSED.with(|pressed| pressed.take())
            } else {
                PRESSED.with(|pressed| pressed.borrow().clone())
            };
            if super::tiles::carried().is_some() {
                NSApplication::sharedApplication(mtm).postEvent_atStart(&event, false);
            } else {
                let pressed = pressed.ok_or("no tile is pressed")?;
                if up {
                    pressed.mouseUp(&event);
                } else {
                    pressed.mouseDragged(&event);
                }
            }
        }
        _ => return Err(usage.into()),
    }
    Ok(())
}

/// A window's view tree with each view's class and frame, one view per
/// line, indented by depth: the main window's, or the open dialog's, else
/// that of the window a user works in.
fn dump(main: bool) -> String {
    let Some(mtm) = MainThreadMarker::new() else {
        return "error: not on the main thread".into();
    };
    let window = if main {
        NSApplication::sharedApplication(mtm)
            .windows()
            .iter()
            .find(|window| window.isVisible() && window.contentViewController().is_some())
    } else {
        front_window(mtm).map(innermost_sheet)
    };
    let Some(window) = window else {
        return "error: no main window".into();
    };
    let mut lines = Vec::new();
    // Which window takes the keyboard, by its title, or `-` when none does.
    let key = NSApplication::sharedApplication(mtm)
        .keyWindow()
        .map(|key| {
            format!(
                "{} \"{}\"",
                key.class().name().to_string_lossy(),
                key.title()
            )
        })
        .unwrap_or_else(|| "-".into());
    let dock = if NSApplication::sharedApplication(mtm).activationPolicy()
        == objc2_app_kit::NSApplicationActivationPolicy::Regular
    {
        "dock"
    } else {
        "no-dock"
    };
    lines.push(format!("key {key} {dock}"));
    // From the frame view: a full-height sidebar lives beside the content view.
    if let Some(frame) = window
        .contentView()
        .and_then(|content| unsafe { content.superview() })
    {
        walk(&frame, 0, &mut lines);
    }
    lines.join("\\n")
}

fn walk(view: &objc2_app_kit::NSView, depth: usize, lines: &mut Vec<String>) {
    let frame = view.frame();
    let class = view.class().name().to_string_lossy().into_owned();
    // What a control shows and whether it takes input.
    let mut state = String::new();
    if let Some(control) = view.downcast_ref::<objc2_app_kit::NSControl>() {
        if let Some(switch) = view.downcast_ref::<objc2_app_kit::NSSwitch>() {
            let on = switch.state() == objc2_app_kit::NSControlStateValueOn;
            state.push_str(if on { " on" } else { " off" });
        } else if let Some(button) = view.downcast_ref::<objc2_app_kit::NSButton>() {
            state.push_str(&format!(" \"{}\"", button.title()));
        } else if let Some(field) = view.downcast_ref::<objc2_app_kit::NSTextField>() {
            state.push_str(&format!(" \"{}\"", field.stringValue()));
            // A text it cuts: the frame its expansion tooltip would show the
            // whole of it in, which the cell leaves empty while all of it
            // shows ("expansionFrameWithFrame:inView:").
            let whole = field
                .cell()
                .filter(|_| field.allowsExpansionToolTips())
                .map(|cell| {
                    cell.expansionFrameWithFrame_inView(field.bounds(), field)
                        .size
                })
                .filter(|whole| whole.width > 0.0 && whole.height > 0.0);
            if let Some(whole) = whole {
                state.push_str(&format!(" cut {:.0}x{:.0}", whole.width, whole.height));
            }
        }
        if !control.isEnabled() {
            state.push_str(" disabled");
        }
    }
    if let Some(help) = super::hover_help::of(view) {
        state.push_str(&format!(" help \"{help}\""));
    }
    // How much text a text view holds and what of it is selected.
    if let Some(text) = view.downcast_ref::<objc2_app_kit::NSTextView>() {
        let selected = text.selectedRange();
        state.push_str(&format!(
            " text {} selected {}+{}",
            text.string().length(),
            selected.location,
            selected.length
        ));
    }
    // Where a clip view is scrolled to, when not at its bounds' zero.
    if let Some(clip) = view.downcast_ref::<objc2_app_kit::NSClipView>() {
        let origin = clip.bounds().origin;
        if origin != NSPoint::ZERO {
            state.push_str(&format!(" scrolled {:.1},{:.1}", origin.x, origin.y));
        }
    }
    lines.push(format!(
        "{}{class} {:.0},{:.0} {:.0}x{:.0}{state}",
        "  ".repeat(depth),
        frame.origin.x,
        frame.origin.y,
        frame.size.width,
        frame.size.height
    ));
    if depth < 24 {
        for child in view.subviews().iter() {
            walk(&child, depth + 1, lines);
        }
    }
}

/// Writes the first view of `class` in the main window as a PNG at `path`:
/// for views a window snapshot cannot render, such as those behind a
/// vibrant material.
fn snapshot_class(class: &str, path: &str) -> Result<(), String> {
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let window = front_window(mtm).ok_or("no main window")?;
    let frame = window
        .contentView()
        .and_then(|content| unsafe { content.superview() })
        .ok_or("no frame view")?;
    let view = find_class(&frame, class).ok_or_else(|| format!("no {class} view"))?;
    write_png(&view, path)
}

fn find_class(
    view: &objc2_app_kit::NSView,
    class: &str,
) -> Option<objc2::rc::Retained<objc2_app_kit::NSView>> {
    if view.class().name().to_string_lossy() == class {
        return Some(objc2::Message::retain(view));
    }
    view.subviews()
        .iter()
        .find_map(|child| find_class(&child, class))
}

fn write_png(view: &objc2_app_kit::NSView, path: &str) -> Result<(), String> {
    let bounds = view.bounds();
    let image = view
        .bitmapImageRepForCachingDisplayInRect(bounds)
        .ok_or("no bitmap")?;
    view.cacheDisplayInRect_toBitmapImageRep(bounds, &image);
    let data = unsafe {
        image.representationUsingType_properties(NSBitmapImageFileType::PNG, &NSDictionary::new())
    }
    .ok_or("PNG encoding failed")?;
    if data.writeToFile_atomically(&NSString::from_str(path), true) {
        Ok(())
    } else {
        Err(format!("cannot write {path}"))
    }
}

/// Writes the main window, title bar included, as a PNG at `path`.
fn snapshot(path: &str) -> Result<(), String> {
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let window = front_window(mtm).ok_or("no main window")?;
    // The content view's superview is the window's frame view, which draws the toolbar too.
    let frame = window
        .contentView()
        .and_then(|content| unsafe { content.superview() })
        .ok_or("no frame view")?;
    let bounds = frame.bounds();
    let image = frame
        .bitmapImageRepForCachingDisplayInRect(bounds)
        .ok_or("no bitmap")?;
    frame.cacheDisplayInRect_toBitmapImageRep(bounds, &image);
    let data = unsafe {
        image.representationUsingType_properties(NSBitmapImageFileType::PNG, &NSDictionary::new())
    }
    .ok_or("PNG encoding failed")?;
    if data.writeToFile_atomically(&NSString::from_str(path), true) {
        Ok(())
    } else {
        Err(format!("cannot write {path}"))
    }
}
