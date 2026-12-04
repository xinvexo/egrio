//! Returning an unused Wayland activation token to the compositor.
//!
//! Ubuntu's AppIndicator extension passes the app's desktop file when it asks
//! GNOME Shell for an activation token on every tray menu click, which starts
//! a `MetaStartupSequence` and turns the pointer busy for 15 seconds unless
//! the token is consumed. Actions that present a window pass the token to
//! `gtk_window_set_startup_id`; actions that do not present a window hand it
//! back here via GTK's `gtk_shell1.set_startup_id` request (`gtk-shell.xml`,
//! request opcode 1, version 1), which Mutter handles in
//! `meta-wayland-gtk-shell.c` by completing the matching startup sequence.
//!
//! References:
//! - Wayland wire protocol and `wayland.xml` (`wl_display`, `wl_registry`,
//!   `wl_callback`);
//! - GTK 4 `gdk/wayland/protocol/gtk-shell.xml` (`gtk_shell1.set_startup_id`);
//! - Mutter `src/wayland/meta-wayland-gtk-shell.c` (`gtk_shell_set_startup_id`).

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

const WL_DISPLAY_ID: u32 = 1;
const WL_REGISTRY_ID: u32 = 2;
const SYNC_GLOBALS_ID: u32 = 3;
const GTK_SHELL_ID: u32 = 4;
const SYNC_DONE_ID: u32 = 5;

const WL_DISPLAY_SYNC: u16 = 0;
const WL_DISPLAY_GET_REGISTRY: u16 = 1;
const WL_DISPLAY_ERROR: u16 = 0;
const WL_REGISTRY_BIND: u16 = 0;
const WL_REGISTRY_GLOBAL: u16 = 0;
const WL_CALLBACK_DONE: u16 = 0;
const GTK_SHELL_SET_STARTUP_ID: u16 = 1;

const GTK_SHELL_INTERFACE: &str = "gtk_shell1";
const IO_TIMEOUT: Duration = Duration::from_millis(500);

/// Hands an unused Wayland startup token back to the compositor on a worker
/// thread so the GTK main loop never blocks on socket I/O.
pub fn complete_on_wayland(token: String) {
    let Some(path) = wayland_socket_path() else {
        return;
    };
    egrio_desktop::async_runtime::spawn_blocking(move || {
        let _ = complete_at(&path, &token);
    });
}

fn wayland_socket_path() -> Option<PathBuf> {
    let display = std::env::var_os("WAYLAND_DISPLAY")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| OsString::from("wayland-0"));
    let path = PathBuf::from(&display);
    if path.is_absolute() {
        return Some(path);
    }
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").filter(|value| !value.is_empty())?;
    Some(PathBuf::from(runtime_dir).join(path))
}

fn complete_at(socket_path: &Path, token: &str) -> io::Result<()> {
    if token.is_empty() || token.as_bytes().contains(&0) {
        return Ok(());
    }
    let mut stream = UnixStream::connect(socket_path)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;

    // Discover globals on a short-lived connection so GTK's own wl_display
    // queue is never dispatched re-entrantly.
    let mut out = Vec::with_capacity(24);
    encode_message(&mut out, WL_DISPLAY_ID, WL_DISPLAY_GET_REGISTRY, |body| {
        body.extend_from_slice(&WL_REGISTRY_ID.to_ne_bytes());
    })?;
    encode_message(&mut out, WL_DISPLAY_ID, WL_DISPLAY_SYNC, |body| {
        body.extend_from_slice(&SYNC_GLOBALS_ID.to_ne_bytes());
    })?;
    stream.write_all(&out)?;

    let mut gtk_shell_name = None;
    let mut payload = Vec::new();
    loop {
        let (object_id, opcode) = read_message(&mut stream, &mut payload)?;
        if object_id == WL_DISPLAY_ID && opcode == WL_DISPLAY_ERROR {
            return Ok(());
        }
        if object_id == WL_REGISTRY_ID && opcode == WL_REGISTRY_GLOBAL {
            if let Some((name, interface)) = parse_registry_global(&payload) {
                if interface == GTK_SHELL_INTERFACE {
                    gtk_shell_name = Some(name);
                }
            }
        } else if object_id == SYNC_GLOBALS_ID && opcode == WL_CALLBACK_DONE {
            break;
        }
    }

    let Some(name) = gtk_shell_name else {
        return Ok(());
    };

    out.clear();
    encode_message(&mut out, WL_REGISTRY_ID, WL_REGISTRY_BIND, |body| {
        body.extend_from_slice(&name.to_ne_bytes());
        encode_string(body, GTK_SHELL_INTERFACE);
        body.extend_from_slice(&1u32.to_ne_bytes());
        body.extend_from_slice(&GTK_SHELL_ID.to_ne_bytes());
    })?;
    encode_message(&mut out, GTK_SHELL_ID, GTK_SHELL_SET_STARTUP_ID, |body| {
        encode_string(body, token);
    })?;
    encode_message(&mut out, WL_DISPLAY_ID, WL_DISPLAY_SYNC, |body| {
        body.extend_from_slice(&SYNC_DONE_ID.to_ne_bytes());
    })?;
    stream.write_all(&out)?;

    loop {
        let (object_id, opcode) = read_message(&mut stream, &mut payload)?;
        if (object_id == WL_DISPLAY_ID && opcode == WL_DISPLAY_ERROR)
            || (object_id == SYNC_DONE_ID && opcode == WL_CALLBACK_DONE)
        {
            return Ok(());
        }
    }
}

fn encode_message(
    out: &mut Vec<u8>,
    object_id: u32,
    opcode: u16,
    write_body: impl FnOnce(&mut Vec<u8>),
) -> io::Result<()> {
    let start = out.len();
    out.extend_from_slice(&object_id.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    write_body(out);
    let size = out.len() - start;
    if size > usize::from(u16::MAX) || size % 4 != 0 {
        out.truncate(start);
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Wayland message length",
        ));
    }
    let word1 = ((size as u32) << 16) | u32::from(opcode);
    out[start + 4..start + 8].copy_from_slice(&word1.to_ne_bytes());
    Ok(())
}

fn encode_string(body: &mut Vec<u8>, text: &str) {
    let len = (text.len() + 1) as u32;
    body.extend_from_slice(&len.to_ne_bytes());
    body.extend_from_slice(text.as_bytes());
    body.push(0);
    while body.len() % 4 != 0 {
        body.push(0);
    }
}

fn read_message(stream: &mut UnixStream, payload: &mut Vec<u8>) -> io::Result<(u32, u16)> {
    let mut header = [0u8; 8];
    stream.read_exact(&mut header)?;
    let object_id = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]);
    let word1 = u32::from_ne_bytes([header[4], header[5], header[6], header[7]]);
    let opcode = (word1 & 0xffff) as u16;
    let size = (word1 >> 16) as usize;
    if size < 8 || size % 4 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed Wayland header",
        ));
    }
    payload.resize(size - 8, 0);
    stream.read_exact(payload)?;
    Ok((object_id, opcode))
}

fn parse_registry_global(payload: &[u8]) -> Option<(u32, &str)> {
    if payload.len() < 12 {
        return None;
    }
    let name = u32::from_ne_bytes(payload[0..4].try_into().ok()?);
    let len = u32::from_ne_bytes(payload[4..8].try_into().ok()?) as usize;
    if len == 0 {
        return None;
    }
    let padded = len.next_multiple_of(4);
    // Expect the interface string followed by the u32 version.
    if payload.len() < 8 + padded + 4 {
        return None;
    }
    let interface = std::str::from_utf8(&payload[8..8 + len - 1]).ok()?;
    Some((name, interface))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn decode_string(bytes: &[u8]) -> Option<(&str, usize)> {
        if bytes.len() < 4 {
            return None;
        }
        let len = u32::from_ne_bytes(bytes[0..4].try_into().ok()?) as usize;
        let padded = len.next_multiple_of(4);
        if len == 0 || bytes.len() < 4 + padded {
            return None;
        }
        let s = std::str::from_utf8(&bytes[4..4 + len - 1]).ok()?;
        Some((s, 4 + padded))
    }

    fn temp_socket(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "egrio-wayland-startup-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("wayland-test")
    }

    #[test]
    fn binds_gtk_shell_and_sends_set_startup_id() {
        let path = temp_socket("bind");
        let listener = UnixListener::bind(&path).unwrap();

        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut body = Vec::new();
            // Client asks for registry + sync.
            assert_eq!(
                read_message(&mut conn, &mut body).unwrap(),
                (WL_DISPLAY_ID, WL_DISPLAY_GET_REGISTRY)
            );
            let reg_id = u32::from_ne_bytes(body[0..4].try_into().unwrap());
            assert_eq!(
                read_message(&mut conn, &mut body).unwrap(),
                (WL_DISPLAY_ID, WL_DISPLAY_SYNC)
            );
            let sync1_id = u32::from_ne_bytes(body[0..4].try_into().unwrap());

            // Advertise another global plus gtk_shell1 (name 17), then sync done.
            let mut reply = Vec::new();
            for (name, iface, ver) in [(5u32, "wl_compositor", 6u32), (17, "gtk_shell1", 5)] {
                encode_message(&mut reply, reg_id, WL_REGISTRY_GLOBAL, |b| {
                    b.extend_from_slice(&name.to_ne_bytes());
                    encode_string(b, iface);
                    b.extend_from_slice(&ver.to_ne_bytes());
                })
                .unwrap();
            }
            encode_message(&mut reply, sync1_id, WL_CALLBACK_DONE, |b| {
                b.extend_from_slice(&0u32.to_ne_bytes());
            })
            .unwrap();
            conn.write_all(&reply).unwrap();

            // Client binds gtk_shell1, sends set_startup_id, and syncs.
            assert_eq!(
                read_message(&mut conn, &mut body).unwrap(),
                (reg_id, WL_REGISTRY_BIND)
            );
            assert_eq!(u32::from_ne_bytes(body[0..4].try_into().unwrap()), 17);
            let (iface, used) = decode_string(&body[4..]).unwrap();
            assert_eq!(iface, "gtk_shell1");
            let ver = u32::from_ne_bytes(body[4 + used..8 + used].try_into().unwrap());
            let shell_id = u32::from_ne_bytes(body[8 + used..12 + used].try_into().unwrap());
            assert_eq!(ver, 1);

            assert_eq!(
                read_message(&mut conn, &mut body).unwrap(),
                (shell_id, GTK_SHELL_SET_STARTUP_ID)
            );
            let (token, _) = decode_string(&body).unwrap();
            let received = token.to_owned();

            assert_eq!(
                read_message(&mut conn, &mut body).unwrap(),
                (WL_DISPLAY_ID, WL_DISPLAY_SYNC)
            );
            let sync2_id = u32::from_ne_bytes(body[0..4].try_into().unwrap());
            reply.clear();
            encode_message(&mut reply, sync2_id, WL_CALLBACK_DONE, |b| {
                b.extend_from_slice(&0u32.to_ne_bytes());
            })
            .unwrap();
            conn.write_all(&reply).unwrap();
            received
        });

        complete_at(&path, "egrio-token-123").unwrap();
        let received = server.join().unwrap();
        assert_eq!(received, "egrio-token-123");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn skips_cleanly_when_compositor_has_no_gtk_shell() {
        let path = temp_socket("no-gtk-shell");
        let listener = UnixListener::bind(&path).unwrap();

        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut body = Vec::new();
            assert_eq!(
                read_message(&mut conn, &mut body).unwrap(),
                (WL_DISPLAY_ID, WL_DISPLAY_GET_REGISTRY)
            );
            let reg_id = u32::from_ne_bytes(body[0..4].try_into().unwrap());
            assert_eq!(
                read_message(&mut conn, &mut body).unwrap(),
                (WL_DISPLAY_ID, WL_DISPLAY_SYNC)
            );
            let sync1_id = u32::from_ne_bytes(body[0..4].try_into().unwrap());

            let mut reply = Vec::new();
            encode_message(&mut reply, reg_id, WL_REGISTRY_GLOBAL, |b| {
                b.extend_from_slice(&1u32.to_ne_bytes());
                encode_string(b, "xdg_activation_v1");
                b.extend_from_slice(&1u32.to_ne_bytes());
            })
            .unwrap();
            encode_message(&mut reply, sync1_id, WL_CALLBACK_DONE, |b| {
                b.extend_from_slice(&0u32.to_ne_bytes());
            })
            .unwrap();
            conn.write_all(&reply).unwrap();
            // Client should disconnect without sending any further messages.
            assert!(read_message(&mut conn, &mut body).is_err());
        });

        complete_at(&path, "unused-token").unwrap();
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
