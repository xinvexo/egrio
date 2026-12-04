//! The repository's tasks, run as `cargo xtask <task>`:
//!
//! - `check [--full]` runs the repository's gates: the static gate every
//!   commit passes, and with `--full` every test suite too.
//! - `docs` checks that only the documentation entry points stay in Git.
//! - `bench-compare <baseline.json> <candidate.json>` compares two runs of a
//!   Core throughput benchmark on the same host.
//! - `package [--target <triple>] [--identity <name>] [--notarize <profile>]`
//!   builds the desktop app's package for this machine's platform. On macOS
//!   that is the signed `Egrio.app` and a signed DMG, both notarized and
//!   stapled when `--notarize` names a keychain profile of `xcrun notarytool`.
//!   `--test-control` builds an acceptance app instead: signed the same way,
//!   with the test control socket, and never notarized or put in a DMG. On
//!   Windows it is the NSIS installer, which takes only `--target`; on x86_64
//!   and aarch64 Linux it is the Ubuntu deb, which takes no options.
//! - `icons` renders the icon artwork in `design/icons` into the icons the
//!   desktop app carries.
//! - `windows-deps [--bindings] [--target <triple>]` fetches the pinned
//!   Windows App SDK and Wintun and stages the DLLs the Windows builds load
//!   beside them; `--bindings` also regenerates the checked-in WinUI and
//!   mobile hotspot bindings.

mod bench;
mod check;
mod contracts;
mod dependencies;
mod docs;
mod icons;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
mod pinned;
#[cfg(windows)]
mod windows;
mod windows_app_sdk;
mod windows_bindings;
mod windows_deps;
mod wintun;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Output};

fn usage() -> &'static str {
    "usage: cargo xtask check [--full]
       cargo xtask docs
       cargo xtask bench-compare <baseline.json> <candidate.json>
       cargo xtask package [--target <triple>] [--identity <name>] [--notarize <keychain-profile> | --test-control]
       cargo xtask icons
       cargo xtask windows-deps [--bindings] [--target <triple>]"
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some((task, rest)) = args.split_first() {
        if task == "bench-compare" {
            return bench::run(rest);
        }
    }
    let result = match args.split_first() {
        Some((task, rest)) if task == "check" => check::gate(&root(), rest),
        Some((task, rest)) if task == "docs" && rest.is_empty() => docs::run(&root()),
        Some((task, rest)) if task == "package" => package(rest),
        Some((task, rest)) if task == "icons" && rest.is_empty() => icons::generate(),
        Some((task, rest)) if task == "windows-deps" => {
            windows_deps::Options::parse(rest).and_then(windows_deps::prepare)
        }
        _ => Err(usage().into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("xtask: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "macos")]
fn package(args: &[String]) -> Result<(), String> {
    macos::package(macos::Options::parse(args)?)
}

#[cfg(windows)]
fn package(args: &[String]) -> Result<(), String> {
    windows::package(windows::Options::parse(args)?)
}

#[cfg(target_os = "linux")]
fn package(args: &[String]) -> Result<(), String> {
    linux::package(args)
}

#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
fn package(_args: &[String]) -> Result<(), String> {
    Err("the package is built on macOS, Windows and Linux".into())
}

/// The workspace's root, resolved at runtime so compiler caches such as
/// `sccache` never bind `xtask` to another checkout's `CARGO_MANIFEST_DIR`.
pub(crate) fn root() -> PathBuf {
    let is_workspace_root = |dir: &Path| {
        dir.join("Cargo.toml").is_file() && dir.join("xtask").join("Cargo.toml").is_file()
    };
    if let Some(dir) = std::env::current_dir().ok().and_then(|cwd| {
        cwd.ancestors()
            .find(|dir| is_workspace_root(dir))
            .map(Path::to_path_buf)
    }) {
        return dir;
    }
    if let Some(manifest_dir) = std::env::var_os("CARGO_MANIFEST_DIR") {
        if let Some(parent) = Path::new(&manifest_dir).parent() {
            if is_workspace_root(parent) {
                return parent.to_path_buf();
            }
        }
    }
    if let Some(dir) = std::env::current_exe().ok().and_then(|exe| {
        exe.ancestors()
            .find(|dir| is_workspace_root(dir))
            .map(Path::to_path_buf)
    }) {
        return dir;
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask lives in the workspace")
        .to_path_buf()
}

/// The cargo running this task, in `root`.
pub(crate) fn cargo(root: &Path) -> Command {
    let mut command = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    command.current_dir(root);
    command
}

/// A `cargo` invocation configured for shipping packages: strips host home,
/// Cargo, rustup, and checkout directory prefixes from Rust panic/location
/// strings. Non-MSVC C builds also remap the checkout path.
///
/// Flags are passed through `--config target.'cfg(all())'.rustflags` (with
/// `CARGO_ENCODED_RUSTFLAGS` and `RUSTFLAGS` cleared from the child
/// environment after folding any caller flags in) so Cargo merges them with
/// target-specific flags in `.cargo/config.toml` such as Windows MSVC's
/// `+crt-static`, which environment-level `RUSTFLAGS` would otherwise shadow.
pub(crate) fn cargo_package(root: &Path, target: &str) -> Command {
    let mut command = cargo(root);
    let mut flags: Vec<String> = if let Some(encoded) = std::env::var_os("CARGO_ENCODED_RUSTFLAGS")
    {
        encoded
            .to_string_lossy()
            .split('\x1f')
            .filter(|part| !part.is_empty())
            .map(String::from)
            .collect()
    } else if let Some(raw) = std::env::var_os("RUSTFLAGS") {
        raw.to_string_lossy()
            .split_whitespace()
            .map(String::from)
            .collect()
    } else {
        Vec::new()
    };

    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    let cargo_home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|dir| dir.join(".cargo")));
    let rustup_home = std::env::var_os("RUSTUP_HOME")
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|dir| dir.join(".rustup")));
    flags.extend(remap_flags(
        root,
        home.as_deref(),
        cargo_home.as_deref(),
        rustup_home.as_deref(),
    ));

    command
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("RUSTFLAGS")
        .arg("--config")
        .arg(rustflags_config_arg(&flags));

    let root_text = root.to_string_lossy();
    if target.ends_with("-msvc") {
        let trim = msvc_trimfile_flags(
            root,
            cargo_home.as_deref(),
            rustup_home.as_deref(),
            home.as_deref(),
        );
        if !trim.is_empty() {
            let combined = match std::env::var("_CL_") {
                Ok(existing) if !existing.trim().is_empty() => format!("{existing} {trim}"),
                _ => trim,
            };
            command.env("_CL_", combined);
        }
    } else if !root_text.contains(' ') {
        let cflag = format!("-ffile-prefix-map={root_text}=/egrio");
        let combined = match std::env::var("CFLAGS") {
            Ok(existing) if !existing.trim().is_empty() => format!("{existing} {cflag}"),
            _ => cflag,
        };
        command.env("CFLAGS", combined);
    }
    command
}

/// Builds MSVC `cl.exe` `/d1trimfile:` options (passed via `_CL_` so both `cc`
/// and `cmake` C/C++ builds such as `aws-lc-sys` strip host/registry prefixes
/// from `__FILE__`, including 8.3 short paths and paths with spaces). Ordered
/// from most specific to broadest; trailing `\\` prevents escaping the closing
/// quote in `CommandLineToArgvW` while trimming the directory separator.
fn msvc_trimfile_flags(
    root: &Path,
    cargo_home: Option<&Path>,
    rustup_home: Option<&Path>,
    home: Option<&Path>,
) -> String {
    let mut flags = Vec::new();
    let mut push_one = |candidate: &str| {
        let normalized = candidate.replace('/', "\\");
        let trimmed = normalized.trim_end_matches('\\');
        if trimmed.len() >= 2 && !trimmed.ends_with(':') && !trimmed.contains('"') {
            let flag = format!("/d1trimfile:\"{trimmed}\\\\\"");
            if !flags.contains(&flag) {
                flags.push(flag);
            }
        }
    };
    for dir in [Some(root), cargo_home, rustup_home, home]
        .into_iter()
        .flatten()
    {
        push_one(&dir.to_string_lossy());
        if let Ok(canonical) = std::fs::canonicalize(dir) {
            let canon_text = canonical.to_string_lossy();
            let stripped = canon_text.strip_prefix(r"\\?\").unwrap_or(&canon_text);
            push_one(stripped);
        }
        #[cfg(windows)]
        if let Some(short) = windows_short_path(dir) {
            let stripped = short.strip_prefix(r"\\?\").unwrap_or(&short);
            push_one(stripped);
        }
    }
    flags.join(" ")
}

#[cfg(windows)]
fn windows_short_path(path: &Path) -> Option<String> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetShortPathNameW(long_path: *const u16, short_path: *mut u16, buffer_len: u32) -> u32;
    }

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let len = unsafe { GetShortPathNameW(wide.as_ptr(), std::ptr::null_mut(), 0) };
    if len == 0 {
        return None;
    }
    let mut buf = vec![0u16; len as usize];
    let written = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), len) };
    if written == 0 || written as usize >= buf.len() {
        return None;
    }
    buf.truncate(written as usize);
    Some(
        std::ffi::OsString::from_wide(&buf)
            .to_string_lossy()
            .into_owned(),
    )
}

/// Builds `--remap-path-prefix` flags from broadest (`home`) to most specific
/// (`root`), because `rustc` applies the last matching `--remap-path-prefix` on
/// its command line.
fn remap_flags(
    root: &Path,
    home: Option<&Path>,
    cargo_home: Option<&Path>,
    rustup_home: Option<&Path>,
) -> Vec<String> {
    let mut flags = Vec::new();
    let mut push_dir = |dir: &Path, to: &str| {
        let mut push_one = |candidate: &str| {
            if !candidate.is_empty() {
                let flag = format!("--remap-path-prefix={candidate}={to}");
                if !flags.contains(&flag) {
                    flags.push(flag);
                }
            }
        };
        let raw = dir.to_string_lossy();
        push_one(&raw);
        if let Ok(canonical) = std::fs::canonicalize(dir) {
            let canon_text = canonical.to_string_lossy();
            if let Some(stripped) = canon_text.strip_prefix(r"\\?\") {
                push_one(stripped);
            }
            push_one(&canon_text);
        }
    };

    if let Some(dir) = home {
        push_dir(dir, "/build");
    }
    if let Some(dir) = rustup_home {
        push_dir(dir, "/rustup");
    }
    if let Some(dir) = cargo_home {
        push_dir(dir, "/cargo");
    }
    push_dir(root, "/egrio");
    flags
}

fn rustflags_config_arg(flags: &[String]) -> String {
    let items = flags
        .iter()
        .map(|flag| toml_string(flag))
        .collect::<Vec<_>>()
        .join(", ");
    format!("target.'cfg(all())'.rustflags=[{items}]")
}

fn toml_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Verifies that `binary` does not embed the builder's home directory path.
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", windows)),
    allow(dead_code)
)]
pub(crate) fn verify_no_host_paths(binary: &Path) -> Result<(), String> {
    let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) else {
        return Ok(());
    };
    let needle = home.to_string_lossy();
    if needle.len() < 4 || needle == "/" {
        return Ok(());
    }
    let bytes =
        std::fs::read(binary).map_err(|error| format!("read {}: {error}", binary.display()))?;
    if bytes
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
    {
        return Err(format!(
            "{} embeds the builder's host home path ({needle})",
            binary.display()
        ));
    }
    Ok(())
}

pub(crate) fn read_text(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))
}

/// The Rust host this runs on, such as `aarch64-apple-darwin`.
fn host_triple() -> Result<String, String> {
    let info = finished(Command::new("rustc").arg("-vV"))?;
    String::from_utf8_lossy(&info.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(String::from)
        .ok_or_else(|| "rustc -vV names no host".into())
}

/// What a command printed, once it succeeded.
fn finished(command: &mut Command) -> Result<Output, String> {
    let shown = format!("{command:?}");
    let result = command
        .output()
        .map_err(|error| format!("{shown}: {error}"))?;
    if result.status.success() {
        Ok(result)
    } else {
        Err(format!(
            "{shown} failed ({}): {}{}",
            result.status,
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        ))
    }
}

/// Runs `command` with its output shown, failing when it fails.
fn run(command: &mut Command) -> Result<(), String> {
    let shown = format!("{command:?}");
    eprintln!("xtask: {shown}");
    let status = command
        .status()
        .map_err(|error| format!("{shown}: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{shown} failed ({status})"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn scratch_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "egrio-xtask-{label}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    #[test]
    fn cargo_package_merges_with_config_toml_target_rustflags_and_handles_windows_paths() {
        let dir = scratch_dir("merge");
        std::fs::create_dir_all(dir.join(".cargo")).unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.join(".cargo/config.toml"),
            "[target.'cfg(all())']\nrustflags = [\"-C\", \"debuginfo=0\"]\n",
        )
        .unwrap();
        std::fs::write(dir.join("src/lib.rs"), "pub fn ok() -> u8 { 1 }\n").unwrap();

        let mut cmd = cargo_package(&dir, &host_triple().unwrap());
        let output = cmd
            .args(["check", "-v", "--color=never"])
            .output()
            .expect("run cargo check -v");

        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.status.success(), "{combined}");
        let rustc_line = combined
            .lines()
            .find(|line| line.contains("Running ") && line.contains("--crate-name probe"))
            .unwrap_or_else(|| panic!("missing rustc line in:\n{combined}"));
        assert!(
            rustc_line.contains("-C debuginfo=0"),
            "config.toml target rustflags were dropped:\n{rustc_line}"
        );
        assert!(
            rustc_line.contains("--remap-path-prefix=") && rustc_line.contains("=/egrio"),
            "remap-path-prefix flags were not forwarded:\n{rustc_line}"
        );

        let win_arg =
            rustflags_config_arg(&[r"--remap-path-prefix=C:\Users\O'Connor\egrio=/egrio".into()]);
        let win_out = cargo(&dir)
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env_remove("RUSTFLAGS")
            .arg("--config")
            .arg(win_arg)
            .args(["check", "-v", "--color=never"])
            .output()
            .expect("run cargo check -v with Windows path");
        let _ = std::fs::remove_dir_all(&dir);
        let win_combined = format!(
            "{}{}",
            String::from_utf8_lossy(&win_out.stdout),
            String::from_utf8_lossy(&win_out.stderr)
        );
        assert!(win_out.status.success(), "{win_combined}");
        assert!(
            win_combined.contains("-C debuginfo=0")
                && win_combined.contains(r"C:\Users\O")
                && win_combined.contains(r"Connor\egrio=/egrio"),
            "Windows path with backslashes and apostrophe was mangled:\n{win_combined}"
        );
    }

    #[test]
    fn package_adds_the_c_prefix_map_only_for_non_msvc_targets() {
        let root = Path::new("checkout");
        let env_of = |target, name| {
            cargo_package(root, target)
                .get_envs()
                .find_map(|(key, value)| {
                    (key == name).then(|| value.unwrap().to_string_lossy().into_owned())
                })
        };
        assert!(env_of("x86_64-pc-windows-msvc", "CFLAGS").is_none());
        let cl = env_of("x86_64-pc-windows-msvc", "_CL_").expect("MSVC _CL_ trimfile flags");
        assert!(
            cl.contains(r#"/d1trimfile:"checkout\\""#),
            "unexpected _CL_: {cl}"
        );
        for target in ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"] {
            assert!(env_of(target, "_CL_").is_none());
            assert!(env_of(target, "CFLAGS")
                .unwrap()
                .ends_with("-ffile-prefix-map=checkout=/egrio"));
        }
    }

    #[test]
    fn remap_flags_order_gives_specific_nested_paths_precedence_over_home() {
        let home = scratch_dir("home");
        let cargo_dir = home.join(".cargo");
        let rustup_dir = home.join(".rustup");
        let repo_dir = home.join("work/egrio");
        std::fs::create_dir_all(&cargo_dir).unwrap();
        std::fs::create_dir_all(&rustup_dir).unwrap();
        std::fs::create_dir_all(&repo_dir).unwrap();

        let flags = remap_flags(&repo_dir, Some(&home), Some(&cargo_dir), Some(&rustup_dir));
        let src = repo_dir.join("m.rs");
        let bin = home.join(if cfg!(windows) { "m_bin.exe" } else { "m_bin" });
        std::fs::write(&src, "fn main() { panic!(\"boom\"); }\n").unwrap();

        let status = Command::new("rustc")
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .args(&flags)
            .status()
            .expect("invoke rustc");
        assert!(status.success());

        let run_out = Command::new(&bin)
            .env("RUST_BACKTRACE", "0")
            .output()
            .expect("run compiled binary");
        let _ = std::fs::remove_dir_all(&home);

        let stderr = String::from_utf8_lossy(&run_out.stderr);
        assert!(
            stderr.contains("/egrio/m.rs:1:") || stderr.contains(r"/egrio\m.rs:1:"),
            "expected /egrio/m.rs instead of /build/... in:\n{stderr}"
        );
    }
}
