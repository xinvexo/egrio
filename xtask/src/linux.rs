//! The Linux package: a deb of the desktop app for x86_64 (`amd64`) and
//! aarch64 (`arm64`) Ubuntu. It puts
//! the app and the TUN mode helper beside it in `/usr/bin`, the helper's
//! systemd unit under `/usr/lib/systemd/system`, the app's desktop entry and
//! its icons in the hicolor theme, with maintainer scripts that start the
//! helper on installation and stop it before removal (Debian Policy:
//! control fields in chapter 5, maintainer scripts in chapter 6, owners and
//! modes in 10.10). The binaries are release builds for the host; neither may
//! depend on `GLIBC_PRIVATE` symbols, and `DEBIAN/control` records the minimum
//! `libc6` version the built binaries actually require (at least `2.39`, the
//! Ubuntu 24.04 baseline).
//! `dpkg-deb --root-owner-group` gives every file to root.
//!
//! The package's files come from `desktop/egrio/linux/package` (the control
//! file's template, the maintainer scripts, the unit and the desktop entry)
//! and `desktop/egrio/icons`.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use super::icons::LINUX_SIZES;
use super::{cargo_package, finished, host_triple, read_text, root, run, verify_no_host_paths};

const FILES: &str = "desktop/egrio/linux/package";
const ICONS: &str = "desktop/egrio/icons";
/// Maps a Rust Linux host triple to its Debian package architecture name.
fn deb_architecture(host: &str) -> Result<&'static str, String> {
    match host {
        "x86_64-unknown-linux-gnu" => Ok("amd64"),
        "aarch64-unknown-linux-gnu" => Ok("arm64"),
        other => Err(format!(
            "the deb is built on x86_64-unknown-linux-gnu or aarch64-unknown-linux-gnu, not on {other}"
        )),
    }
}
/// The app's GApplication ID (`APPLICATION_ID` in desktop/egrio's
/// `linux/mod.rs`), which names the desktop entry and the icon: GTK gives
/// the app's windows this ID (the Wayland app ID, X11's
/// `_GTK_APPLICATION_ID`) and GNOME Shell shows them under the desktop entry
/// of the same name.
const APP_ID: &str = "com.xinvexo.egrio";
/// The helper's unit, which goes to `LINUX_PACKAGE_UNIT_PATH` and runs the
/// helper at `LINUX_PACKAGE_SERVICE_EXECUTABLE` (egrio-platform-linux's
/// `service_layout.rs`).
const UNIT: &str = "egrio-service.service";
/// Baseline `libc6` floor (Ubuntu 24.04 LTS); local builds on newer distros
/// raise `@GLIBC@` automatically when their toolchain links newer symbols.
const MIN_GLIBC: &[u32] = &[2, 39];

pub fn package(args: &[String]) -> Result<(), String> {
    if let Some(option) = args.first() {
        return Err(format!(
            "the Linux package takes no options, not {option}\n{}",
            super::usage()
        ));
    }
    let host = host_triple()?;
    let arch = deb_architecture(&host)?;
    let root = root();
    let template = read_text(&root.join(FILES).join("deb-control"))?;
    let target_dir = root.join("target");
    build(&root, &target_dir, &host)?;
    let release = target_dir.join("release");
    let mut glibc = MIN_GLIBC.to_vec();
    for binary in ["egrio", "egrio-service"] {
        let path = release.join(binary);
        verify_no_host_paths(&path)?;
        let needed = required_glibc(&path)?;
        if needed > glibc {
            glibc = needed;
        }
    }
    let glibc_version = format_version(&glibc);
    let name = format!("egrio_{}_{arch}", env!("CARGO_PKG_VERSION"));
    let directory = release.join("bundle/deb");
    let staging = directory.join(&name);
    assemble(&root, &release, &staging)?;
    set_directory_modes(&staging)?;
    write_control(&template, arch, &glibc_version, &staging)?;
    run(Command::new(staging.join("usr/bin/egrio-service")).arg("version"))?;
    let deb = directory.join(format!("{name}.deb"));
    run(Command::new("dpkg-deb")
        .args(["--root-owner-group", "--build"])
        .arg(&staging)
        .arg(&deb))?;
    std::fs::remove_dir_all(&staging).map_err(|error| format!("{}: {error}", staging.display()))?;
    println!("{}", deb.display());
    Ok(())
}

/// The app and the helper as release builds for the host, in `target_dir`.
fn build(root: &Path, target_dir: &Path, host: &str) -> Result<(), String> {
    run(cargo_package(root, host)
        .args(["build", "--release", "--target-dir"])
        .arg(target_dir)
        .args(["--package", "egrio", "--package", "egrio-service"]))
}

/// A dotted version's numbers, such as `[2, 39]` for 2.39.
fn numbers(version: &str) -> Option<Vec<u32>> {
    version.split('.').map(|part| part.parse().ok()).collect()
}

fn format_version(version: &[u32]) -> String {
    version
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// Inspects `objdump -T` on `binary`, rejecting `GLIBC_PRIVATE` symbols and
/// returning the highest `GLIBC_<ver>` symbol version required (or empty when
/// none are listed).
fn required_glibc(binary: &Path) -> Result<Vec<u32>, String> {
    let symbols = finished(Command::new("objdump").arg("-T").arg(binary))?;
    parse_glibc_requirement(&String::from_utf8_lossy(&symbols.stdout)).map_err(|private_syms| {
        format!(
            "{} depends on private glibc symbols: {}",
            binary.display(),
            private_syms.join(", ")
        )
    })
}

fn parse_glibc_requirement(objdump_output: &str) -> Result<Vec<u32>, Vec<String>> {
    let mut private_symbols = Vec::new();
    let mut highest = Vec::new();
    for line in objdump_output.lines() {
        let Some((_, rest)) = line.split_once("GLIBC_") else {
            continue;
        };
        let Some(symbol) = line.split_whitespace().last() else {
            continue;
        };
        if rest.starts_with("PRIVATE") {
            private_symbols.push(format!("{symbol} (GLIBC_PRIVATE)"));
            continue;
        }
        let version: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        if let Some(parsed) = numbers(&version) {
            if parsed > highest {
                highest = parsed;
            }
        }
    }
    if private_symbols.is_empty() {
        Ok(highest)
    } else {
        Err(private_symbols)
    }
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|error| format!("{}: {error}", path.display()))
}

/// Copies `from` to `to` with `mode`, making the directories on the way.
fn install(from: &Path, to: &Path, mode: u32) -> Result<(), String> {
    let parent = to.parent().expect("an installed file has a directory");
    std::fs::create_dir_all(parent).map_err(|error| format!("{}: {error}", parent.display()))?;
    std::fs::copy(from, to)
        .map_err(|error| format!("copy {} to {}: {error}", from.display(), to.display()))?;
    set_mode(to, mode)
}

/// The package's files under `staging` as they go under `/`, and the
/// maintainer scripts in `DEBIAN`.
fn assemble(root: &Path, release: &Path, staging: &Path) -> Result<(), String> {
    if staging.exists() {
        std::fs::remove_dir_all(staging)
            .map_err(|error| format!("{}: {error}", staging.display()))?;
    }
    let files = root.join(FILES);
    for binary in ["egrio", "egrio-service"] {
        install(
            &release.join(binary),
            &staging.join("usr/bin").join(binary),
            0o755,
        )?;
    }
    install(
        &root.join("LICENSE"),
        &staging.join("usr/share/doc/egrio/copyright"),
        0o644,
    )?;
    install(
        &files.join(UNIT),
        &staging.join("usr/lib/systemd/system").join(UNIT),
        0o644,
    )?;
    let entry = format!("{APP_ID}.desktop");
    install(
        &files.join(&entry),
        &staging.join("usr/share/applications").join(&entry),
        0o644,
    )?;
    for size in LINUX_SIZES {
        install(
            &root.join(ICONS).join(format!("{size}x{size}.png")),
            &staging.join(format!(
                "usr/share/icons/hicolor/{size}x{size}/apps/{APP_ID}.png"
            )),
            0o644,
        )?;
    }
    for script in ["postinst", "prerm", "postrm"] {
        install(
            &files.join(format!("deb-{script}")),
            &staging.join("DEBIAN").join(script),
            0o755,
        )?;
    }
    Ok(())
}

/// Every directory of the tree 0755, whatever the umask made it.
fn set_directory_modes(path: &Path) -> Result<(), String> {
    set_mode(path, 0o755)?;
    for entry in std::fs::read_dir(path).map_err(|error| format!("{}: {error}", path.display()))? {
        let entry = entry.map_err(|error| format!("{}: {error}", path.display()))?;
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            set_directory_modes(&entry.path())?;
        }
    }
    Ok(())
}

/// `DEBIAN/control`: the template with the version, Debian architecture,
/// minimum `libc6` version and the size of what the package holds.
fn write_control(template: &str, arch: &str, glibc: &str, staging: &Path) -> Result<(), String> {
    let control = template
        .replace("@VERSION@", env!("CARGO_PKG_VERSION"))
        .replace("@ARCH@", arch)
        .replace("@GLIBC@", glibc)
        .replace("@INSTALLED_SIZE@", &installed_size(staging)?.to_string());
    let path = staging.join("DEBIAN/control");
    std::fs::write(&path, control).map_err(|error| format!("{}: {error}", path.display()))?;
    set_mode(&path, 0o644)
}

/// Installed-Size: each installed data file's size in KiB, rounded up, and
/// 1 KiB for each installed directory, excluding `DEBIAN/` control files and
/// the staging root itself (Debian Policy 5.6.20).
fn installed_size(staging: &Path) -> Result<u64, String> {
    let mut size = 0;
    for entry in
        std::fs::read_dir(staging).map_err(|error| format!("{}: {error}", staging.display()))?
    {
        let entry = entry.map_err(|error| format!("{}: {error}", staging.display()))?;
        if entry.file_name() == "DEBIAN" {
            continue;
        }
        size += entry_installed_size(&entry.path())?;
    }
    Ok(size)
}

fn entry_installed_size(path: &Path) -> Result<u64, String> {
    let metadata =
        std::fs::symlink_metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if !metadata.is_dir() {
        return Ok(metadata.len().div_ceil(1024));
    }
    let mut size = 1;
    for entry in std::fs::read_dir(path).map_err(|error| format!("{}: {error}", path.display()))? {
        let entry = entry.map_err(|error| format!("{}: {error}", path.display()))?;
        size += entry_installed_size(&entry.path())?;
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glibc_requirement_tracks_highest_version_and_rejects_private_symbols() {
        let clean = "\
0000000000000000      DF *UND*  0000000000000000 (GLIBC_2.34) pthread_create
0000000000000000      DF *UND*  0000000000000000 (GLIBC_2.42) newer_func
0000000000000000      DF *UND*  0000000000000000 (GLIBC_2.39) pidfd_getpid
";
        assert_eq!(parse_glibc_requirement(clean).unwrap(), vec![2, 42]);

        let with_private = format!(
            "{clean}0000000000000000      DF *UND*  0000000000000000 (GLIBC_PRIVATE) __internal_sym\n"
        );
        assert_eq!(
            parse_glibc_requirement(&with_private).unwrap_err(),
            vec!["__internal_sym (GLIBC_PRIVATE)"]
        );
    }

    #[test]
    fn installed_size_excludes_debian_control_directory() {
        let root = std::env::temp_dir().join(format!("egrio-xtask-linux-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("DEBIAN")).unwrap();
        std::fs::write(root.join("DEBIAN/postinst"), vec![0u8; 4096]).unwrap();
        std::fs::create_dir_all(root.join("usr/bin")).unwrap();
        std::fs::write(root.join("usr/bin/egrio"), vec![0u8; 2049]).unwrap();
        // usr (1) + usr/bin (1) + egrio (ceil(2049/1024) = 3) = 5 KiB.
        assert_eq!(installed_size(&root).unwrap(), 5);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn maps_supported_linux_targets_to_debian_architectures() {
        assert_eq!(
            deb_architecture("x86_64-unknown-linux-gnu").unwrap(),
            "amd64"
        );
        assert_eq!(
            deb_architecture("aarch64-unknown-linux-gnu").unwrap(),
            "arm64"
        );
        assert!(deb_architecture("riscv64gc-unknown-linux-gnu").is_err());
    }
}
