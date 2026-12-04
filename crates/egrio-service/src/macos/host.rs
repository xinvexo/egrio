//! The macOS service process.
//!
//! `egrio-service run-macos-service` serves control sessions on
//! [`MACOS_SERVICE_SOCKET`] for peers [`SignedPeers`] admits:
//! - Team-signed builds register the bundled copy through `SMAppService`.
//! - Ad-hoc builds install a root-owned LaunchDaemon copy via
//!   `install-macos-service --allow-uid <uid>`, sign bundle attestations during
//!   packaging via `attest-macos-bundle`, and remove the installation via
//!   `uninstall-macos-service`.
//!
//! Each control connection is one desktop session on its own thread. When
//! the connection ends, its tunnel closes. The process keeps no state across
//! a stop: its network service goes with its dynamic store session, and the
//! exclusion routes a previous process left are removed before anything
//! else.
//!
//! When an app update replaces the service's executable (either directly in
//! the bundle under `SMAppService` or via verified self-update on the ad-hoc
//! LaunchDaemon track), the running process gives way as soon as no session
//! holds the tunnel; `launchd` (`KeepAlive`) then starts the updated copy.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use egrio_platform_macos::{
    MACOS_SERVICE_ATTEST_COMMAND, MACOS_SERVICE_INSTALL_COMMAND, MACOS_SERVICE_RUN_COMMAND,
    MACOS_SERVICE_SOCKET, MACOS_SERVICE_UNINSTALL_COMMAND,
};

use super::capabilities::{MacosServiceHandler, MacosServiceResources};
use super::identity::SignedPeers;
use crate::transport::TransportErrorKind;
use crate::unix::{UnixServerConnection, UnixSocketListener};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServiceCommand {
    Run,
    Install {
        uid: u32,
    },
    Uninstall,
    AttestBundle {
        bundle_path: PathBuf,
        version: String,
        require_publisher_key: bool,
    },
    Version,
}

pub fn parse_service_command<I, S>(arguments: I) -> Result<ServiceCommand, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut arguments = arguments.into_iter().map(Into::into);
    match arguments.next().as_deref() {
        None | Some("version") | Some("--version") => Ok(ServiceCommand::Version),
        Some(MACOS_SERVICE_RUN_COMMAND) => match arguments.next() {
            None => Ok(ServiceCommand::Run),
            Some(argument) => Err(format!(
                "{MACOS_SERVICE_RUN_COMMAND} does not accept '{argument}'"
            )),
        },
        Some(MACOS_SERVICE_INSTALL_COMMAND) => {
            let uid = match (
                arguments.next().as_deref(),
                arguments.next(),
                arguments.next(),
            ) {
                (Some("--allow-uid"), Some(uid), None) => uid.parse::<u32>().ok(),
                _ => None,
            }
            .ok_or_else(|| {
                format!("{MACOS_SERVICE_INSTALL_COMMAND} takes exactly --allow-uid <uid>")
            })?;
            Ok(ServiceCommand::Install { uid })
        }
        Some(MACOS_SERVICE_UNINSTALL_COMMAND) => match arguments.next() {
            None => Ok(ServiceCommand::Uninstall),
            Some(argument) => Err(format!(
                "{MACOS_SERVICE_UNINSTALL_COMMAND} does not accept '{argument}'"
            )),
        },
        Some(MACOS_SERVICE_ATTEST_COMMAND) => {
            let Some(bundle) = arguments.next() else {
                return Err(format!(
                    "{MACOS_SERVICE_ATTEST_COMMAND} requires <bundle.app> [--version <semver>] [--require-publisher-key]"
                ));
            };
            let mut version = env!("CARGO_PKG_VERSION").to_string();
            let mut require_publisher_key = false;
            while let Some(arg) = arguments.next() {
                match arg.as_str() {
                    "--require-publisher-key" => require_publisher_key = true,
                    "--version" => {
                        version = arguments.next().ok_or_else(|| {
                            format!("{MACOS_SERVICE_ATTEST_COMMAND} --version requires a value")
                        })?;
                    }
                    other => {
                        return Err(format!(
                            "{MACOS_SERVICE_ATTEST_COMMAND} does not accept '{other}'"
                        ))
                    }
                }
            }
            Ok(ServiceCommand::AttestBundle {
                bundle_path: PathBuf::from(bundle),
                version,
                require_publisher_key,
            })
        }
        Some(other) => Err(format!("unknown egrio-service command '{other}'")),
    }
}

pub fn run_from_env() -> Result<(), String> {
    match parse_service_command(std::env::args().skip(1))? {
        ServiceCommand::Run => run_macos_service(),
        ServiceCommand::Install { uid } => super::install::install_macos_service(uid),
        ServiceCommand::Uninstall => super::install::uninstall_macos_service(),
        ServiceCommand::AttestBundle {
            bundle_path,
            version,
            require_publisher_key,
        } => super::install::attest_macos_bundle_command(
            &bundle_path,
            &version,
            require_publisher_key,
        ),
        ServiceCommand::Version => {
            let version = crate::protocol_version();
            println!("egrio-service protocol {}.{}", version.major, version.minor);
            Ok(())
        }
    }
}

fn run_macos_service() -> Result<(), String> {
    egrio_host::raise_fd_soft_limit();
    egrio_host::init_stderr_logger(log::LevelFilter::Info);
    let executable = Executable::current().map(Arc::new);
    let resources = Arc::new(MacosServiceResources::at_startup());
    let control = UnixSocketListener::bind(
        Path::new(MACOS_SERVICE_SOCKET),
        Arc::new(SignedPeers::of_this_service()),
    )
    .map_err(|error| format!("failed to listen on {MACOS_SERVICE_SOCKET}: {error}"))?;
    loop {
        // One bad connection never stops the service; only the process
        // ending does.
        let connection = match control.accept() {
            Ok(connection) => connection,
            // A peer gone before it could be identified (a liveness probe)
            // costs nothing.
            Err(error) if error.kind() == TransportErrorKind::Authentication => continue,
            Err(error) => {
                eprintln!("egrio-service: control connection accept failed: {error}");
                std::thread::sleep(std::time::Duration::from_millis(100));
                continue;
            }
        };
        if let Some(executable) = &executable {
            executable.restart_if_idle(&resources);
        }
        let executable = executable.clone();
        let resources = Arc::clone(&resources);
        // A thread the system will not start ends this connection, not the
        // service: `thread::spawn` panics instead.
        if let Err(error) = std::thread::Builder::new()
            .name("egrio-control".into())
            .spawn(move || serve_session(&connection, resources, executable.as_deref()))
        {
            eprintln!("egrio-service: control session thread did not start: {error}");
        }
    }
}

/// The service's executable file as it was when this process started.
struct Executable {
    path: PathBuf,
    identity: (u64, u64),
}

impl Executable {
    fn current() -> Option<Self> {
        let path = std::env::current_exe().ok()?;
        let identity = file_identity(&path)?;
        Some(Self { path, identity })
    }

    fn restart_if_idle(&self, resources: &MacosServiceResources) {
        if file_identity(&self.path) != Some(self.identity) {
            resources.while_idle(|| {
                eprintln!("egrio-service: restarting with the installed service binary");
                // The next listener removes the old socket as part of bind.
                std::process::exit(0);
            });
        }
    }
}

fn file_identity(path: &Path) -> Option<(u64, u64)> {
    std::fs::metadata(path)
        .ok()
        .map(|metadata| (metadata.dev(), metadata.ino()))
}

fn serve_session(
    connection: &UnixServerConnection,
    resources: Arc<MacosServiceResources>,
    executable: Option<&Executable>,
) {
    let handler = MacosServiceHandler::new(resources.clone());
    connection.serve(&handler);
    handler.end_session();
    if let Some(executable) = executable {
        executable.restart_if_idle(&resources);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replaced_service_exits_when_its_control_session_ends() {
        const CHILD: &str = "EGRIO_TEST_SERVICE_HANDOFF";
        if let Some(dir) = std::env::var_os(CHILD) {
            use std::os::unix::net::UnixStream;
            let dir = PathBuf::from(dir);
            let path = dir.join("service");
            std::fs::write(&path, b"old").unwrap();
            let executable = Executable {
                identity: file_identity(&path).unwrap(),
                path,
            };
            let socket = dir.join("control.sock");
            let listener =
                UnixSocketListener::bind(&socket, Arc::new(SignedPeers::of_this_service()))
                    .unwrap();
            let peer = UnixStream::connect(&socket).unwrap();
            let connection = listener.accept().unwrap();
            let resources = Arc::new(MacosServiceResources::default());
            executable.restart_if_idle(&resources);
            std::fs::write(dir.join("replacement"), b"new").unwrap();
            std::fs::rename(dir.join("replacement"), &executable.path).unwrap();
            drop(peer);
            serve_session(&connection, resources, Some(&executable));
            panic!("the old process still needs another connection to exit");
        }
        // A process handoff exits the process that served the connection.
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "macos::host::tests::a_replaced_service_exits_when_its_control_session_ends",
            ])
            .env(CHILD, dir.path())
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(std::fs::read(dir.path().join("service")).unwrap(), b"new");
    }

    #[test]
    fn service_commands_parse_uid_attestation_and_reject_unexpected_arguments() {
        assert_eq!(
            parse_service_command([MACOS_SERVICE_RUN_COMMAND]),
            Ok(ServiceCommand::Run)
        );
        assert_eq!(
            parse_service_command([MACOS_SERVICE_INSTALL_COMMAND, "--allow-uid", "501"]),
            Ok(ServiceCommand::Install { uid: 501 })
        );
        assert_eq!(
            parse_service_command([MACOS_SERVICE_UNINSTALL_COMMAND]),
            Ok(ServiceCommand::Uninstall)
        );
        assert_eq!(
            parse_service_command([
                MACOS_SERVICE_ATTEST_COMMAND,
                "/tmp/Egrio.app",
                "--version",
                "0.2.0",
                "--require-publisher-key"
            ]),
            Ok(ServiceCommand::AttestBundle {
                bundle_path: PathBuf::from("/tmp/Egrio.app"),
                version: "0.2.0".into(),
                require_publisher_key: true,
            })
        );
        assert_eq!(
            parse_service_command(Vec::<String>::new()),
            Ok(ServiceCommand::Version)
        );
        assert!(parse_service_command([MACOS_SERVICE_INSTALL_COMMAND]).is_err());
        assert!(parse_service_command([MACOS_SERVICE_ATTEST_COMMAND]).is_err());
        assert!(parse_service_command([MACOS_SERVICE_UNINSTALL_COMMAND, "--extra"]).is_err());
        assert!(parse_service_command(["unknown"]).is_err());
    }
}
