//! The OpenVPN node as an `OutboundConnector`: one session to the server,
//! opened when the node is first dialed and shared by every connection
//! through it. The node names its `.ovpn` file (`config`), read each time a
//! session opens, so an edited file takes effect with the next session; TCP
//! through the TCP engine behind the session's address, UDP as datagrams
//! from a local port there. A name is resolved through the DNS servers the
//! session was pushed or configured with, as the VPN's own clients do, else
//! like any proxy endpoint's.

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use super::config::{self, ClientConfig};
use super::control::tls_config;
use super::exchange::Credentials;
use super::tunnel;
use crate::egress::{EgressRuntime, NetworkChange};
use crate::outbound::{
    proxy_auth, BoxedOutboundStream, Dialer, OutboundConnector, OutboundDatagramTransport,
    OutboundError, OutboundFuture, OutboundStage,
};
use crate::profile::OpenVpnNodeOptions;
use crate::protocols::tunnel::{IpTunnel, TunnelSession};
use crate::target::ConnectTarget;

/// The node's options: where its `.ovpn` file is and the credentials it
/// answers the server with.
struct Node {
    path: PathBuf,
    credentials: Option<Credentials>,
}

/// One session's configuration, as the node's file says it.
struct Setup {
    config: ClientConfig,
    tls: Arc<rustls::ClientConfig>,
}

pub(crate) struct OpenVpnConnector {
    node: Result<Arc<Node>, String>,
    dialer: Dialer,
    udp: bool,
    /// The node's session once one is open, and the opening of the next.
    session: TunnelSession,
}

/// Why a node with these options cannot connect, judged from the options
/// alone: the file they name is read when a session opens, so what it says
/// fails that session's dials instead.
pub(crate) fn unsupported_option(options: &OpenVpnNodeOptions) -> Option<String> {
    node(options).err()
}

/// Where `config` points (see [`crate::profile::file_path`]).
fn config_path(config: &str) -> Result<PathBuf, String> {
    if config.contains('\n') {
        return Err("`config` is the path of a .ovpn file, not its text".into());
    }
    crate::profile::file_path(config).map_err(|error| format!("`config` {error}"))
}

fn node(options: &OpenVpnNodeOptions) -> Result<Arc<Node>, String> {
    if options.config.is_empty() {
        return Err("an OpenVPN node names its .ovpn file in `config`".into());
    }
    Ok(Arc::new(Node {
        path: config_path(&options.config)?,
        credentials: proxy_auth(options.username.as_deref(), options.password.as_deref()).map(
            |auth| Credentials {
                username: auth.username,
                password: auth.password,
            },
        ),
    }))
}

impl Node {
    fn setup(&self, text: &str) -> Result<Setup, String> {
        let config = config::parse(text)?;
        if config.auth_user_pass && self.credentials.is_none() {
            return Err("the OpenVPN server wants a username and password".into());
        }
        let tls = tls_config(&config)?;
        Ok(Setup { config, tls })
    }
}

impl OpenVpnConnector {
    pub(crate) fn new(options: &OpenVpnNodeOptions, dialer: Dialer) -> Self {
        Self {
            node: node(options),
            dialer,
            udp: options.udp,
            session: TunnelSession::new(),
        }
    }

    #[cfg(test)]
    pub(super) fn clear_cached_activity_for_test(&self) {
        self.session.clear_cached_activity_for_test();
    }

    fn node(&self) -> Result<&Arc<Node>, OutboundError> {
        self.node
            .as_ref()
            .map_err(|error| OutboundError::new(OutboundStage::Config, error.clone()))
    }
}

/// Opens a session: reads the node's file, then tries each remote in turn
/// (shuffled with `remote-random`) until one comes up. Permanent credential
/// rejection (`HopAuth`) ends the attempt immediately, whereas `AUTH_FAILED,TEMP`
/// (`HopConnect`) advances to the next remote.
async fn open_session(
    node: Arc<Node>,
    dialer: Dialer,
    egress: EgressRuntime,
) -> Result<Arc<IpTunnel>, OutboundError> {
    let path = node.path.clone();
    let setup = tokio::task::spawn_blocking(move || std::fs::read_to_string(path))
        .await
        .map_err(io::Error::other)
        .and_then(|text| text)
        .map_err(|error| format!("cannot read {}: {error}", node.path.display()))
        .and_then(|text| node.setup(&text))
        .map_err(|error| OutboundError::new(OutboundStage::Config, error))?;
    let mut remotes = setup.config.remotes.clone();
    if setup.config.remote_random {
        for index in (1..remotes.len()).rev() {
            remotes.swap(index, rand::random_range(0..=index));
        }
    }
    let mut failure = None;
    for remote in &remotes {
        match tunnel::open(
            &egress,
            &dialer,
            remote,
            &setup.config,
            setup.tls.clone(),
            node.credentials.clone(),
        )
        .await
        {
            Ok(tunnel) => return Ok(tunnel),
            Err(error) if error.stage == OutboundStage::HopAuth => return Err(error),
            Err(error) => failure = Some(error),
        }
    }
    Err(failure.unwrap_or_else(|| {
        OutboundError::new(OutboundStage::Config, "the configuration has no remote")
    }))
}

impl fmt::Debug for OpenVpnConnector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenVpnConnector")
            .field("config", &self.node.as_ref().map(|node| &node.path))
            .finish_non_exhaustive()
    }
}

impl OutboundConnector for OpenVpnConnector {
    fn connect_stream<'a>(
        &'a self,
        egress: &'a EgressRuntime,
        target: &'a ConnectTarget,
        early_data: &'a [u8],
    ) -> OutboundFuture<'a, BoxedOutboundStream> {
        Box::pin(async move {
            let node = self.node()?;
            self.session
                .connect_stream(egress, target, early_data, |egress| {
                    open_session(Arc::clone(node), self.dialer.clone(), egress)
                })
                .await
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        egress: &'a EgressRuntime,
        _target: &'a ConnectTarget,
    ) -> OutboundFuture<'a, OutboundDatagramTransport> {
        Box::pin(async move {
            let node = self.node()?;
            self.session
                .connect_datagram(egress, |egress| {
                    open_session(Arc::clone(node), self.dialer.clone(), egress)
                })
                .await
        })
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn udp_enabled(&self) -> bool {
        self.udp
    }

    fn network_changed(&self, change: &NetworkChange, egress: &EgressRuntime) {
        self.session.network_changed(change, egress);
    }

    fn carrier_runtime(&self) -> Option<tokio::runtime::Id> {
        self.session.carrier_runtime()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_names_a_file_by_an_absolute_or_home_path() {
        let home = std::env::home_dir().expect("a home directory");
        assert_eq!(
            config_path("~/vpn/office.ovpn").unwrap(),
            home.join("vpn/office.ovpn")
        );
        let absolute = if cfg!(windows) {
            r"C:\vpn\office.ovpn"
        } else {
            "/etc/vpn/office.ovpn"
        };
        assert_eq!(config_path(absolute).unwrap(), PathBuf::from(absolute));
        assert!(config_path("vpn/office.ovpn")
            .unwrap_err()
            .contains("absolute"));
        assert!(config_path("client\nremote 192.0.2.1")
            .unwrap_err()
            .contains("not its text"));
        assert_eq!(
            unsupported_option(&OpenVpnNodeOptions {
                config: absolute.into(),
                ..Default::default()
            }),
            None,
            "the file is read when a session opens, not with the options"
        );
    }
}
