//! An in-process Hysteria2 server for tests: the acceptor behind a
//! self-signed certificate for [`SNI`], one user, and a device that relays
//! everything DIRECT, plus the proxy node a client profile names it by.
//! Beside it, the pieces a test puts around a server: a QUIC client endpoint
//! and a QUIC sink that speak no Hysteria2, and a path to reach a server
//! across.

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::task::AbortHandle;
use tokio::time::{sleep_until, Instant};

use super::acceptor::{Hysteria2Acceptor, Hysteria2UserTable};
use crate::capture::NativeCoreCaptureConfig;
use crate::certificate::server_config_from_pem;
use crate::egress::NativeCoreEgressConfig;
use crate::profile::{
    Hysteria2NodeOptions, NodeTlsOptions, ProxyNode, RouteRule, RuleKind, RuntimeProfile,
};
pub(crate) use crate::test_support::self_signed_pem;
use crate::NativeCoreDevice;

/// The one user the acceptor knows.
pub(crate) const USER: &str = "alice";
/// The name the certificate is issued for.
pub(crate) const SNI: &str = "localhost";

/// A started device whose only rule sends everything DIRECT.
pub(crate) fn match_direct_device() -> NativeCoreDevice {
    let mut profile = RuntimeProfile::new("hysteria2-test-server");
    profile.rules = vec![RouteRule {
        kind: RuleKind::Match,
        payload: None,
        outbound: "DIRECT",
        no_resolve: false,
    }]
    .into();
    let device = NativeCoreDevice::compile_with_egress_and_capture(
        &profile,
        NativeCoreEgressConfig::default(),
        NativeCoreCaptureConfig::default(),
    );
    device.start();
    device
}

/// An acceptor where [`USER`] authenticates with `auth`.
pub(crate) fn acceptor(auth: &str) -> Arc<Hysteria2Acceptor> {
    Arc::new(build_acceptor(auth))
}

/// The same acceptor serving at most `connections` at once, so a test can
/// fill it without standing up the production number of clients.
pub(crate) fn acceptor_serving_at_most(auth: &str, connections: usize) -> Arc<Hysteria2Acceptor> {
    Arc::new(build_acceptor(auth).serving_at_most(connections))
}

fn build_acceptor(auth: &str) -> Hysteria2Acceptor {
    let (cert_pem, key_pem) = self_signed_pem();
    let tls = server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes(), &[b"h3"])
        .expect("server tls config");
    let users = Hysteria2UserTable::new().with_user(USER, auth).unwrap();
    Hysteria2Acceptor::new(tls, users).expect("acceptor")
}

/// Serves `acceptor` on a loopback endpoint, relaying through `device`.
pub(crate) async fn spawn(
    acceptor: Arc<Hysteria2Acceptor>,
    device: NativeCoreDevice,
) -> SocketAddr {
    let endpoint = acceptor
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind quic endpoint");
    let addr = endpoint.local_addr().expect("endpoint addr");
    tokio::spawn(async move { acceptor.serve(endpoint, device).await });
    addr
}

/// The proxy node `name` for the server at `server`, authenticating with
/// `auth`.
pub(crate) fn proxy_node(name: &str, server: SocketAddr, auth: &str) -> ProxyNode {
    ProxyNode::hysteria2(
        name.to_ascii_lowercase(),
        name,
        server.ip().to_string(),
        server.port(),
        Hysteria2NodeOptions {
            password: auth.into(),
            tls: NodeTlsOptions {
                server_name: Some(SNI.into()),
                insecure: true,
                alpn: None,
            },
            ..Default::default()
        },
    )
}

/// A QUIC client endpoint that takes the certificate a server shows it and
/// offers h3.
pub(crate) fn client_endpoint() -> quinn::Endpoint {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let tls = crate::tls::client_config(true, &[b"h3".to_vec()]);
    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("quic client tls");
    let mut endpoint = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind client endpoint");
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_tls)));
    endpoint
}

/// A QUIC endpoint that takes every connection and reads nothing from it,
/// behind the certificate for [`SNI`].
pub(crate) fn quic_sink() -> SocketAddr {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (cert_pem, key_pem) = self_signed_pem();
    let tls = server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes(), &[b"h3"])
        .expect("server tls config");
    let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("quic server tls");
    let server = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(quic_tls)),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
    )
    .expect("bind quic sink");
    let addr = server.local_addr().expect("sink addr");
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Some(incoming) = server.accept().await {
            held.extend(incoming.await);
        }
    });
    addr
}

/// Puts a path in front of `server` that takes `delay` to cross, each way:
/// the address a client reaches the server at across it, and the handle that
/// cuts it, after which nothing crosses.
pub(crate) async fn across(delay: Duration, server: SocketAddr) -> (SocketAddr, AbortHandle) {
    let bind = || async {
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind an end of the path")
    };
    let ends = Ends {
        near: bind().await,
        far: bind().await,
        client: OnceLock::new(),
    };
    ends.far.connect(server).await.expect("connect the path");
    let addr = ends.near.local_addr().expect("path addr");
    let path = tokio::spawn(async move {
        tokio::join!(ends.carry(Way::Out, delay), ends.carry(Way::Back, delay));
    });
    (addr, path.abort_handle())
}

/// The two sockets of a path, and the client the near one has heard from.
struct Ends {
    near: UdpSocket,
    far: UdpSocket,
    client: OnceLock<SocketAddr>,
}

#[derive(Clone, Copy)]
enum Way {
    /// From the client to the server.
    Out,
    Back,
}

impl Ends {
    async fn take(&self, way: Way, datagram: &mut [u8]) -> Option<usize> {
        match way {
            Way::Out => {
                let (read, from) = self.near.recv_from(datagram).await.ok()?;
                let _ = self.client.set(from);
                Some(read)
            }
            Way::Back => self.far.recv(datagram).await.ok(),
        }
    }

    async fn give(&self, way: Way, datagram: &[u8]) {
        match (way, self.client.get()) {
            (Way::Out, _) => drop(self.far.send(datagram).await),
            (Way::Back, Some(client)) => drop(self.near.send_to(datagram, client).await),
            (Way::Back, None) => {}
        }
    }

    /// One direction of the path: gives what it takes `delay` later, in
    /// order.
    async fn carry(&self, way: Way, delay: Duration) {
        let mut crossing: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
        let mut datagram = vec![0_u8; 2048];
        loop {
            let arrives = crossing.front().map(|(at, _)| *at);
            tokio::select! {
                () = async { sleep_until(arrives.expect("a datagram is crossing")).await },
                    if arrives.is_some() =>
                {
                    let (_, datagram) = crossing.pop_front().expect("a datagram is crossing");
                    self.give(way, &datagram).await;
                }
                read = self.take(way, &mut datagram) => {
                    let Some(read) = read else { return };
                    crossing.push_back((Instant::now() + delay, datagram[..read].to_vec()));
                }
            }
        }
    }
}
