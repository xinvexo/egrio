//! Lightweight UDP + TCP IPv6 DNS forwarder for macOS Internet Sharing bridges.
//!
//! Internet Sharing advertises the bridge's link-local IPv6 address (RDNSS via
//! `rtadvd`) ahead of the bridge's IPv4 address. A client querying that
//! link-local server sends packets from its own link-local source address,
//! which XNU `ip6_forward()` refuses to forward across interface zones
//! (`ICMP6_DST_UNREACH_BEYONDSCOPE`, `bsd/netinet6/ip6_forward.c`).
//!
//! This relay binds ephemeral UDP and TCP ports directly on each shared
//! bridge's IPv6 address(es); PF redirects port 53 to those ports on the same
//! interface, keeping the packet on-link. Each wire DNS query is forwarded over
//! an unbound socket to the tunnel's virtual DNS (`198.18.0.1:53`), which enters
//! the utun and is answered by Core's DNS engine without triggering process
//! attribution.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

const MAX_UDP_INFLIGHT: usize = 64;
const MAX_TCP_INFLIGHT: usize = 32;
const UDP_BUFFER_BYTES: usize = 4096;
const UDP_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// One IPv6 address on a shared interface to bind a DNS relay on.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Ipv6RelayTarget {
    pub(super) interface: String,
    pub(super) address: Ipv6Addr,
    /// Non-zero for link-local (`fe80::/10`) addresses, zero otherwise.
    pub(super) scope_id: u32,
}

/// The ephemeral ports allocated for one bound [`Ipv6RelayTarget`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Ipv6RelayBinding {
    pub(super) interface: String,
    pub(super) address: Ipv6Addr,
    pub(super) udp_port: u16,
    pub(super) tcp_port: u16,
}

/// Result of attempting to bind relays for a set of IPv6 targets.
#[derive(Debug)]
pub(super) struct StartedIpv6DnsRelay {
    pub(super) relay: Option<Ipv6DnsRelay>,
    pub(super) bindings: Vec<Ipv6RelayBinding>,
    /// At least one target could not be bound yet (typically `EADDRNOTAVAIL`
    /// while IPv6 Duplicate Address Detection is still running).
    pub(super) has_tentative: bool,
}

/// Running IPv6 DNS forwarders owned by one macOS TUN session.
#[derive(Debug)]
pub(super) struct Ipv6DnsRelay {
    shutdown: watch::Sender<bool>,
    thread: Option<JoinHandle<()>>,
}

struct BoundPair {
    udp: std::net::UdpSocket,
    tcp: std::net::TcpListener,
}

enum BindAttempt {
    Bound(BoundPair, Ipv6RelayBinding),
    Tentative,
    Failed(io::Error),
}

impl Ipv6DnsRelay {
    /// Binds UDP and TCP sockets synchronously for every bindable target in
    /// `targets` and spawns a single-threaded Tokio runtime to forward queries
    /// to `upstream`.
    pub(super) fn start(targets: &[Ipv6RelayTarget], upstream: SocketAddr) -> StartedIpv6DnsRelay {
        let mut pairs = Vec::new();
        let mut bindings = Vec::new();
        let mut has_tentative = false;

        for target in targets {
            match bind_target(target) {
                BindAttempt::Bound(pair, binding) => {
                    pairs.push(pair);
                    bindings.push(binding);
                }
                BindAttempt::Tentative => {
                    has_tentative = true;
                }
                BindAttempt::Failed(error) => {
                    log::warn!(
                        "macOS TUN sharing IPv6 DNS relay could not bind {} on {}: {error}",
                        target.address,
                        target.interface
                    );
                }
            }
        }

        if pairs.is_empty() {
            return StartedIpv6DnsRelay {
                relay: None,
                bindings,
                has_tentative,
            };
        }

        let (shutdown, shutdown_rx) = watch::channel(false);
        match thread::Builder::new()
            .name("egrio-sharing-dns".into())
            .spawn(move || run_relay(pairs, upstream, shutdown_rx))
        {
            Ok(thread) => StartedIpv6DnsRelay {
                relay: Some(Self {
                    shutdown,
                    thread: Some(thread),
                }),
                bindings,
                has_tentative,
            },
            Err(error) => {
                log::warn!("macOS TUN sharing IPv6 DNS relay thread did not start: {error}");
                StartedIpv6DnsRelay {
                    relay: None,
                    bindings: Vec::new(),
                    has_tentative,
                }
            }
        }
    }

    /// Probes whether `target` is currently bindable without starting a relay.
    /// Used to tell whether a previously tentative IPv6 address finished DAD
    /// before tearing down and rebuilding active relays.
    pub(super) fn is_bindable(target: &Ipv6RelayTarget) -> bool {
        let addr = SocketAddrV6::new(target.address, 0, 0, target.scope_id);
        std::net::UdpSocket::bind(addr).is_ok()
    }
}

impl Drop for Ipv6DnsRelay {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn bind_target(target: &Ipv6RelayTarget) -> BindAttempt {
    let addr = SocketAddrV6::new(target.address, 0, 0, target.scope_id);
    let udp = match std::net::UdpSocket::bind(addr) {
        Ok(socket) => socket,
        Err(error) if is_tentative_error(&error) => return BindAttempt::Tentative,
        Err(error) => return BindAttempt::Failed(error),
    };
    let tcp = match std::net::TcpListener::bind(addr) {
        Ok(listener) => listener,
        Err(error) if is_tentative_error(&error) => return BindAttempt::Tentative,
        Err(error) => return BindAttempt::Failed(error),
    };
    if let Err(error) = udp
        .set_nonblocking(true)
        .and_then(|()| tcp.set_nonblocking(true))
    {
        return BindAttempt::Failed(error);
    }
    let (Ok(udp_addr), Ok(tcp_addr)) = (udp.local_addr(), tcp.local_addr()) else {
        return BindAttempt::Failed(io::Error::other("read bound relay ports"));
    };
    BindAttempt::Bound(
        BoundPair { udp, tcp },
        Ipv6RelayBinding {
            interface: target.interface.clone(),
            address: target.address,
            udp_port: udp_addr.port(),
            tcp_port: tcp_addr.port(),
        },
    )
}

fn is_tentative_error(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::AddrNotAvailable
        || error.raw_os_error() == Some(libc::EADDRNOTAVAIL)
}

fn is_transient_accept_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::TimedOut
    )
}

fn run_relay(pairs: Vec<BoundPair>, upstream: SocketAddr, shutdown: watch::Receiver<bool>) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            log::warn!("macOS TUN sharing IPv6 DNS relay runtime failed: {error}");
            return;
        }
    };

    runtime.block_on(async move {
        let udp_limit = Arc::new(Semaphore::new(MAX_UDP_INFLIGHT));
        let tcp_limit = Arc::new(Semaphore::new(MAX_TCP_INFLIGHT));
        let mut servers = Vec::with_capacity(pairs.len() * 2);

        for pair in pairs {
            match UdpSocket::from_std(pair.udp) {
                Ok(socket) => {
                    servers.push(tokio::spawn(serve_udp(
                        Arc::new(socket),
                        upstream,
                        Arc::clone(&udp_limit),
                        shutdown.clone(),
                    )));
                }
                Err(error) => log::warn!("adopt sharing UDP DNS relay socket: {error}"),
            }
            match TcpListener::from_std(pair.tcp) {
                Ok(listener) => {
                    servers.push(tokio::spawn(serve_tcp(
                        listener,
                        upstream,
                        Arc::clone(&tcp_limit),
                        shutdown.clone(),
                    )));
                }
                Err(error) => log::warn!("adopt sharing TCP DNS relay listener: {error}"),
            }
        }

        let mut wait_shutdown = shutdown;
        let _ = wait_shutdown.wait_for(|stopped| *stopped).await;
        for server in servers {
            let _ = server.await;
        }
    });

    runtime.shutdown_background();
}

async fn serve_udp(
    socket: Arc<UdpSocket>,
    upstream: SocketAddr,
    limit: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut buffer = vec![0u8; UDP_BUFFER_BYTES];
    let mut clients = JoinSet::new();
    loop {
        while clients.try_join_next().is_some() {}
        let received = tokio::select! {
            biased;
            _ = shutdown.wait_for(|stopped| *stopped) => break,
            result = socket.recv_from(&mut buffer) => result,
        };
        let (len, peer) = match received {
            Ok(packet) => packet,
            Err(error) if is_transient_accept_error(&error) => continue,
            Err(error) => {
                log::warn!("macOS TUN sharing UDP DNS relay receive: {error}");
                tokio::select! {
                    biased;
                    _ = shutdown.wait_for(|stopped| *stopped) => break,
                    () = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => continue,
                }
            }
        };
        let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else {
            continue;
        };
        let query = buffer[..len].to_vec();
        let socket = Arc::clone(&socket);
        let mut task_shutdown = shutdown.clone();
        clients.spawn(async move {
            let _permit = permit;
            let bind_addr: SocketAddr = match upstream {
                SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
            };
            let Ok(up) = UdpSocket::bind(bind_addr).await else {
                return;
            };
            if up.connect(upstream).await.is_err() || up.send(&query).await.is_err() {
                return;
            }
            let mut reply = vec![0u8; UDP_BUFFER_BYTES];
            let got = tokio::select! {
                biased;
                _ = task_shutdown.wait_for(|stopped| *stopped) => return,
                result = tokio::time::timeout(UDP_TIMEOUT, up.recv(&mut reply)) => result,
            };
            if let Ok(Ok(reply_len)) = got {
                let _ = socket.send_to(&reply[..reply_len], peer).await;
            }
        });
    }
    clients.abort_all();
    while clients.join_next().await.is_some() {}
}

async fn serve_tcp(
    listener: TcpListener,
    upstream: SocketAddr,
    limit: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut clients = JoinSet::new();
    loop {
        while clients.try_join_next().is_some() {}
        let accepted = tokio::select! {
            biased;
            _ = shutdown.wait_for(|stopped| *stopped) => break,
            result = listener.accept() => result,
        };
        let (mut client, _peer) = match accepted {
            Ok(connection) => connection,
            Err(error) if is_transient_accept_error(&error) => continue,
            Err(error) => {
                // Keep the bound ephemeral TCP port alive for the entire
                // sharing session so no local process can claim the PF
                // `rdr pass` target port after transient fd/memory pressure.
                log::warn!("macOS TUN sharing TCP DNS relay accept: {error}");
                tokio::select! {
                    biased;
                    _ = shutdown.wait_for(|stopped| *stopped) => break,
                    () = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => continue,
                }
            }
        };
        let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else {
            continue;
        };
        let mut task_shutdown = shutdown.clone();
        clients.spawn(async move {
            let _permit = permit;
            let _ = client.set_nodelay(true);
            let relay_io = async {
                let mut up = TcpStream::connect(upstream).await?;
                let _ = up.set_nodelay(true);
                tokio::io::copy_bidirectional(&mut client, &mut up).await?;
                Ok::<(), io::Error>(())
            };
            let _ = tokio::select! {
                biased;
                _ = task_shutdown.wait_for(|stopped| *stopped) => Ok(()),
                result = tokio::time::timeout(TCP_TIMEOUT, relay_io) => result.unwrap_or(Ok(())),
            };
        });
    }
    clients.abort_all();
    while clients.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn relays_udp_and_tcp_queries_from_ipv6_to_ipv4_upstream() {
        let upstream_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let upstream_port = upstream_udp.local_addr().unwrap().port();
        let upstream_tcp = std::net::TcpListener::bind(("127.0.0.1", upstream_port))
            .unwrap_or_else(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let tcp_port = upstream_tcp.local_addr().unwrap().port();

        // Test UDP relay against upstream_udp.
        let udp_server = thread::spawn(move || {
            let mut buf = [0u8; 256];
            let (len, peer) = upstream_udp.recv_from(&mut buf).unwrap();
            let mut reply = b"udp-reply:".to_vec();
            reply.extend_from_slice(&buf[..len]);
            upstream_udp.send_to(&reply, peer).unwrap();
        });

        let target = Ipv6RelayTarget {
            interface: "lo0".into(),
            address: Ipv6Addr::LOCALHOST,
            scope_id: 0,
        };
        let started_udp = Ipv6DnsRelay::start(
            std::slice::from_ref(&target),
            SocketAddr::from((Ipv4Addr::LOCALHOST, upstream_port)),
        );
        assert!(!started_udp.has_tentative);
        assert_eq!(started_udp.bindings.len(), 1);
        let relay_udp_port = started_udp.bindings[0].udp_port;

        let client_udp = std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        client_udp
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client_udp
            .send_to(b"dns-query", (Ipv6Addr::LOCALHOST, relay_udp_port))
            .unwrap();
        let mut buf = [0u8; 256];
        let (len, _) = client_udp.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"udp-reply:dns-query");
        udp_server.join().unwrap();
        drop(started_udp.relay);

        // Test TCP relay against upstream_tcp.
        let tcp_server = thread::spawn(move || {
            let (mut stream, _) = upstream_tcp.accept().unwrap();
            let mut req = [0u8; 11];
            stream.read_exact(&mut req).unwrap();
            let mut reply = b"tcp-reply:".to_vec();
            reply.extend_from_slice(&req);
            stream.write_all(&reply).unwrap();
        });

        let started_tcp =
            Ipv6DnsRelay::start(&[target], SocketAddr::from((Ipv4Addr::LOCALHOST, tcp_port)));
        assert_eq!(started_tcp.bindings.len(), 1);
        let relay_tcp_port = started_tcp.bindings[0].tcp_port;

        let mut client_tcp =
            std::net::TcpStream::connect((Ipv6Addr::LOCALHOST, relay_tcp_port)).unwrap();
        client_tcp
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client_tcp.write_all(b"tcp-dns-req").unwrap();
        client_tcp.shutdown(std::net::Shutdown::Write).unwrap();
        let mut response = Vec::new();
        client_tcp.read_to_end(&mut response).unwrap();
        assert_eq!(response, b"tcp-reply:tcp-dns-req");
        tcp_server.join().unwrap();
        drop(started_tcp.relay);
    }

    #[test]
    fn dropping_relay_with_stalled_inflight_client_finishes_promptly() {
        let silent_upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_port = silent_upstream.local_addr().unwrap().port();
        let target = Ipv6RelayTarget {
            interface: "lo0".into(),
            address: Ipv6Addr::LOCALHOST,
            scope_id: 0,
        };
        let started = Ipv6DnsRelay::start(
            &[target],
            SocketAddr::from((Ipv4Addr::LOCALHOST, upstream_port)),
        );
        let relay_tcp_port = started.bindings[0].tcp_port;
        let mut client =
            std::net::TcpStream::connect((Ipv6Addr::LOCALHOST, relay_tcp_port)).unwrap();
        client.write_all(b"stalled").unwrap();
        let (_accepted, _) = silent_upstream.accept().unwrap();

        let drop_start = std::time::Instant::now();
        drop(started.relay);
        assert!(
            drop_start.elapsed() < Duration::from_millis(100),
            "relay drop took {:?}",
            drop_start.elapsed()
        );
    }
}
