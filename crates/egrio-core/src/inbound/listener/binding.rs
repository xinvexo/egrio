//! The local mixed listener's address, changed live without dropping
//! loopback sessions: its scope, loopback-only or LAN-wide, and its port.

use std::net::{IpAddr, SocketAddr};

use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::time::{timeout, Duration};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

const SCOPE_CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ListenerBindingReport {
    pub requested_addr: SocketAddr,
    pub effective_addr: Option<SocketAddr>,
    /// What the effective port stands in for, while it does.
    pub fallback: Option<crate::ListenerFallback>,
    /// Whether the requested binding, or its stand-in, replaced the previous
    /// effective binding.
    pub changed: bool,
    pub closed_non_loopback_sessions: usize,
    pub cleanup_complete: bool,
    pub error: Option<String>,
}

#[derive(Debug)]
pub(super) struct BindingChange {
    pub address: SocketAddr,
    pub reply: oneshot::Sender<Result<ListenerBindingReport, String>>,
}

pub(super) struct ListenerBinding {
    pub listener: Option<TcpListener>,
    address: SocketAddr,
    /// What the bound port stands in for, while it does.
    fallback: Option<crate::ListenerFallback>,
    /// Whether another port that cannot be had gets a stand-in, as the
    /// start's port does.
    port_fallback: bool,
    loopback_only: bool,
    remote_cancel: CancellationToken,
    remote_tasks: TaskTracker,
    retiring: Option<TaskTracker>,
}

impl ListenerBinding {
    pub fn new(
        listener: TcpListener,
        fallback: Option<crate::ListenerFallback>,
        port_fallback: bool,
    ) -> std::io::Result<Self> {
        let address = listener.local_addr()?;
        Ok(Self {
            listener: Some(listener),
            address,
            fallback,
            port_fallback,
            loopback_only: is_loopback(address.ip()),
            remote_cancel: CancellationToken::new(),
            remote_tasks: TaskTracker::new(),
            retiring: None,
        })
    }

    pub fn accepts(&self, peer: SocketAddr) -> bool {
        !self.loopback_only || is_loopback(peer.ip())
    }

    pub fn session_scope(&self, peer: SocketAddr) -> Option<(CancellationToken, TaskTracker)> {
        (!is_loopback(peer.ip())).then(|| (self.remote_cancel.clone(), self.remote_tasks.clone()))
    }

    pub fn pending_cleanup(&self) -> Option<TaskTracker> {
        self.retiring.clone()
    }

    /// Serves the address the host asks for. While a stand-in port serves,
    /// the port it stands in for means the stand-in in the scope asked for,
    /// and the stand-in's own number means that port with nothing to stand
    /// in for; any other port is bound anew.
    pub async fn rebind(&mut self, asked: SocketAddr) -> Result<ListenerBindingReport, String> {
        self.rebind_with(asked, TcpListener::bind).await
    }

    async fn rebind_with<F, Fut>(
        &mut self,
        asked: SocketAddr,
        mut bind: F,
    ) -> Result<ListenerBindingReport, String>
    where
        F: FnMut(SocketAddr) -> Fut,
        Fut: std::future::Future<Output = std::io::Result<TcpListener>>,
    {
        if asked.port() == 0 {
            return Err("the listener is asked for a port, not for any".into());
        }
        if self.retiring.as_ref().is_some_and(TaskTracker::is_empty) {
            self.retiring = None;
        }
        let stood_in = self
            .fallback
            .as_ref()
            .and_then(crate::ListenerFallback::requested_port)
            == Some(asked.port());
        let requested = if stood_in {
            SocketAddr::new(asked.ip(), self.address.port())
        } else {
            asked
        };
        let previous = self.listener.as_ref().map(|_| self.address);
        if self.retiring.is_some() {
            if previous == Some(requested) {
                return Ok(ListenerBindingReport {
                    requested_addr: asked,
                    effective_addr: previous,
                    fallback: self.fallback.clone(),
                    changed: false,
                    closed_non_loopback_sessions: 0,
                    cleanup_complete: false,
                    error: Some("old LAN connection cleanup is pending".into()),
                });
            }
            return Err("the cleanup of the previous listener change is still pending".into());
        }
        if previous == Some(requested) {
            if !stood_in {
                self.fallback = None;
            }
            return Ok(ListenerBindingReport {
                requested_addr: asked,
                effective_addr: previous,
                fallback: self.fallback.clone(),
                changed: false,
                closed_non_loopback_sessions: 0,
                cleanup_complete: true,
                error: None,
            });
        }

        // Another port binds while this one still listens: a port that
        // cannot be had leaves the listener as it was, and one that can
        // takes over with no moment in which nothing accepts.
        let moved = if requested.port() == self.address.port() {
            None
        } else {
            match super::bind_listener(requested, self.port_fallback).await {
                Ok((listener, fallback)) => {
                    let bound = listener.local_addr().map_err(|error| {
                        format!("failed to read the listener's address: {error}")
                    })?;
                    Some((listener, bound, fallback))
                }
                Err(error) => {
                    return Ok(ListenerBindingReport {
                        requested_addr: asked,
                        effective_addr: previous,
                        fallback: self.fallback.clone(),
                        changed: false,
                        closed_non_loopback_sessions: 0,
                        cleanup_complete: true,
                        error: Some(error),
                    });
                }
            }
        };

        let previous_loopback_only = self.loopback_only;
        let cancelled_non_loopback_sessions = if is_loopback(requested.ip()) {
            // The accept actor is the admission owner: no accepted remote
            // stream can be spawned between this fence and the new binding.
            self.loopback_only = true;
            self.remote_cancel.cancel();
            self.remote_tasks.close();
            let retiring = self.remote_tasks.clone();
            let count = retiring.len();
            self.retiring = Some(retiring);
            self.remote_cancel = CancellationToken::new();
            self.remote_tasks = TaskTracker::new();
            count
        } else {
            0
        };

        // Accepted streams are owned by the generation, not this socket.
        let error = match moved {
            Some((listener, bound, fallback)) => {
                self.listener = Some(listener);
                self.address = bound;
                self.loopback_only = is_loopback(bound.ip());
                self.fallback = fallback;
                None
            }
            None => {
                // The old socket must be released before a same-port scope
                // change.
                self.listener.take();
                match bind(requested).await {
                    Ok(listener) => {
                        self.listener = Some(listener);
                        self.address = requested;
                        self.loopback_only = is_loopback(requested.ip());
                        if !stood_in {
                            self.fallback = None;
                        } else if let Some(fallback) = self.fallback.as_mut() {
                            fallback.requested = asked.to_string();
                        }
                        None
                    }
                    Err(error) => {
                        let message =
                            format!("failed to bind requested listener {requested}: {error}");
                        match bind(self.address).await {
                            Ok(listener) => {
                                self.listener = Some(listener);
                                self.loopback_only = previous_loopback_only;
                                Some(format!("{message}; previous binding restored"))
                            }
                            Err(restore) => Some(format!(
                                "{message}; failed to restore listener {}: {restore}",
                                self.address
                            )),
                        }
                    }
                }
            }
        };
        let reached = error.is_none();
        let cleanup_complete = match self.retiring.as_ref() {
            Some(tasks) => timeout(SCOPE_CLEANUP_TIMEOUT, tasks.wait()).await.is_ok(),
            None => true,
        };
        let closed_non_loopback_sessions = cancelled_non_loopback_sessions
            .saturating_sub(self.retiring.as_ref().map_or(0, TaskTracker::len));
        if cleanup_complete {
            self.retiring = None;
        }
        let error = if cleanup_complete {
            error
        } else {
            Some(match error {
                Some(error) => format!("{error}; old LAN connection cleanup is pending"),
                None => "listener rebound; old LAN connection cleanup is pending".into(),
            })
        };
        let effective_addr = self.listener.as_ref().map(|_| self.address);
        Ok(ListenerBindingReport {
            requested_addr: asked,
            effective_addr,
            fallback: self.fallback.clone(),
            changed: reached && previous != effective_addr,
            closed_non_loopback_sessions,
            cleanup_complete,
            error,
        })
    }
}

impl Drop for ListenerBinding {
    fn drop(&mut self) {
        self.remote_cancel.cancel();
        self.remote_tasks.close();
    }
}

fn is_loopback(address: IpAddr) -> bool {
    address.is_loopback()
        || matches!(address, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some_and(|ip| ip.is_loopback()))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::super::{
        CoreInbound, CoreInboundListener, CoreSessionManager, CoreSessionStartConfig, PORT_TESTS,
    };
    use super::*;
    use crate::egress::NativeCoreEgressConfig;
    use crate::profile::RuntimeProfile;
    use crate::status::NativeCoreState;

    async fn binding() -> ListenerBinding {
        ListenerBinding::new(TcpListener::bind("127.0.0.1:0").await.unwrap(), None, false).unwrap()
    }

    /// A listener on a stand-in port for `requested`, which another program
    /// holds.
    async fn stand_in(requested: SocketAddr) -> ListenerBinding {
        let (listener, fallback) = super::super::bind_listener(requested, true).await.unwrap();
        assert!(fallback.is_some());
        ListenerBinding::new(listener, fallback, true).unwrap()
    }

    /// A loopback port nothing listens on.
    async fn free_port() -> SocketAddr {
        TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
    }

    #[tokio::test]
    async fn the_same_binding_and_a_request_for_any_port_do_not_touch_the_listener() {
        let mut binding = binding().await;
        let address = binding.address;
        let report = binding
            .rebind_with(address, |_| async {
                panic!("same binding must not rebind")
            })
            .await
            .unwrap();
        assert!(!report.changed);
        assert!(report.cleanup_complete);
        let any_port = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        assert!(binding.rebind(any_port).await.is_err());
        TcpStream::connect(address).await.unwrap();
    }

    #[tokio::test]
    async fn another_port_takes_over_and_the_previous_one_is_released() {
        let _ports = PORT_TESTS.lock().await;
        let mut binding = binding().await;
        let old = binding.address;
        let next = free_port().await;
        let report = binding
            .rebind_with(next, |_| async {
                panic!("another port binds on its own, not through the same-port rebind")
            })
            .await
            .unwrap();
        assert!(report.changed && report.cleanup_complete && report.error.is_none());
        assert_eq!(report.effective_addr, Some(next));
        assert_eq!(report.fallback, None);
        assert_eq!(binding.address, next);
        TcpStream::connect(next).await.unwrap();
        assert!(TcpStream::connect(old).await.is_err());
    }

    #[tokio::test]
    async fn a_port_that_cannot_be_had_leaves_the_listener_as_it_was() {
        let mut binding = binding().await;
        let old = binding.address;
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let report = binding.rebind(taken.local_addr().unwrap()).await.unwrap();
        assert!(!report.changed);
        assert_eq!(report.effective_addr, Some(old));
        assert_eq!(report.fallback, None);
        assert!(report.error.unwrap().contains("another program"));
        TcpStream::connect(old).await.unwrap();
    }

    #[tokio::test]
    async fn a_taken_port_gets_a_stand_in_where_the_start_would_give_one() {
        let _ports = PORT_TESTS.lock().await;
        let mut binding =
            ListenerBinding::new(TcpListener::bind("127.0.0.1:0").await.unwrap(), None, true)
                .unwrap();
        let old = binding.address;
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let requested = taken.local_addr().unwrap();
        let report = binding.rebind(requested).await.unwrap();
        assert!(report.changed && report.error.is_none());
        let effective = report.effective_addr.unwrap();
        assert!(effective != requested && effective != old);
        let fallback = report.fallback.unwrap();
        assert_eq!(fallback.requested, requested.to_string());
        assert_eq!(fallback.cause, crate::PortUnavailable::InUse);
        TcpStream::connect(effective).await.unwrap();
        assert!(TcpStream::connect(old).await.is_err());

        // A port that can be had ends the standing in.
        let next = free_port().await;
        let report = binding.rebind(next).await.unwrap();
        assert!(report.changed);
        assert_eq!(report.effective_addr, Some(next));
        assert_eq!(report.fallback, None);
    }

    /// While a stand-in serves, the port it stands in for means the
    /// stand-in: another scope for that port moves the stand-in there, and
    /// what was asked for is recorded in the new binding.
    #[tokio::test]
    async fn the_port_stood_in_for_means_the_stand_in() {
        let _ports = PORT_TESTS.lock().await;
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let requested = taken.local_addr().unwrap();
        let mut binding = stand_in(requested).await;
        let serving = binding.address;

        let same = binding.rebind(requested).await.unwrap();
        assert!(!same.changed);
        assert_eq!(same.effective_addr, Some(serving));
        assert_eq!(same.fallback.unwrap().requested, requested.to_string());

        let wider = SocketAddr::from((Ipv6Addr::LOCALHOST, requested.port()));
        let report = binding.rebind(wider).await.unwrap();
        assert!(report.changed && report.error.is_none());
        assert_eq!(
            report.effective_addr,
            Some(SocketAddr::from((Ipv6Addr::LOCALHOST, serving.port())))
        );
        assert_eq!(report.fallback.unwrap().requested, wider.to_string());
    }

    /// Asked for by its own number, the port that stood in is the port
    /// asked for: nothing is rebound and nothing is stood in for.
    #[tokio::test]
    async fn a_stand_in_asked_for_by_its_own_number_stands_in_for_nothing() {
        let _ports = PORT_TESTS.lock().await;
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut binding = stand_in(taken.local_addr().unwrap()).await;
        let serving = binding.address;
        let report = binding
            .rebind_with(serving, |_| async {
                panic!("the port that serves must not be rebound")
            })
            .await
            .unwrap();
        assert!(!report.changed && report.error.is_none());
        assert_eq!(report.effective_addr, Some(serving));
        assert_eq!(report.fallback, None);
        TcpStream::connect(serving).await.unwrap();
    }

    #[tokio::test]
    async fn narrowing_cancels_and_joins_remote_handshakes_without_waiting_for_local_flows() {
        let mut binding = binding().await;
        let local = binding.address;
        // A memory admission fixture models wildcard scope while the actual
        // test listener remains loopback-only throughout.
        binding.address = SocketAddr::from((Ipv4Addr::UNSPECIFIED, local.port()));
        binding.loopback_only = false;
        let remote: SocketAddr = "192.0.2.1:1234".parse().unwrap();
        let (cancel, tracker) = binding.session_scope(remote).unwrap();
        let finished = Arc::new(AtomicBool::new(false));
        let completed = finished.clone();
        tracker.spawn(async move {
            cancel.cancelled().await;
            completed.store(true, Ordering::SeqCst);
        });
        assert!(binding
            .session_scope("127.0.0.2:1234".parse().unwrap())
            .is_none());
        assert!(binding
            .session_scope("[::ffff:127.0.0.1]:1234".parse().unwrap())
            .is_none());
        let report = binding.rebind(local).await.unwrap();
        assert!(report.changed && report.cleanup_complete);
        assert_eq!(report.closed_non_loopback_sessions, 1);
        assert!(finished.load(Ordering::SeqCst));
        assert!(!binding.accepts(remote));
        assert!(binding.accepts("127.0.0.2:1234".parse().unwrap()));
    }

    #[tokio::test]
    async fn failed_bind_restores_the_previous_binding_and_reports_no_application() {
        let mut binding = binding().await;
        let old = binding.address;
        let target = SocketAddr::from((Ipv6Addr::LOCALHOST, old.port()));
        let attempts = Arc::new(AtomicUsize::new(0));
        let report = binding
            .rebind_with(target, |address| {
                let first = attempts.fetch_add(1, Ordering::SeqCst) == 0;
                async move {
                    if first {
                        Err(std::io::ErrorKind::AddrInUse.into())
                    } else {
                        TcpListener::bind(address).await
                    }
                }
            })
            .await
            .unwrap();
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(report.effective_addr, Some(old));
        assert!(!report.changed);
        assert!(report.error.unwrap().contains("previous binding restored"));
        TcpStream::connect(old).await.unwrap();
    }

    #[tokio::test]
    async fn a_failed_restore_leaves_the_listener_recoverable_and_takes_no_other_port() {
        let mut binding = binding().await;
        let target = SocketAddr::from((Ipv6Addr::LOCALHOST, binding.address.port()));
        let report = binding
            .rebind_with(target, |_| async {
                Err(std::io::ErrorKind::AddrInUse.into())
            })
            .await
            .unwrap();
        assert_eq!(report.effective_addr, None);
        assert!(!report.changed);
        assert!(report.error.unwrap().contains("failed to restore listener"));
        let restored = binding.rebind(target).await.unwrap();
        assert_eq!(restored.effective_addr, Some(target));
        TcpStream::connect(target).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_cleanup_timeout_retains_the_old_tasks_and_blocks_another_scope_change() {
        let mut binding = binding().await;
        let local = binding.address;
        let wildcard = SocketAddr::from((Ipv4Addr::UNSPECIFIED, local.port()));
        binding.address = wildcard;
        binding.loopback_only = false;
        let held = binding
            .remote_tasks
            .track_future(std::future::pending::<()>());
        let applied = binding.rebind(local).await.unwrap();
        assert!(applied.changed);
        assert!(!applied.cleanup_complete);
        assert_eq!(applied.closed_non_loopback_sessions, 0);
        assert!(!binding.rebind(local).await.unwrap().cleanup_complete);
        assert!(binding.rebind(wildcard).await.is_err());
        drop(held);
        assert!(binding.rebind(local).await.unwrap().cleanup_complete);
    }

    async fn manager() -> CoreSessionManager {
        let manager = CoreSessionManager::default();
        manager
            .start_with_config(CoreSessionStartConfig {
                profile: RuntimeProfile::new("listener-binding-fixture"),
                egress: NativeCoreEgressConfig::default(),
                inbounds: vec![CoreInboundListener::new(
                    "127.0.0.1:0".parse().unwrap(),
                    CoreInbound::Mixed,
                )],
                dns_listen_addr: Some("127.0.0.1:0".parse().unwrap()),
                socket_guard: None,
                capacities: Default::default(),
            })
            .await
            .unwrap();
        manager
    }

    async fn wait_stopped(manager: &CoreSessionManager) {
        manager.stop();
        timeout(Duration::from_secs(2), async {
            while manager.status().state != NativeCoreState::Stopped {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("listener generation stops");
    }

    #[tokio::test]
    async fn manager_scope_rebind_keeps_core_rules_generation_and_accepted_loopback_stream() {
        let manager = manager().await;
        let before = manager.status();
        let old: SocketAddr = before.listen_addr.as_ref().unwrap().parse().unwrap();
        let generation = manager.inner.lock().unwrap().generation;
        let runtime = manager
            .inner
            .lock()
            .unwrap()
            .device
            .as_ref()
            .unwrap()
            .pinned_runtime();
        let source = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = source.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let (mut stream, _) = source.accept().await.unwrap();
            let mut block = [0; 32];
            loop {
                let size = stream.read(&mut block).await.unwrap();
                if size == 0 {
                    break;
                }
                stream.write_all(&block[..size]).await.unwrap();
            }
        });
        let mut stream = TcpStream::connect(old).await.unwrap();
        stream
            .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\n") {
            response.push(stream.read_u8().await.unwrap());
        }
        assert!(response.starts_with(b"HTTP/1.1 200"));
        stream.write_all(b"before").await.unwrap();
        let mut echoed = [0; 6];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"before");
        let next = SocketAddr::from((Ipv6Addr::LOCALHOST, old.port()));
        let report = manager.rebind_listener(next).await.unwrap();
        assert!(report.changed && report.cleanup_complete && report.error.is_none());
        assert_eq!(report.closed_non_loopback_sessions, 0);
        let after = manager.status();
        assert_eq!(after.state, NativeCoreState::Running);
        assert_eq!(after.listen_addr, Some(next.to_string()));
        assert_eq!(after.dns_listen_addr, before.dns_listen_addr);
        let inner = manager.inner.lock().unwrap();
        assert_eq!(inner.generation, generation);
        assert!(std::ptr::eq(
            runtime.rule_engine(),
            inner
                .device
                .as_ref()
                .unwrap()
                .pinned_runtime()
                .rule_engine()
        ));
        drop(inner);
        stream.write_all(b"after!").await.unwrap();
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"after!");
        let fresh = TcpStream::connect(next).await.unwrap();
        drop(fresh);
        drop(stream);
        peer.await.unwrap();
        wait_stopped(&manager).await;
    }

    #[tokio::test]
    async fn an_accepted_change_finishes_after_the_requester_drops_its_reply() {
        let manager = manager().await;
        let old: SocketAddr = manager.status().listen_addr.unwrap().parse().unwrap();
        let next = SocketAddr::from((Ipv6Addr::LOCALHOST, old.port()));
        let sender = manager
            .inner
            .lock()
            .unwrap()
            .binding_changes
            .clone()
            .unwrap();
        let (reply, response) = oneshot::channel();
        sender
            .try_send(BindingChange {
                address: next,
                reply,
            })
            .unwrap();
        drop(response);
        timeout(Duration::from_secs(2), async {
            while manager.status().listen_addr.as_deref() != Some(next.to_string().as_str()) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(manager.status().state, NativeCoreState::Running);
        wait_stopped(&manager).await;
    }

    #[tokio::test]
    async fn occupied_scope_rolls_back_without_stopping_the_core() {
        let manager = manager().await;
        let old: SocketAddr = manager.status().listen_addr.unwrap().parse().unwrap();
        let generation = manager.inner.lock().unwrap().generation;
        let target = SocketAddr::from((Ipv6Addr::LOCALHOST, old.port()));
        let occupied = TcpListener::bind(target).await.unwrap();
        let report = manager.rebind_listener(target).await.unwrap();
        assert!(!report.changed);
        assert_eq!(report.effective_addr, Some(old));
        assert!(report.error.is_some());
        assert_eq!(manager.status().state, NativeCoreState::Running);
        assert_eq!(manager.inner.lock().unwrap().generation, generation);
        TcpStream::connect(old).await.unwrap();
        drop(occupied);
        assert!(manager.rebind_listener(target).await.unwrap().changed);
        wait_stopped(&manager).await;
    }

    /// A move to another port keeps the Core as it is: the same generation,
    /// a stream accepted on the previous port, and the status names the port
    /// that serves now.
    #[tokio::test]
    async fn manager_port_move_keeps_the_generation_and_an_accepted_stream() {
        let _ports = PORT_TESTS.lock().await;
        let manager = manager().await;
        let old: SocketAddr = manager.status().listen_addr.unwrap().parse().unwrap();
        let generation = manager.inner.lock().unwrap().generation;
        let source = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = source.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let (mut stream, _) = source.accept().await.unwrap();
            let mut block = [0; 32];
            loop {
                let size = stream.read(&mut block).await.unwrap();
                if size == 0 {
                    break;
                }
                stream.write_all(&block[..size]).await.unwrap();
            }
        });
        let mut stream = TcpStream::connect(old).await.unwrap();
        stream
            .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\n") {
            response.push(stream.read_u8().await.unwrap());
        }
        assert!(response.starts_with(b"HTTP/1.1 200"));

        let next = free_port().await;
        let report = manager.rebind_listener(next).await.unwrap();
        assert!(report.changed && report.cleanup_complete && report.error.is_none());
        let after = manager.status();
        assert_eq!(after.state, NativeCoreState::Running);
        assert_eq!(after.listen_addr, Some(next.to_string()));
        assert_eq!(after.listener_fallback, None);
        assert_eq!(manager.inner.lock().unwrap().generation, generation);

        let mut echoed = [0; 5];
        stream.write_all(b"moved").await.unwrap();
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"moved");
        drop(TcpStream::connect(next).await.unwrap());
        assert!(TcpStream::connect(old).await.is_err());
        drop(stream);
        peer.await.unwrap();
        wait_stopped(&manager).await;
    }

    #[test]
    fn cleanup_observation_follows_the_old_task_owners() {
        let manager = CoreSessionManager::default();
        let tracker = TaskTracker::new();
        let held = tracker.track_future(std::future::pending::<()>());
        tracker.close();
        manager.inner.lock().unwrap().binding_cleanup = Some(tracker);
        assert!(!manager.listener_cleanup_complete());
        drop(held);
        assert!(manager.listener_cleanup_complete());
    }
}
