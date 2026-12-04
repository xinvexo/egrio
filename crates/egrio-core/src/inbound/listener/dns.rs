//! The DNS listener of one generation: answers each query through the Core's
//! resolver under the query limit, each pinning the snapshot current when it
//! arrives.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

use super::accept::{lost_one_connection, AcceptPause};
use super::state::{mark_listener_error, CoreSessionManagerInner};
use super::wait_for_shutdown;
use crate::device::NativeCoreDevice;
use crate::dns::resolver::resolve_dns_query_payload;

const NATIVE_CORE_DNS_UDP_BUFFER_BYTES: usize = 4096;

pub(super) struct DnsListener {
    udp: Arc<UdpSocket>,
    tcp: TcpListener,
    pub(super) addr: SocketAddr,
}

impl DnsListener {
    pub(super) async fn bind(requested: SocketAddr) -> Result<Self, String> {
        // An OS-selected TCP port may already be occupied by a UDP service.
        let mut retries = if requested.port() == 0 { 15 } else { 0 };
        loop {
            let tcp = TcpListener::bind(requested)
                .await
                .map_err(|e| super::bind_failure(requested, &e))?;
            let addr = tcp.local_addr().map_err(|e| e.to_string())?;
            match UdpSocket::bind(addr).await {
                Ok(udp) => {
                    return Ok(Self {
                        tcp,
                        udp: Arc::new(udp),
                        addr,
                    })
                }
                Err(e) if retries > 0 && super::port_unavailable(&e).is_some() => retries -= 1,
                Err(e) => return Err(super::bind_failure(addr, &e)),
            }
        }
    }
}

pub(super) async fn run_dns_listener(
    inner: Arc<Mutex<CoreSessionManagerInner>>,
    generation: u64,
    listener: DnsListener,
    device: NativeCoreDevice,
    query_limit: Arc<Semaphore>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut buffer = vec![0_u8; NATIVE_CORE_DNS_UDP_BUFFER_BYTES];
    let DnsListener {
        udp: socket, tcp, ..
    } = listener;
    let clients = Arc::new(Semaphore::new(query_limit.available_permits()));
    let mut queries = JoinSet::new();
    let mut tcp_pause = AcceptPause::default();
    let mut udp_retry = None;
    loop {
        tokio::select! {
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                break;
            }
            Some(_) = queries.join_next(), if !queries.is_empty() => {}
            accepted = async { tcp_pause.wait().await; tcp.accept().await } => match accepted {
                Ok((mut stream, _)) => {
                    tcp_pause.accepted();
                    if let Ok(slot) = clients.clone().try_acquire_owned() {
                        let _ = stream.set_nodelay(true);
                        let device = device.clone();
                        let limit = query_limit.clone();
                        queries.spawn(async move {
                            let _slot = slot;
                            let _ = crate::dns::tcp::serve(&device, &mut stream, None, Some(&limit)).await;
                        });
                    }
                }
                Err(error) if lost_one_connection(&error) => {}
                Err(error) => {
                    mark_listener_error(&inner, generation, "DNS TCP accept", &error);
                    tcp_pause.failed();
                }
            },
            received = async {
                if let Some(until) = udp_retry { tokio::time::sleep_until(until).await; }
                socket.recv_from(&mut buffer).await
            } => {
                match received {
                    Ok((bytes_read, peer)) => {
                        udp_retry = None;
                        let Some(query_permit) = acquire_dns_query_permit(&query_limit) else {
                            continue;
                        };
                        let query = buffer[..bytes_read].to_vec();
                        let socket = socket.clone();
                        // Each query pins the snapshot current at receive
                        // time, so DNS policy swaps take effect immediately
                        // while fake-IP mappings survive in shared state.
                        queries.spawn(device.tracked_session(move |runtime| async move {
                            let _query_permit = query_permit;
                            let cancel = runtime.connection_cancellation();
                            tokio::select! {
                                biased;
                                _ = cancel.cancelled() => {},
                                _ = async {
                                    if let Ok(response) = resolve_dns_query_payload(&runtime, &query, None, None).await {
                                        let _ = socket.send_to(&response, peer).await;
                                    }
                                } => {},
                            }
                        }));
                    }
                    // The socket serves every client of the listener and
                    // outlives what one receive reports. An event about one
                    // datagram -- the client closed its port before its
                    // answer came -- is not the listener's error to show.
                    Err(error) => {
                        udp_retry = crate::outbound::receive_retry_at(&error);
                        if udp_retry.is_some() {
                            mark_listener_error(&inner, generation, "DNS listener receive", &error);
                        }
                    }
                }
            }
        }
    }
    queries.abort_all();
    while queries.join_next().await.is_some() {}
}

fn acquire_dns_query_permit(query_limit: &Arc<Semaphore>) -> Option<OwnedSemaphorePermit> {
    Arc::clone(query_limit).try_acquire_owned().ok()
}
