//! In-process server-side inner IP peer shared by OpenVPN and WireGuard end-to-end
//! tests: Core's `TcpEngine` accepts TCP connections (echoing every port, serving
//! RFC 1035 TCP DNS on `dns_port`, and acting as an HTTP CONNECT proxy on port
//! 3128), while UDP datagrams echo, answer `intranet.test` / `truncated.test`
//! on `dns_port`, or on [`PUSH_PORT`] begin a run of datagrams the peer sends
//! unasked.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::attribution::ClientOwner;
use crate::packet::tcp::{CapturedTcpStream, EngineWake, TcpEngine};
use crate::packet::{build_udp_packet, udp_endpoints};

/// The UDP port that answers one datagram with [`PUSHES`] of [`PUSH`], one
/// every [`PUSH_INTERVAL`]: a peer that goes on sending to a client that
/// sends nothing more.
pub(crate) const PUSH_PORT: u16 = 19;
pub(crate) const PUSH: &[u8] = b"push";
pub(crate) const PUSHES: usize = 40;
pub(crate) const PUSH_INTERVAL: Duration = Duration::from_millis(25);

/// A run of [`PUSH`] datagrams under way: the packet, how many of it are
/// still to go and when the next one does.
struct Push {
    packet: Vec<u8>,
    left: usize,
    due: Instant,
}

#[derive(Clone, Default)]
pub(crate) struct DnsTestOptions {
    pub(crate) dns_port: u16,
    pub(crate) drop_first_udp: bool,
    pub(crate) truncate_udp: bool,
    pub(crate) require_edns_1232: bool,
}

pub(crate) struct TestTunnelPeer {
    server_ip: Ipv4Addr,
    dns_port: u16,
    dns_opts: DnsTestOptions,
    engine: TcpEngine,
    accept: mpsc::UnboundedReceiver<CapturedTcpStream>,
    wake: Arc<EngineWake>,
    pushes: Vec<Push>,
    pub(crate) questions: Arc<AtomicUsize>,
    pub(crate) tcp_questions: Arc<AtomicUsize>,
}

impl TestTunnelPeer {
    pub(crate) fn new(server_ip: Ipv4Addr, dns_opts: DnsTestOptions) -> Self {
        let dns_port = if dns_opts.dns_port == 0 {
            53
        } else {
            dns_opts.dns_port
        };
        let (accept_tx, accept) = mpsc::unbounded_channel();
        let engine = TcpEngine::new(1500, accept_tx, Arc::new(AtomicUsize::new(0)), None);
        let wake = engine.wake();
        Self {
            server_ip,
            dns_port,
            dns_opts,
            engine,
            accept,
            wake,
            pushes: Vec::new(),
            questions: Arc::new(AtomicUsize::new(0)),
            tcp_questions: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub(crate) fn wake(&self) -> Arc<EngineWake> {
        Arc::clone(&self.wake)
    }

    pub(crate) fn poll(&mut self, now: Instant) -> Vec<Vec<u8>> {
        while let Ok(stream) = self.accept.try_recv() {
            let server_ip = self.server_ip;
            let dns_port = self.dns_port;
            let tcp_questions = Arc::clone(&self.tcp_questions);
            tokio::spawn(answer_tcp(stream, server_ip, dns_port, tcp_questions));
        }
        self.engine.attend(now);
        self.engine.on_timers(now);
        let mut segments = Vec::new();
        self.engine.emit(now, usize::MAX, &mut |mut segment| {
            segment.finish_checksum();
            segments.push(segment.parts().flatten().copied().collect::<Vec<u8>>());
        });
        for push in &mut self.pushes {
            if push.due <= now {
                segments.push(push.packet.clone());
                push.left -= 1;
                push.due = now + PUSH_INTERVAL;
            }
        }
        self.pushes.retain(|push| push.left > 0);
        segments
    }

    pub(crate) fn next_deadline(&mut self) -> Option<Instant> {
        let push = self.pushes.iter().map(|push| push.due).min();
        [self.engine.next_deadline(), push]
            .into_iter()
            .flatten()
            .min()
    }

    /// Feeds one decrypted inner IP packet into the test server's stack,
    /// returning an immediate UDP reply packet when applicable.
    pub(crate) fn input(&mut self, ip: Bytes, now: Instant) -> Option<Vec<u8>> {
        if let Some((from, to, _)) = udp_endpoints(&ip) {
            // Only `server_ip` (or IPv6 peer addresses) answers UDP echo & DNS;
            // other IPv4 destinations stay silent to simulate unreachable resolvers/targets.
            if matches!(to.ip(), IpAddr::V4(v4) if v4 != self.server_ip) {
                return None;
            }
            if to.port() == PUSH_PORT {
                let packet = build_udp_packet(to.ip(), from.ip(), to.port(), from.port(), PUSH);
                self.pushes.extend(packet.ok().map(|packet| Push {
                    packet,
                    left: PUSHES,
                    due: now,
                }));
                return None;
            }
        }
        if let Some(reply) = answer_udp(
            &ip,
            self.server_ip,
            &self.questions,
            &self.dns_opts,
            self.dns_port,
        ) {
            return Some(reply);
        }
        if crate::packet::packet_protocol(&ip) == Some(6) {
            self.engine
                .on_packet(ip, ClientOwner::Known(None), None, now);
        }
        None
    }
}

pub(crate) fn build_dns_answer(
    request: &hickory_proto::op::Message,
    server_ip: Ipv4Addr,
    truncate: bool,
) -> Option<Vec<u8>> {
    let mut answer =
        hickory_proto::op::Message::response(request.id, hickory_proto::op::OpCode::Query);
    answer.metadata.recursion_desired = true;
    answer.metadata.recursion_available = true;
    answer.add_queries(request.queries.to_vec());
    let query = request.queries.first()?;
    let name = query.name().to_ascii();
    let trimmed = name.trim_end_matches('.');
    if truncate && matches!(trimmed, "intranet.test" | "truncated.test") {
        answer.metadata.truncation = true;
        return crate::dns::wire::encode(&answer).ok();
    }
    if matches!(trimmed, "intranet.test" | "truncated.test")
        && query.query_type() == hickory_proto::rr::RecordType::A
    {
        answer.add_answer(hickory_proto::rr::Record::from_rdata(
            query.name().clone(),
            60,
            hickory_proto::rr::RData::A(server_ip.into()),
        ));
    } else {
        answer.metadata.response_code = hickory_proto::op::ResponseCode::NXDomain;
    }
    crate::dns::wire::encode(&answer).ok()
}

fn answer_udp(
    ip: &[u8],
    server_ip: Ipv4Addr,
    questions: &AtomicUsize,
    opts: &DnsTestOptions,
    dns_port: u16,
) -> Option<Vec<u8>> {
    let (from, to, payload) = udp_endpoints(ip)?;
    if to.port() == 53 || to.port() == dns_port {
        if to.port() != dns_port {
            return None;
        }
        let payload = &ip[payload];
        let request = crate::dns::wire::decode(payload).ok()?;
        if opts.require_edns_1232
            && request.edns.as_ref().map(|edns| edns.max_payload()) != Some(1232)
        {
            return None;
        }
        let seen = questions.fetch_add(1, Ordering::SeqCst);
        if opts.drop_first_udp && seen == 0 {
            return None;
        }
        let name = request
            .queries
            .first()
            .map(|q| q.name().to_ascii())
            .unwrap_or_default();
        let truncate = opts.truncate_udp || name.trim_end_matches('.') == "truncated.test";
        let reply = build_dns_answer(&request, server_ip, truncate)?;
        return build_udp_packet(to.ip(), from.ip(), to.port(), from.port(), &reply).ok();
    }
    let payload = &ip[payload];
    build_udp_packet(to.ip(), from.ip(), to.port(), from.port(), payload).ok()
}

async fn answer_tcp(
    mut stream: CapturedTcpStream,
    server_ip: Ipv4Addr,
    dns_port: u16,
    tcp_questions: Arc<AtomicUsize>,
) {
    let port = stream.target_addr().port();
    if port == dns_port {
        let Ok(length) = stream.read_u16().await else {
            return;
        };
        let mut wire_query = vec![0_u8; usize::from(length)];
        if stream.read_exact(&mut wire_query).await.is_err() {
            return;
        }
        let Ok(request) = crate::dns::wire::decode(&wire_query) else {
            return;
        };
        tcp_questions.fetch_add(1, Ordering::SeqCst);
        let Some(reply) = build_dns_answer(&request, server_ip, false) else {
            return;
        };
        let _ = stream.write_u16(reply.len() as u16).await;
        let _ = stream.write_all(&reply).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
        return;
    }
    if port == 3128 {
        let Ok((header, rest)) = crate::protocols::http::read_http_header(&mut stream).await else {
            return;
        };
        if !header.starts_with("CONNECT ") {
            return;
        }
        if stream
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .is_err()
            || stream.write_all(&rest).await.is_err()
        {
            return;
        }
    }
    echo(stream).await;
}

async fn echo(mut stream: CapturedTcpStream) {
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                if stream.write_all(&buffer[..read]).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = stream.shutdown().await;
}
