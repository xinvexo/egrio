use super::*;
use crate::egress::NativeCoreEgressConfig;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_AAAA: u16 = 28;

struct Stub {
    address: SocketAddr,
    queries: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn stub(
    response: impl Fn(&[u8], usize) -> Option<(Duration, Vec<u8>)> + Send + 'static,
) -> Stub {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let address = socket.local_addr().unwrap();
    let queries = Arc::new(AtomicUsize::new(0));
    let count = queries.clone();
    let task = tokio::spawn(async move {
        let mut query = [0; 512];
        loop {
            let (length, peer) = socket.recv_from(&mut query).await.unwrap();
            let index = count.fetch_add(1, Ordering::SeqCst);
            if let Some((delay, reply)) = response(&query[..length], index) {
                let socket = socket.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    socket.send_to(&reply, peer).await.unwrap();
                });
            }
        }
    });
    Stub {
        address,
        queries,
        task,
    }
}

fn response(query: &[u8], address: IpAddr, ttl: u32) -> Vec<u8> {
    let request = wire::decode(query).unwrap();
    let mut reply = wire::response(&request, ResponseCode::NoError);
    let name = request.queries[0].name().clone();
    let data = match address {
        IpAddr::V4(ip) => RData::A(A(ip)),
        IpAddr::V6(ip) => RData::AAAA(AAAA(ip)),
    };
    reply.add_answer(Record::from_rdata(name, ttl, data));
    wire::encode(&reply).unwrap()
}

fn runtime(servers: Vec<SocketAddr>, ipv6: bool) -> EgressRuntime {
    EgressRuntime::new(NativeCoreEgressConfig {
        dns_servers: servers,
        ipv6_enabled: ipv6,
        ..Default::default()
    })
}

fn negative_response(query: &[u8], rcode: u16) -> Vec<u8> {
    let request = wire::decode(query).unwrap();
    wire::encode(&wire::response(&request, rcode.into())).unwrap()
}

fn qtype_of(query: &[u8]) -> u16 {
    let request = wire::decode(query).unwrap();
    assert_eq!(
        request.edns.as_ref().map(|edns| edns.max_payload()),
        Some(wire::STUB_EDNS_MAX_PAYLOAD)
    );
    u16::from(request.queries[0].query_type())
}

#[tokio::test]
async fn nxdomain_does_not_failover_or_become_a_tcp_destination() {
    let negative = stub(|query, _| Some((Duration::ZERO, negative_response(query, 3)))).await;
    let alternate = stub(|query, _| {
        Some((
            Duration::ZERO,
            response(query, "192.0.2.1".parse().unwrap(), 60),
        ))
    })
    .await;
    let egress = runtime(vec![negative.address, alternate.address], false);
    let request = wire::query("absent.test", RecordType::A).unwrap();
    let answer = egress.query_physical_dns(&request).await.unwrap();
    assert_eq!(answer.response_code, ResponseCode::NXDomain);
    assert!(answer.answers.is_empty());
    assert_eq!(alternate.queries.load(Ordering::SeqCst), 0);
    assert!(egress
        .connect_tcp_host("absent.test", 443, "test")
        .await
        .is_err());
    assert_eq!(alternate.queries.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn servfail_can_use_another_configured_resolver() {
    let failed = stub(|query, _| Some((Duration::ZERO, negative_response(query, 2)))).await;
    let alternate = stub(|query, _| {
        Some((
            Duration::ZERO,
            response(query, "192.0.2.1".parse().unwrap(), 60),
        ))
    })
    .await;
    let egress = runtime(vec![failed.address, alternate.address], false);
    let request = wire::query("available.test", RecordType::A).unwrap();
    let answer = egress.query_physical_dns(&request).await.unwrap();
    assert_eq!(answer.response_code, ResponseCode::NoError);
    assert_eq!(
        wire::addresses(&answer).unwrap(),
        vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(failed.queries.load(Ordering::SeqCst), 1);
    assert_eq!(alternate.queries.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn silent_first_server_does_not_consume_fallback_budget() {
    let silent = stub(|_, _| None).await;
    let good = stub(|query, _| {
        Some((
            Duration::ZERO,
            response(query, "192.0.2.1".parse().unwrap(), 60),
        ))
    })
    .await;
    let egress = runtime(vec![silent.address, good.address], false);
    let request = wire::query("fallback.test", RecordType::A).unwrap();
    let answer = timeout(Duration::from_secs(1), egress.query_physical_dns(&request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        wire::addresses(&answer).unwrap(),
        vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(silent.queries.load(Ordering::SeqCst), 1);
    assert_eq!(good.queries.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn complete_lookup_keeps_ipv4_first_when_aaaa_arrives_before_a_and_falls_back_to_v6() {
    let dns = stub(|query, _| {
        let (delay, address) = if qtype_of(query) == DNS_TYPE_A {
            (Duration::from_millis(100), "192.0.2.1")
        } else {
            (Duration::ZERO, "2001:db8::1")
        };
        Some((delay, response(query, address.parse().unwrap(), 60)))
    })
    .await;
    let egress = runtime(vec![dns.address], true);
    let addresses = timeout(
        Duration::from_secs(1),
        egress.lookup_host("arrival.test", 443),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        addresses,
        vec![
            "192.0.2.1:443".parse().unwrap(),
            "[2001:db8::1]:443".parse().unwrap()
        ]
    );
    assert_eq!(
        egress
            .udp_remote_addr_for_host("arrival.test", 443)
            .await
            .unwrap(),
        addresses[0]
    );

    let v6_only = stub(|query, _| {
        (qtype_of(query) == DNS_TYPE_AAAA).then(|| {
            (
                Duration::ZERO,
                response(query, "2001:db8::1".parse().unwrap(), 60),
            )
        })
    })
    .await;
    let egress = runtime(vec![v6_only.address], true);
    let addresses = timeout(
        Duration::from_secs(3),
        egress.lookup_host("v6-only.test", 443),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(addresses, vec!["[2001:db8::1]:443".parse().unwrap()]);
}

#[tokio::test]
async fn truncated_udp_retries_tcp_and_mismatched_txid_is_ignored() {
    let dns = stub(|query, _| {
        let request = wire::decode(query).unwrap();
        assert_eq!(
            request.edns.as_ref().map(|edns| edns.max_payload()),
            Some(wire::STUB_EDNS_MAX_PAYLOAD)
        );
        let mut reply = wire::response(&request, ResponseCode::NoError);
        reply.metadata.truncation = true;
        Some((Duration::ZERO, wire::encode(&reply).unwrap()))
    })
    .await;
    let listener = TcpListener::bind(dns.address).await.unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let length = stream.read_u16().await.unwrap() as usize;
        let mut query = vec![0; length];
        stream.read_exact(&mut query).await.unwrap();
        let reply = response(&query, "192.0.2.1".parse().unwrap(), 60);
        stream.write_u16(reply.len() as u16).await.unwrap();
        stream.write_all(&reply).await.unwrap();
    });
    let mut egress = runtime(vec![dns.address], false);
    egress.config.refuse_private_destinations = true;
    let addresses = timeout(
        Duration::from_secs(1),
        egress.lookup_host("truncated.test", 80),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(addresses, vec!["192.0.2.1:80".parse().unwrap()]);
    server.await.unwrap();

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let egress = runtime(vec![socket.local_addr().unwrap()], false);
    let server = tokio::spawn(async move {
        let mut query = [0; 512];
        let (length, peer) = socket.recv_from(&mut query).await.unwrap();
        let good = response(&query[..length], "192.0.2.1".parse().unwrap(), 60);
        let mut stale = good.clone();
        stale[0] ^= 1;
        socket.send_to(&stale, peer).await.unwrap();
        socket.send_to(&good, peer).await.unwrap();
    });
    assert_eq!(egress.lookup_host("id.test", 80).await.unwrap().len(), 1);
    server.await.unwrap();
}
