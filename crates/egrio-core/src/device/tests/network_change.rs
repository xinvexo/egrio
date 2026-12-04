use super::*;
use crate::egress::EgressNetwork;
use crate::{EgressBinding, EgressSocketContext, EgressSocketDescriptor};

/// A guard whose network the test changes.
#[derive(Debug)]
struct NetworkGuard(tokio::sync::watch::Sender<EgressNetwork>);

impl EgressSocketGuard for NetworkGuard {
    fn protect_socket(
        &self,
        _: EgressSocketDescriptor,
        _: EgressSocketContext,
    ) -> Result<EgressBinding, String> {
        Ok(EgressBinding::unbound())
    }

    fn network(&self) -> Option<tokio::sync::watch::Receiver<EgressNetwork>> {
        Some(self.0.subscribe())
    }
}

fn network(addresses: &[(u32, &str)]) -> EgressNetwork {
    EgressNetwork {
        ipv4_uplink: addresses.first().map(|(index, _)| *index),
        ipv6_uplink: None,
        addresses: addresses
            .iter()
            .map(|(index, ip)| (*index, ip.parse().unwrap()))
            .collect(),
        link_generations: Vec::new(),
    }
}

#[tokio::test]
async fn a_published_network_change_ends_stranded_connections_and_resets_health() {
    let feed = tokio::sync::watch::Sender::new(network(&[(2, "192.0.2.10"), (3, "198.51.100.20")]));
    let core = NativeCoreDevice::from_start_inputs(crate::CoreStartInputs {
        profile: select_group_profile(),
        egress: Default::default(),
        egress_socket_guard: Some(Arc::new(NetworkGuard(feed.clone()))),
        capture: Default::default(),
        flow_scanner: None,
        fake_ip_mappings: None,
    });
    let registry = &core.inner.sessions.registry;
    let session = |target: &str, interface: u32, local: &str| {
        let session = registry.register("test", None, target.into()).unwrap();
        session.set_egress(EgressBinding {
            interface_index: Some(interface),
            local_address: Some(local.parse().unwrap()),
        });
        session
    };
    let wired = session("a.example:443", 2, "192.0.2.10");
    let wifi = session("b.example:443", 3, "198.51.100.20");
    let state = &core.inner.sessions.group_state;
    state.record_probe_success("NodeB", Duration::from_millis(42));
    let handle = core.spawn_health_probe_loop().expect("probe loop");
    timeout(Duration::from_secs(2), async {
        while feed.receiver_count() == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the probe loop takes the network feed");

    // Wi-Fi moves to the top: nothing is stranded, the uplink moved.
    feed.send_modify(|network| network.ipv4_uplink = Some(3));
    timeout(Duration::from_secs(2), async {
        while state.probe_ewma_micros("NodeB").is_some() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("old-network latency history is cleared");
    assert!(!wired.cancellation().is_cancelled());

    // The cable comes out.
    feed.send_replace(network(&[(3, "198.51.100.20")]));
    timeout(Duration::from_secs(2), wired.cancellation().cancelled())
        .await
        .expect("the connection on the lost link ends");
    assert!(!wifi.cancellation().is_cancelled());

    core.close();
    timeout(Duration::from_secs(3), handle)
        .await
        .expect("probe loop exits after close")
        .expect("probe task joins cleanly");
}

/// The answers the old network's resolvers gave go with it. One name is
/// answered differently by two networks -- an inside address at the office,
/// the public one at home -- and the office's answer would otherwise stand
/// at home until its TTL ran out.
#[tokio::test]
async fn a_network_change_forgets_the_answers_of_the_old_networks_resolvers() {
    let resolver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind the resolver");
    let resolver_addr = resolver.local_addr().expect("resolver addr");
    let (office, home) = (Ipv4Addr::new(10, 1, 2, 3), Ipv4Addr::new(203, 0, 113, 7));
    let answers = tokio::spawn(async move {
        for answer in [office, home] {
            let mut query = [0_u8; 512];
            let (len, peer) = resolver.recv_from(&mut query).await.expect("a query");
            let request = hickory_proto::op::Message::from_vec(&query[..len]).expect("a DNS query");
            let name = request.queries.first().expect("a question").name().clone();
            let mut reply =
                crate::dns::wire::response(&request, hickory_proto::op::ResponseCode::NoError);
            reply.add_answer(hickory_proto::rr::Record::from_rdata(
                name,
                60,
                hickory_proto::rr::RData::A(hickory_proto::rr::rdata::A(answer)),
            ));
            resolver
                .send_to(&reply.to_vec().expect("the answer encodes"), peer)
                .await
                .expect("send the answer");
        }
    });
    let core = NativeCoreDevice::compile_with_egress(
        &select_group_profile(),
        NativeCoreEgressConfig {
            dns_servers: vec![resolver_addr],
            ..Default::default()
        },
    );
    let lookup = || async {
        core.pinned_runtime()
            .dns_service()
            .resolve_family(
                "git.corp.example",
                443,
                false,
                crate::dns::service::QueryPurpose::DirectTarget,
                Default::default(),
            )
            .await
            .expect("the name resolves")
    };
    assert_eq!(lookup().await, [SocketAddr::from((office, 443))]);
    assert_eq!(
        lookup().await,
        [SocketAddr::from((office, 443))],
        "the answer is kept while the network stands"
    );

    core.apply_network_change(&crate::egress::NetworkChange::default());

    assert_eq!(lookup().await, [SocketAddr::from((home, 443))]);
    answers.await.expect("the resolver task");
}
