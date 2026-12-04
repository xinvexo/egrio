//! The packet pump's captured TCP when the capture ends and when a cutover
//! ends its flows.

use super::pump_udp::{ChannelPacketDevice, CLIENT};
use super::*;

const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// The next TCP segment the pump writes.
async fn next_tcp(written: &mut tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) -> Vec<u8> {
    loop {
        let packet = timeout(Duration::from_secs(5), written.recv())
            .await
            .expect("the pump writes a segment")
            .expect("the pump is running");
        if packet.get(9) == Some(&6) {
            return packet;
        }
    }
}

/// Stopping the pump, as turning TUN off does, resets a captured flow toward
/// its client before the device goes, at the number the client expects, and
/// fails the flow's relay so its upstream connection ends too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ending_capture_resets_its_flows_toward_their_clients() {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = upstream.local_addr().unwrap();
    let (accepted, accepted_rx) = oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        let _ = accepted.send(());
        let mut buffer = [0_u8; 64];
        // Held open until the relay closes its side.
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    });

    let core = Arc::new(NativeCoreDevice::compile(&direct_profile()));
    let (mut device, inject, mut written) = ChannelPacketDevice::new();
    let stop = CancellationToken::new();
    let pump = tokio::spawn({
        let core = Arc::clone(&core);
        let stop = stop.clone();
        async move {
            core.run_packet_queue(PacketQueue::ONLY, &mut device, stop)
                .await
        }
    });
    let segment = |seq, ack, flags| {
        captured_ipv4_tcp_packet(
            CLIENT,
            Ipv4Addr::LOCALHOST,
            53200,
            target.port(),
            seq,
            ack,
            flags,
            &[],
        )
        .into()
    };
    inject.send(segment(1000, 0, SYN)).unwrap();
    let syn_ack = next_tcp(&mut written).await;
    assert_eq!(captured_tcp_flags(&syn_ack), SYN | ACK);
    let server = captured_tcp_sequence_number(&syn_ack).wrapping_add(1);
    inject.send(segment(1001, server, ACK)).unwrap();
    timeout(Duration::from_secs(5), accepted_rx)
        .await
        .expect("the relay reaches the upstream")
        .unwrap();

    stop.cancel();
    let report = pump.await.unwrap();
    assert!(report.shutdown_requested);
    let mut reset = None;
    while let Ok(packet) = written.try_recv() {
        if packet.get(9) == Some(&6) && captured_tcp_flags(&packet) & RST != 0 {
            reset = Some(packet);
        }
    }
    let reset = reset.expect("the client gets a reset before the device goes");
    assert_eq!(captured_tcp_flags(&reset), RST | ACK);
    assert_eq!(captured_tcp_sequence_number(&reset), server);
    assert_eq!(captured_tcp_ack_number(&reset), 1001);
    timeout(Duration::from_secs(5), upstream_task)
        .await
        .expect("the upstream connection ends with the flow")
        .unwrap();
    core.close();
}

/// Replacing the whole profile, as switching the active profile does, resets
/// a captured flow toward its client at once, though the client sends nothing
/// the engine could answer (it waits for the upstream), fails the flow's
/// relay so its upstream connection ends too, and leaves the capture's engine
/// to take the client's next connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_profile_resets_a_waiting_flow_toward_its_client() {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = upstream.local_addr().unwrap();
    let (accepted, accepted_rx) = oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        let _ = accepted.send(());
        let mut buffer = [0_u8; 64];
        // Held open until the relay closes its side.
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    });

    let core = Arc::new(NativeCoreDevice::compile(&direct_profile()));
    let (mut device, inject, mut written) = ChannelPacketDevice::new();
    let stop = CancellationToken::new();
    let pump = tokio::spawn({
        let core = Arc::clone(&core);
        let stop = stop.clone();
        async move {
            core.run_packet_queue(PacketQueue::ONLY, &mut device, stop)
                .await
        }
    });
    let segment = |port, seq, ack, flags| {
        captured_ipv4_tcp_packet(
            CLIENT,
            Ipv4Addr::LOCALHOST,
            port,
            target.port(),
            seq,
            ack,
            flags,
            &[],
        )
        .into()
    };
    inject.send(segment(53200, 1000, 0, SYN)).unwrap();
    let syn_ack = next_tcp(&mut written).await;
    assert_eq!(captured_tcp_flags(&syn_ack), SYN | ACK);
    let server = captured_tcp_sequence_number(&syn_ack).wrapping_add(1);
    inject.send(segment(53200, 1001, server, ACK)).unwrap();
    timeout(Duration::from_secs(5), accepted_rx)
        .await
        .expect("the relay reaches the upstream")
        .unwrap();
    let engine = core.packet_tcp_engine().expect("the capture's engine");

    let mut another = direct_profile();
    another.id = "another-profile".into();
    core.apply_profile(&another);

    let reset = next_tcp(&mut written).await;
    assert_eq!(captured_tcp_flags(&reset), RST | ACK);
    assert_eq!(captured_tcp_sequence_number(&reset), server);
    assert_eq!(captured_tcp_ack_number(&reset), 1001);
    timeout(Duration::from_secs(5), upstream_task)
        .await
        .expect("the upstream connection ends with the flow")
        .unwrap();

    assert!(
        Arc::ptr_eq(&engine, &core.packet_tcp_engine().unwrap()),
        "the capture keeps its engine"
    );
    inject.send(segment(53201, 5000, 0, SYN)).unwrap();
    let syn_ack = next_tcp(&mut written).await;
    assert_eq!(captured_tcp_flags(&syn_ack), SYN | ACK);
    assert_eq!(captured_tcp_ack_number(&syn_ack), 5001);

    stop.cancel();
    pump.await.unwrap();
    core.close();
}

/// An upstream that sent its whole answer and closed leaves the relay
/// nothing to do but wait for the client's end. When that wait runs out the
/// answer may still be on its way to a client slower than the upstream: the
/// engine holds what the client has not acknowledged. Ending the wait must
/// leave that delivery alone, not reset the flow under it.
#[tokio::test]
async fn a_download_whose_upstream_closed_reaches_a_slow_client_whole() {
    const FIN: u8 = 0x01;
    let response: Vec<u8> = (0..48 * 1024_u32).map(|i| (i % 251) as u8).collect();
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = upstream.local_addr().unwrap();
    let (answered, answered_rx) = oneshot::channel();
    let upstream_task = tokio::spawn({
        let response = response.clone();
        async move {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let mut request = [0_u8; 3];
            stream.read_exact(&mut request).await.unwrap();
            stream.write_all(&response).await.unwrap();
            stream.shutdown().await.unwrap();
            let _ = answered.send(());
            // Held open until the relay closes its side.
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest).await;
        }
    });

    let core = Arc::new(NativeCoreDevice::compile(&direct_profile()));
    let (mut device, inject, mut written) = ChannelPacketDevice::new();
    let stop = CancellationToken::new();
    let pump = tokio::spawn({
        let core = Arc::clone(&core);
        let stop = stop.clone();
        async move {
            core.run_packet_queue(PacketQueue::ONLY, &mut device, stop)
                .await
        }
    });
    let segment = |seq, ack, flags, payload: &[u8]| {
        captured_ipv4_tcp_packet(
            CLIENT,
            Ipv4Addr::LOCALHOST,
            53210,
            target.port(),
            seq,
            ack,
            flags,
            payload,
        )
        .into()
    };
    inject.send(segment(1000, 0, SYN, &[])).unwrap();
    let syn_ack = next_tcp(&mut written).await;
    assert_eq!(captured_tcp_flags(&syn_ack), SYN | ACK);
    let mut expected = captured_tcp_sequence_number(&syn_ack).wrapping_add(1);
    inject.send(segment(1001, expected, ACK, b"req")).unwrap();

    // The upstream answers and closes; the relay hands the engine all of it.
    // The client acknowledges none of it yet.
    timeout(Duration::from_secs(5), answered_rx)
        .await
        .expect("the upstream answers")
        .unwrap();
    let registry = &core.inner.sessions.registry;
    for _ in 0..400 {
        let relayed = registry.snapshot();
        if relayed.len() == 1 && relayed[0].download_bytes == response.len() as u64 {
            break;
        }
        sleep(Duration::from_millis(5)).await;
    }
    let_pass(crate::relay::RELAY_HALF_CLOSE_TIMEOUT + Duration::from_secs(1)).await;
    for _ in 0..400 {
        if registry.counters().active == 0 {
            break;
        }
        sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(registry.counters().active, 0, "the relay stopped waiting");

    // Now the client takes what it is sent, acknowledging as it goes.
    let mut received = Vec::new();
    let mut ended = false;
    while !ended {
        let packet = next_tcp(&mut written).await;
        let flags = captured_tcp_flags(&packet);
        assert_eq!(flags & RST, 0, "the flow is not reset under its delivery");
        let payload = captured_tcp_payload(&packet);
        if captured_tcp_sequence_number(&packet) == expected {
            received.extend_from_slice(payload);
            expected = expected.wrapping_add(payload.len() as u32);
            if flags & FIN != 0 {
                expected = expected.wrapping_add(1);
                ended = true;
            }
        }
        if !payload.is_empty() || flags & FIN != 0 {
            inject.send(segment(1004, expected, ACK, &[])).unwrap();
        }
    }
    assert_eq!(received.len(), response.len());
    assert!(received == response, "the client has the whole answer");
    timeout(Duration::from_secs(5), upstream_task)
        .await
        .expect("the upstream connection ended with the relay")
        .unwrap();

    stop.cancel();
    pump.await.unwrap();
    core.close();
}
