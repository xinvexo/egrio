//! Public capture replacement is fallible; profile-only updates retain the
//! immutable link contract. These tests create no OS capture or network state.
use super::*;

fn capture(mtu: u32) -> NativeCoreCaptureConfig {
    NativeCoreCaptureConfig {
        mtu,
        ..NativeCoreCaptureConfig::default()
    }
}

fn assert_unchanged(core: &NativeCoreDevice, original: &Arc<RuntimeSnapshot>, epoch: u64) {
    assert!(Arc::ptr_eq(&core.inner.snapshot.load_full(), original));
    assert_eq!(core.capture_mtu(), 1420);
    assert_eq!(core.policy_epoch(), epoch);
}

#[test]
fn apply_config_rejects_bad_or_changed_mtu_before_plain_core_publication() {
    let device = NativeCoreDevice::compile_with_capture(&direct_profile(), capture(1420));
    let original = device.inner.snapshot.load_full();
    let epoch = device.policy_epoch();
    let mut next = direct_profile();
    next.id = "must-not-publish".into();
    for mtu in [0, 1279, 65536, 1280, 1500] {
        let error = device
            .apply_config(&next, NativeCoreEgressConfig::default(), capture(mtu))
            .expect_err("device must reject invalid or changed capture MTU");
        assert!(error.contains("MTU"));
        if (1280..=65535).contains(&mtu) {
            assert!(error.contains("new Core device"));
        }
        assert_unchanged(&device, &original, epoch);
        assert!(device.packet_tcp_engine().is_none());
    }
    next.id = "same-mtu-published".into();
    device
        .apply_config(&next, NativeCoreEgressConfig::default(), capture(1420))
        .expect("same-MTU configuration remains replaceable");
    assert_eq!(
        device.inner.snapshot.load().profile_id.as_ref(),
        "same-mtu-published"
    );
    assert_eq!(device.capture_mtu(), 1420);
    assert_eq!(device.policy_epoch(), epoch + 1);
    device.close();
}

#[tokio::test]
async fn public_apply_config_cannot_diverge_from_an_already_running_tcp_engine() {
    let core = NativeCoreDevice::compile_with_capture(&reject_all_profile(), capture(1420));
    let mut client = CapturedTcpClient::start(
        &core,
        Ipv4Addr::new(10, 0, 0, 2),
        54321,
        Ipv4Addr::new(198, 51, 100, 7),
        443,
    );
    // Drive a SYN into the pump and observe its SYN|ACK, rather than
    // treating a created engine as a running stack. The profile rejects
    // every route, so this creates no OS egress socket.
    client.send(1234, 0, 0x02, &[]);
    let syn_ack = client
        .recv_until(|packet| captured_tcp_flags(packet) & 0x12 == 0x12)
        .await;
    assert!(syn_ack.len() <= 1420);
    let tcp = core
        .ensure_packet_tcp(PacketQueue::ONLY)
        .expect("the pump created the TCP engine");
    let original = core.inner.snapshot.load_full();
    let epoch = core.policy_epoch();
    for mtu in [0, 1279, 65536, 1280, 1500] {
        assert!(core
            .apply_config(&reject_all_profile(), Default::default(), capture(mtu))
            .is_err());
        assert_unchanged(&core, &original, epoch);
        let active = core.ensure_packet_tcp(PacketQueue::ONLY).unwrap();
        assert!(
            Arc::ptr_eq(&active, &tcp),
            "rejected MTU must not retire the running TCP engine"
        );
    }
    let mut next = direct_profile();
    next.id = "running-stack-same-mtu".into();
    core.apply_config(&next, Default::default(), capture(1420))
        .unwrap();
    assert_eq!(core.capture_mtu(), 1420);
    assert_eq!(core.inner.snapshot.load().profile_id.as_ref(), next.id);
    assert_eq!(core.policy_epoch(), epoch + 1);
    assert!(core.ensure_packet_tcp(PacketQueue::ONLY).is_some());
    core.close();
}
