use egrio_runtime::{
    CheckpointId, LeaseRequestSet, PlatformLeaseKey, PlatformLeaseState, RuntimeId,
};
use egrio_sdk::PlatformLeaseCoordinator;
use uuid::Uuid;

fn runtime(value: u128) -> RuntimeId {
    RuntimeId::from_uuid(Uuid::from_u128(value))
}
fn request(owner: RuntimeId, keys: Vec<PlatformLeaseKey>) -> LeaseRequestSet {
    LeaseRequestSet::new(owner, keys).unwrap()
}

#[test]
fn conflicting_acquire_fails_without_modifying_other_keys() {
    let coordinator = PlatformLeaseCoordinator::new();
    let first = coordinator
        .acquire_all(request(runtime(1), vec![PlatformLeaseKey::system_proxy()]))
        .unwrap();
    let conflict = coordinator
        .acquire_all(request(
            runtime(2),
            vec![
                PlatformLeaseKey::default_route(),
                PlatformLeaseKey::system_proxy(),
            ],
        ))
        .unwrap_err();
    assert_eq!(conflict.current_owner, Some(runtime(1)));
    assert_eq!(conflict.state, PlatformLeaseState::Held);
    assert_eq!(
        coordinator.status(&PlatformLeaseKey::default_route()).state,
        PlatformLeaseState::Available
    );
    assert_eq!(first.owner(), runtime(1));
}

#[test]
fn non_overlapping_leases_coexist() {
    let coordinator = PlatformLeaseCoordinator::new();
    coordinator
        .acquire_all(request(runtime(1), vec![PlatformLeaseKey::system_proxy()]))
        .unwrap();
    coordinator
        .acquire_all(request(runtime(2), vec![PlatformLeaseKey::default_route()]))
        .unwrap();
    assert_eq!(
        coordinator.status(&PlatformLeaseKey::system_proxy()).owner,
        Some(runtime(1))
    );
    assert_eq!(
        coordinator.status(&PlatformLeaseKey::default_route()).owner,
        Some(runtime(2))
    );
}

#[test]
fn shrink_releases_only_removed_keys() {
    let coordinator = PlatformLeaseCoordinator::new();
    let grant = coordinator
        .acquire_all(request(
            runtime(3),
            vec![
                PlatformLeaseKey::default_route(),
                PlatformLeaseKey::system_proxy(),
            ],
        ))
        .unwrap();

    let replacement = coordinator.shrink(&grant, vec![PlatformLeaseKey::default_route()]);

    assert_eq!(replacement.keys(), &[PlatformLeaseKey::default_route()]);
    assert_eq!(
        coordinator.status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::Available
    );
    assert_eq!(
        coordinator.status(&PlatformLeaseKey::default_route()).state,
        PlatformLeaseState::Held
    );
    coordinator.release(&replacement);
}

#[test]
fn expand_conflicts_atomically_and_returns_union_grant() {
    let coordinator = PlatformLeaseCoordinator::new();
    let grant = coordinator
        .acquire_all(request(runtime(4), vec![PlatformLeaseKey::system_dns()]))
        .unwrap();
    let blocker = coordinator
        .acquire_all(request(runtime(5), vec![PlatformLeaseKey::system_proxy()]))
        .unwrap();

    let conflict = coordinator
        .expand(
            &grant,
            request(
                runtime(4),
                vec![
                    PlatformLeaseKey::default_route(),
                    PlatformLeaseKey::system_dns(),
                    PlatformLeaseKey::system_proxy(),
                ],
            ),
        )
        .unwrap_err();
    assert_eq!(conflict.requested, PlatformLeaseKey::system_proxy());
    assert_eq!(grant.keys(), &[PlatformLeaseKey::system_dns()]);
    assert_eq!(
        coordinator.status(&PlatformLeaseKey::default_route()).state,
        PlatformLeaseState::Available
    );

    coordinator.release(&blocker);
    let replacement = coordinator
        .expand(
            &grant,
            request(
                runtime(4),
                vec![
                    PlatformLeaseKey::default_route(),
                    PlatformLeaseKey::system_dns(),
                ],
            ),
        )
        .unwrap();

    assert_eq!(
        replacement.keys(),
        &[
            PlatformLeaseKey::system_dns(),
            PlatformLeaseKey::default_route(),
        ]
    );
}

#[test]
fn shrink_discards_newly_reserved_keys_after_expand() {
    let coordinator = PlatformLeaseCoordinator::new();
    let original = coordinator
        .acquire_all(request(runtime(6), vec![PlatformLeaseKey::system_proxy()]))
        .unwrap();
    let expanded = coordinator
        .expand(
            &original,
            request(
                runtime(6),
                vec![
                    PlatformLeaseKey::system_proxy(),
                    PlatformLeaseKey::default_route(),
                ],
            ),
        )
        .unwrap();

    let restored = coordinator.shrink(&expanded, vec![PlatformLeaseKey::system_proxy()]);

    assert_eq!(restored.keys(), &[PlatformLeaseKey::system_proxy()]);
    assert_eq!(
        coordinator.status(&PlatformLeaseKey::default_route()).state,
        PlatformLeaseState::Available
    );
    assert_eq!(
        coordinator.status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::Held
    );
}

#[test]
fn dropping_a_grant_does_not_release_it() {
    let coordinator = PlatformLeaseCoordinator::new();
    {
        let _grant = coordinator
            .acquire_all(request(runtime(1), vec![PlatformLeaseKey::system_dns()]))
            .unwrap();
    }
    assert_eq!(
        coordinator.status(&PlatformLeaseKey::system_dns()).state,
        PlatformLeaseState::Held
    );
}

#[test]
fn release_makes_the_key_available_again() {
    let coordinator = PlatformLeaseCoordinator::new();
    let grant = coordinator
        .acquire_all(request(runtime(1), vec![PlatformLeaseKey::kill_switch()]))
        .unwrap();
    coordinator.release(&grant);
    assert_eq!(
        coordinator.status(&PlatformLeaseKey::kill_switch()).state,
        PlatformLeaseState::Available
    );
    coordinator
        .acquire_all(request(runtime(2), vec![PlatformLeaseKey::kill_switch()]))
        .unwrap();
}

#[test]
fn recovery_required_blocks_until_recovery_release() {
    let coordinator = PlatformLeaseCoordinator::new();
    let grant = coordinator
        .acquire_all(request(runtime(1), vec![PlatformLeaseKey::system_proxy()]))
        .unwrap();
    let checkpoint = CheckpointId::from_uuid(Uuid::from_u128(20));
    coordinator.mark_recovery_required(&grant, checkpoint);
    let conflict = coordinator
        .acquire_all(request(runtime(2), vec![PlatformLeaseKey::system_proxy()]))
        .unwrap_err();
    assert_eq!(conflict.state, PlatformLeaseState::RecoveryRequired);
    assert_eq!(conflict.checkpoint_id, Some(checkpoint));
    coordinator.begin_recovery(&grant);
    coordinator.begin_recovery(&grant);
    coordinator.release(&grant);
    coordinator
        .acquire_all(request(runtime(2), vec![PlatformLeaseKey::system_proxy()]))
        .unwrap();
}
