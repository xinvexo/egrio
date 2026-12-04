#[cfg(target_os = "macos")]
mod app_identity;
mod attestation;
#[cfg(target_os = "macos")]
mod background_activity;
#[cfg(target_os = "macos")]
mod code_signing;
mod dns_snapshot;
mod egress;
mod egress_binding;
#[cfg(target_os = "macos")]
mod network_monitor;
#[cfg(target_os = "macos")]
mod process_attribution;
mod runtime_system_proxy;
mod service_layout;
mod system_proxy;
mod tun;

#[cfg(target_os = "macos")]
pub use app_identity::resolve_app_display_identities;
pub use attestation::{
    generate_ed25519_seed, macos_trusted_public_keys, macos_trusted_public_keys_list,
    parse_ed25519_seed_hex, release_version_allows_update, sha256_bytes, MacosPublisherAttestation,
    MACOS_PUBLISHER_PUBLIC_KEY, MAX_ATTESTATION_FILE_BYTES,
};
#[cfg(target_os = "macos")]
pub use background_activity::{promote_core_worker_qos, MacosRuntimeBackgroundActivity};
#[cfg(target_os = "macos")]
pub use code_signing::{
    macos_attest_bundle, macos_daemon_disabled_in_login_items, macos_daemon_job_is_loaded,
    macos_effective_uid_is_root, macos_process_team_identifier, macos_read_bundle_attestation,
    macos_real_uid, macos_static_team_identifier, macos_verify_audit_token_guest,
    macos_verify_bundle_attestation, macos_verify_static_adhoc_code, MacosVerifiedCode,
    MACOS_AUDIT_TOKEN_BYTES,
};
pub use egress::MacosPhysicalEgress;
pub use egress_binding::{MacosEgressInterfaceBinder, MacosTunEgress};
#[cfg(target_os = "macos")]
pub use process_attribution::MacosFlowScanner;
pub use runtime_system_proxy::system_proxy_session;
pub use service_layout::{
    macos_adhoc_client_requirement, macos_daemon_plist, macos_daemon_plist_executable,
    macos_service_allowed_uids, macos_service_allowed_uids_list, macos_team_client_requirement,
    MACOS_APP_IDENTIFIER, MACOS_BUNDLE_ATTESTATION_REL_PATH, MACOS_DAEMON_ALLOWED_UIDS,
    MACOS_DAEMON_EXECUTABLE, MACOS_DAEMON_PLIST_PATH, MACOS_DAEMON_TRUSTED_KEYS,
    MACOS_SERVICE_ATTEST_COMMAND, MACOS_SERVICE_BUNDLE_PROGRAM, MACOS_SERVICE_INSTALL_COMMAND,
    MACOS_SERVICE_LABEL, MACOS_SERVICE_PLIST, MACOS_SERVICE_RUN_COMMAND, MACOS_SERVICE_SOCKET,
    MACOS_SERVICE_UNINSTALL_COMMAND,
};
pub use system_proxy::system_proxy_status;
pub use tun::{macos_tun_core_capture_config, macos_tun_reserved_addresses, MACOS_TUN_MTU};
#[cfg(target_os = "macos")]
pub use tun::{MacosTunDevice, MacosTunOpen, MacosTunSession};
