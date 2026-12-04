//! The Windows host: TUN mode through the privileged `egrio-service`, the
//! system proxy in this process, and Core egress bound to the physical
//! uplink while the TUN layer is active.
use std::sync::Arc;

use egrio_platform::CaptureLayers;
use egrio_platform_windows::{windows_runtime_interface_dns_servers, WindowsWintunConfig};
use egrio_runtime::{
    CheckpointStore, CoreConfigSource, DnsSettings, FirewallSettings, PacketCaptureSettings,
    PacketCaptureSource, RouteSettings, Runtime, RuntimeCoreSpec, RuntimeId, RuntimePlatformSpec,
    RuntimeSpec,
};
use egrio_sdk::{EgrioSdk, WindowsServiceConfig};

use super::{
    core_listener_system_proxy_spec, core_start_inputs, DesktopHost, DesktopRuntime,
    PreparedCoreConfiguration, ProbeEgress,
};

const WINDOWS_RUNTIME_ID: RuntimeId = RuntimeId::from_uuid(uuid::Uuid::from_u128(
    0x436c_6173_6858_5769_6e52_756e_7469_6d65,
));

type SystemProxyEvents =
    tokio::sync::mpsc::UnboundedReceiver<egrio_platform_windows::WindowsSystemProxyGuardEvent>;

pub struct Host {
    checkpoints: Arc<dyn CheckpointStore>,
    configuration: Arc<PreparedCoreConfiguration>,
    /// Runtime startup and standalone probes share the same physical uplink.
    /// Checkpoint recovery can run without reading the current Wintun settings.
    context: tokio::sync::OnceCell<Context>,
    system_proxy: Arc<egrio_platform::SystemProxySession>,
    system_proxy_events: std::sync::Mutex<Option<SystemProxyEvents>>,
}

struct Context {
    sdk: EgrioSdk,
    tun_egress: Arc<egrio_platform_windows::WindowsTunEgress>,
    wintun_config: WindowsWintunConfig,
}

/// TUN shapes no Core input: its physical resolvers and IPv6 posture reach
/// Core egress through the binder while the TUN layer is active. The flow
/// scanner attributes system-proxy and TUN connections alike.
#[derive(Debug)]
struct WindowsRuntimeCoreConfig {
    configuration: Arc<PreparedCoreConfiguration>,
    tun_egress: Arc<egrio_platform_windows::WindowsTunEgress>,
}

impl CoreConfigSource for WindowsRuntimeCoreConfig {
    fn load(&self) -> Result<egrio_core::CoreStartInputs, String> {
        core_start_inputs(
            &self.configuration,
            self.tun_egress.core_capture_config(),
            Arc::new(egrio_platform_windows::WindowsEgressInterfaceBinder::new(
                Arc::clone(&self.tun_egress),
            )),
            Arc::new(egrio_platform_windows::WindowsFlowScanner::default()),
        )
    }
}

impl Host {
    pub(super) fn new(
        checkpoints: &Arc<dyn CheckpointStore>,
        configuration: &Arc<PreparedCoreConfiguration>,
    ) -> Result<Self, String> {
        let (events_tx, events_rx) = tokio::sync::mpsc::unbounded_channel();
        Ok(Self {
            checkpoints: checkpoints.clone(),
            configuration: configuration.clone(),
            context: tokio::sync::OnceCell::new(),
            system_proxy: Arc::new(egrio_platform_windows::system_proxy_session(Some(
                events_tx,
            ))),
            system_proxy_events: std::sync::Mutex::new(Some(events_rx)),
        })
    }

    fn context(&self) -> Result<&Context, String> {
        self.context
            .get()
            .ok_or_else(|| "Windows Runtime context is not initialized".into())
    }

    async fn prepare_context(&self) -> Result<&Context, String> {
        self.context
            .get_or_try_init(|| async {
                let wintun_config = egrio_platform_windows::windows_wintun_config_from_env()?;
                let tun_egress = Arc::new(egrio_platform_windows::WindowsTunEgress::new(
                    wintun_config.clone(),
                ));
                let sdk = EgrioSdk::builder()
                    .checkpoint_store(self.checkpoints.clone())
                    .system_proxy(self.system_proxy.clone())
                    .core_config(Arc::new(WindowsRuntimeCoreConfig {
                        configuration: self.configuration.clone(),
                        tun_egress: tun_egress.clone(),
                    }))
                    .windows_service(windows_service_config(tun_egress.clone()))
                    .build()
                    .map_err(|error| error.to_string())?;
                Ok(Context {
                    sdk,
                    tun_egress,
                    wintun_config,
                })
            })
            .await
    }
}

/// The privileged service applies TUN mode's capabilities. While TUN is off,
/// dials go out unbound so the system proxy does not bypass another VPN, so
/// turning TUN on must cut over any live unbound UDP sockets.
impl DesktopHost for Host {
    type Activity = Option<egrio_platform_windows::FineTimerResolution>;

    fn begin_activity() -> Self::Activity {
        match egrio_platform_windows::FineTimerResolution::hold() {
            Ok(timer) => Some(timer),
            Err(error) => {
                log::warn!("failed to hold 1 ms Windows timer resolution: {error}");
                None
            }
        }
    }

    fn take_unprotected_dials(&self) -> bool {
        self.context
            .get()
            .is_some_and(|context| context.tun_egress.take_unbound())
    }

    async fn create_runtime(&self) -> Result<Arc<Runtime>, String> {
        let context = self.prepare_context().await?;
        context
            .sdk
            .create_runtime(windows_runtime_spec(
                CaptureLayers::NONE,
                &context.wintun_config,
            )?)
            .await
            .map_err(|error| error.to_string())
    }

    fn runtime_spec(&self, layers: CaptureLayers) -> Result<RuntimeSpec, String> {
        windows_runtime_spec(layers, &self.context()?.wintun_config)
    }

    fn default_capture_mtu(&self) -> Result<u32, String> {
        Ok(self.context()?.wintun_config.mtu.into())
    }

    async fn recover_unresolved(&self) -> Result<(), String> {
        // Recovery only consumes persisted capability checkpoints. Do not
        // initialize the Core or read Wintun settings from the configuration store.
        let sdk = EgrioSdk::builder()
            .checkpoint_store(self.checkpoints.clone())
            .system_proxy(self.system_proxy.clone())
            .windows_service(windows_service_config(Arc::default()))
            .build()
            .map_err(|error| error.to_string())?;
        sdk.recover_unresolved()
            .await
            .map(drop)
            .map_err(|error| error.to_string())
    }

    /// Binds standalone probes to the physical uplink and its resolvers while
    /// TUN is active so probing a node of an inactive profile bypasses Wintun.
    async fn standalone_probe_egress(&self) -> Result<ProbeEgress, String> {
        let context = self.prepare_context().await?;
        let guard: Arc<dyn egrio_core::EgressSocketGuard> = Arc::new(
            egrio_platform_windows::WindowsEgressInterfaceBinder::for_probe(Arc::clone(
                &context.tun_egress,
            )),
        );
        Ok((Default::default(), Some(guard)))
    }
}

impl DesktopRuntime {
    pub fn take_windows_system_proxy_events(&self) -> Option<SystemProxyEvents> {
        self.host
            .system_proxy_events
            .lock()
            .expect("Windows system proxy event receiver mutex")
            .take()
    }
}

fn windows_service_config(
    tun_egress: Arc<egrio_platform_windows::WindowsTunEgress>,
) -> WindowsServiceConfig {
    WindowsServiceConfig {
        runtime_id: WINDOWS_RUNTIME_ID,
        service_name: egrio_platform_windows::windows_service_name(),
        tun_egress,
    }
}

/// While the tunnel runs, the kill switch lets what leaves outside it through
/// (another VPN's own connections), but to fake IPs; it blocks everything
/// once the tunnel is gone.
fn windows_runtime_spec(
    layers: CaptureLayers,
    config: &WindowsWintunConfig,
) -> Result<RuntimeSpec, String> {
    let tun = layers.tun;
    let dns = if tun {
        Some(DnsSettings {
            servers: windows_runtime_interface_dns_servers(config),
            search_domains: Vec::new(),
        })
    } else {
        None
    };
    RuntimeSpec::with_core(
        WINDOWS_RUNTIME_ID,
        // A taken or reserved mixed-port gives way to a free one; the
        // app warns (see `ListenerFallback`).
        Some(RuntimeCoreSpec {
            listen_port_fallback: true,
            ..RuntimeCoreSpec::default()
        }),
        RuntimePlatformSpec {
            packet_capture: tun.then_some(PacketCaptureSettings {
                source: PacketCaptureSource::Tun,
                mtu: config.mtu.into(),
                install_default_route: false,
                install_dns: false,
                excluded_prefixes: Vec::new(),
                fake_ip_prefixes: Vec::new(),
            }),
            system_proxy: layers.system_proxy.then(core_listener_system_proxy_spec),
            route: tun.then_some(RouteSettings {
                default_route: config.route_all,
                excluded_prefixes: Vec::new(),
            }),
            dns,
            firewall: tun.then_some(FirewallSettings {
                kill_switch: true,
                allow_lan: true,
                excluded_prefixes: Vec::new(),
                fake_ip_prefixes: Vec::new(),
            }),
        },
    )
    .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use egrio_platform_windows::WindowsIpv6Policy;

    use super::super::spec_capture_layers;
    use super::*;

    #[test]
    fn windows_layers_map_to_their_runtime_capabilities() {
        let config = WindowsWintunConfig::default();
        for (system_proxy, tun) in [(false, false), (true, false), (false, true), (true, true)] {
            let spec = windows_runtime_spec(CaptureLayers { system_proxy, tun }, &config).unwrap();
            assert_eq!(spec.id, WINDOWS_RUNTIME_ID);
            assert!(spec.core.is_some());
            assert_eq!(spec.platform.system_proxy.is_some(), system_proxy);
            assert_eq!(spec.platform.packet_capture.is_some(), tun);
            assert_eq!(spec.platform.route.is_some(), tun);
            assert_eq!(spec.platform.dns.is_some(), tun);
            assert_eq!(
                spec.platform.firewall,
                tun.then_some(FirewallSettings {
                    kill_switch: true,
                    allow_lan: true,
                    excluded_prefixes: Vec::new(),
                    fake_ip_prefixes: Vec::new(),
                })
            );
            assert_eq!(
                spec_capture_layers(&spec),
                CaptureLayers { system_proxy, tun }
            );
        }
    }

    /// The spec names the configured resolvers whatever the IPv6 policy:
    /// the packet session adds the IPv6 virtual resolver when it tunnels
    /// IPv6, so the spec reads the same before the session and all through
    /// it.
    #[test]
    fn windows_tun_asks_for_the_configured_interface_resolvers() {
        for ipv6_policy in [
            WindowsIpv6Policy::Auto,
            WindowsIpv6Policy::Tunnel,
            WindowsIpv6Policy::Block,
        ] {
            let config = WindowsWintunConfig {
                ipv6_policy,
                ..WindowsWintunConfig::default()
            };
            let spec = windows_runtime_spec(
                CaptureLayers {
                    system_proxy: false,
                    tun: true,
                },
                &config,
            )
            .unwrap();

            assert_eq!(
                spec.platform.dns.unwrap().servers,
                vec!["10.255.255.2".parse::<std::net::IpAddr>().unwrap()]
            );
        }
    }

    #[tokio::test]
    async fn passive_windows_core_reads_do_not_initialize_the_runtime() {
        let directory =
            std::env::temp_dir().join(format!("egrio-desktop-runtime-{}", uuid::Uuid::new_v4()));
        let sdk = DesktopRuntime::with_checkpoint_directory(directory.clone()).unwrap();

        assert!(sdk
            .traffic_telemetry_since(Default::default())
            .await
            .is_none());
        assert!(sdk.core_status().is_none());
        assert!(sdk.traffic_volume().is_none());
        assert_eq!(sdk.capture_layers(), CaptureLayers::NONE);
        assert!(sdk
            .evaluate_core_route(&egrio_core::RouteMatchInput::default())
            .await
            .unwrap()
            .is_none());
        assert!(!sdk.apply_active_profile().await.unwrap());
        assert!(sdk.host.context.get().is_none());
        assert!(sdk.runtime.get().is_none());

        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn windows_system_proxy_guard_events_have_one_host_consumer() {
        let directory =
            std::env::temp_dir().join(format!("egrio-desktop-runtime-{}", uuid::Uuid::new_v4()));
        let sdk = DesktopRuntime::with_checkpoint_directory(directory.clone()).unwrap();

        assert!(sdk.take_windows_system_proxy_events().is_some());
        assert!(sdk.take_windows_system_proxy_events().is_none());

        let _ = std::fs::remove_dir_all(directory);
    }
}
