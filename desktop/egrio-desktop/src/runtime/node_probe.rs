//! Node latency probes use the running Core when available. A batch shares
//! one standalone configuration while its nodes are tested off-capture.
use std::sync::Arc;

use egrio_core::{EgressNetwork, ProfileProbes};
use egrio_runtime::RuntimeState;
use tokio::sync::Mutex;

use super::{DesktopHost, DesktopRuntime};
use crate::async_runtime::spawn_blocking;
use crate::profile_store::ProfileStore;

struct Prepared {
    profile: String,
    revision: u64,
    network: Option<tokio::sync::watch::Receiver<EgressNetwork>>,
    probes: Arc<ProfileProbes>,
}

#[derive(Default)]
pub struct NodeProbeBatch {
    _sources: crate::profile_store::SourceCacheLease,
    standalone: Mutex<Option<Prepared>>,
}

impl NodeProbeBatch {
    pub async fn measure<H: DesktopHost>(
        &self,
        desktop: &DesktopRuntime<H>,
        profile: String,
        node: String,
    ) -> Result<u32, String> {
        if let Some(runtime) = desktop.existing_desktop_runtime().filter(|runtime| {
            matches!(
                runtime.status().state,
                RuntimeState::Preparing | RuntimeState::Running
            ) && desktop.running_profile_id().as_deref() == Some(&profile)
        }) {
            let (id, name) = (profile.clone(), node.clone());
            let (_, url) = spawn_blocking(move || ProfileStore::open()?.probe_url(&id, &name))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            if let Some(elapsed) = runtime.probe_outbound(&node, &url).await? {
                return Ok(milliseconds(elapsed));
            }
        }

        let (probes, url) = {
            // Serialize preparation only. All network measurements run together.
            let mut slot = self.standalone.lock().await;
            let prepared = slot
                .as_ref()
                .filter(|p| {
                    p.profile == profile
                        && p.network
                            .as_ref()
                            .is_none_or(|network| !network.has_changed().unwrap_or(true))
                })
                .map(|p| p.revision);
            let (id, name) = (profile.clone(), node.clone());
            let (revision, url, snapshot) =
                spawn_blocking(move || ProfileStore::open()?.prepare_probe(&id, &name, prepared))
                    .await
                    .map_err(|e| e.to_string())?
                    .map_err(|e| e.to_string())?;
            if let Some((snapshot, ipv6)) = snapshot {
                let (mut egress, guard) = desktop.host.standalone_probe_egress().await?;
                egress.ipv6_enabled = ipv6;
                let network = guard.as_ref().and_then(|g| g.network());
                let probes =
                    spawn_blocking(move || Arc::new(ProfileProbes::new(snapshot, egress, guard)))
                        .await
                        .map_err(|e| e.to_string())?;
                *slot = Some(Prepared {
                    profile,
                    revision,
                    network,
                    probes,
                });
            }
            (
                slot.as_ref()
                    .expect("prepared probe profile")
                    .probes
                    .clone(),
                url,
            )
        };
        probes.measure(&node, &url).await.map(milliseconds)
    }
}

fn milliseconds(elapsed: std::time::Duration) -> u32 {
    elapsed.as_millis().min(u128::from(u32::MAX)) as u32
}
