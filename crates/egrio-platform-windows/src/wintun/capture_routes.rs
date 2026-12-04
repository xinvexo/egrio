//! The capture routes on the tunnel adapter: what Egrio owns in the host's
//! route tables, and bringing that to what a session's settings ask for.

use super::*;

/// Observes the Egrio-owned capture routes currently in the host route table.
/// Enumerates the IPv4 and IPv6 route tables and keeps the routes
/// that both point at the Egrio Wintun adapter and carry the
/// `MIB_IPPROTO_NETMGMT`/`NlroManual` ownership stamp Egrio writes on every
/// capture route it installs; the keys are the reconciler's observed route
/// resource set, formatted as canonical CIDRs so they diff exactly against the
/// desired set built from the capture-route structs.
///
/// Read-only — opens the adapter to resolve its interface index but installs
/// nothing. When the adapter is absent the result is empty: Windows drops an
/// interface's routes together with the interface, so no Egrio route outlives it.
pub fn windows_wintun_observe_capture_route_keys(
    config: &WindowsWintunConfig,
) -> Result<Vec<String>, String> {
    let wintun = load_wintun(config)?;
    let adapter_index = match open_wintun_adapter_if_present(&wintun, &config.adapter_name)? {
        Some(adapter) => adapter
            .get_adapter_index()
            .map_err(|error| error.to_string())?,
        None => return Ok(Vec::new()),
    };

    let v4 = windows_ipv4_route_table()?;
    let v6 = windows_ipv6_route_table()?;
    Ok(egrio_owned_capture_route_keys(adapter_index, &v4, &v6))
}

pub fn windows_wintun_adapter_index(config: &WindowsWintunConfig) -> Result<u32, String> {
    let wintun = load_wintun(config)?;
    let adapter = open_wintun_adapter_if_present(&wintun, &config.adapter_name)?
        .ok_or_else(|| format!("Wintun adapter '{}' is not prepared", config.adapter_name))?;
    adapter
        .get_adapter_index()
        .map_err(|error| error.to_string())
}

/// The adapter index when the Wintun adapter is present, `None` when it is
/// absent. Interface-scoped route and DNS state die with the adapter, so a
/// restore after a desktop crash — which closed the packet session and its
/// adapter — treats "adapter absent" as "already restored" instead of a
/// hard open failure.
pub(crate) fn windows_wintun_adapter_index_if_present(
    config: &WindowsWintunConfig,
) -> Result<Option<u32>, String> {
    let wintun = load_wintun(config)?;
    match open_wintun_adapter_if_present(&wintun, &config.adapter_name)? {
        Some(adapter) => adapter
            .get_adapter_index()
            .map(Some)
            .map_err(|error| error.to_string()),
        None => Ok(None),
    }
}

/// Installs the capture routes: the IPv4 `/2` quarters and, when the packet
/// session tunnels IPv6 (`ipv6`, its posture), the IPv6 `/1` halves, each
/// split around the excluded prefixes so that excluded destinations keep
/// the routes the system had.
pub fn apply_windows_runtime_routes(
    config: &WindowsWintunConfig,
    ipv6: WindowsFirewallIpv6Mode,
    settings: &egrio_runtime::RouteSettings,
) -> Result<Vec<String>, String> {
    if !settings.default_route {
        return Ok(windows_wintun_observe_capture_route_keys(config)?);
    }
    let interface_index = windows_wintun_adapter_index(config)?;
    let excluded = &settings.excluded_prefixes;
    let mut routes =
        windows_wintun_ipv4_capture_routes(interface_index, config.route_metric, excluded)?;
    if ipv6.tunnels_v6() {
        routes.extend(windows_wintun_ipv6_capture_routes(
            interface_index,
            config.route_metric,
            excluded,
        )?);
    }
    reconcile_capture_routes(interface_index, &routes)?;
    let observed = windows_wintun_observe_capture_route_keys(config)?;
    let missing = routes
        .iter()
        .map(WindowsWintunRoute::cidr_key)
        .filter(|key| observed.binary_search(key).is_err())
        .count();
    if missing > 0 {
        return Err(format!(
            "{missing} Wintun capture routes are missing from the route table after install"
        ));
    }
    Ok(observed)
}

pub fn restore_windows_runtime_routes(
    config: &WindowsWintunConfig,
    baseline_keys: &[String],
) -> Result<Vec<String>, String> {
    let mut baseline_sorted = baseline_keys.to_vec();
    baseline_sorted.sort();
    baseline_sorted.dedup();
    // Adapter gone (desktop crash) → its capture routes went with it; the
    // baseline is what remains, so report it restored.
    let Some(interface_index) = windows_wintun_adapter_index_if_present(config)? else {
        return Ok(baseline_sorted);
    };
    let baseline = baseline_keys.iter().cloned().collect::<BTreeSet<_>>();
    // The baseline is whatever capture routes the adapter had before the
    // change: none for a start, the previous split for an in-place update.
    let routes = baseline
        .iter()
        .map(|key| {
            let prefix = key
                .parse::<egrio_runtime::IpPrefix>()
                .map_err(|error| format!("route checkpoint holds an invalid key: {error}"))?;
            Ok(WindowsWintunRoute::on_link(
                prefix,
                interface_index,
                config.route_metric,
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    reconcile_capture_routes(interface_index, &routes)?;
    let observed = windows_wintun_observe_capture_route_keys(config)?;
    if observed.iter().cloned().collect::<BTreeSet<_>>() != baseline {
        return Err("Windows runtime routes did not restore to the checkpoint baseline".into());
    }
    Ok(observed)
}

/// Brings the adapter's Egrio-owned routes to exactly `routes`: adds the
/// missing ones first, so a destination that stays captured is never left
/// without a route, then removes the rest. If adding any route fails, rolls
/// back back to `initially_owned`.
fn reconcile_capture_routes(
    adapter_index: u32,
    routes: &[WindowsWintunRoute],
) -> Result<(), String> {
    let initially_owned = egrio_owned_capture_route_keys(
        adapter_index,
        &windows_ipv4_route_table()?,
        &windows_ipv6_route_table()?,
    )
    .into_iter()
    .collect::<BTreeSet<_>>();

    for route in routes {
        if initially_owned.contains(&route.cidr_key()) {
            continue;
        }
        if let Err(error) = create_windows_wintun_route(route) {
            return match remove_owned_routes_except(adapter_index, &initially_owned) {
                Ok(()) => Err(format!(
                    "failed to add Wintun route {}: {error}",
                    route.cidr_key()
                )),
                Err(cleanup_error) => Err(format!(
                    "failed to add Wintun route {}: {error}; rollback errors: {cleanup_error}",
                    route.cidr_key()
                )),
            };
        }
    }

    let keep = routes
        .iter()
        .map(WindowsWintunRoute::cidr_key)
        .collect::<BTreeSet<_>>();
    remove_owned_routes_except(adapter_index, &keep)
}

/// Deletes the Egrio-owned routes on the adapter whose keys are not in
/// `keep`, reading each family's route table once.
fn remove_owned_routes_except(adapter_index: u32, keep: &BTreeSet<String>) -> Result<(), String> {
    let mut errors = Vec::new();
    let delete = |row: &MIB_IPFORWARD_ROW2, key: &str| {
        let error = unsafe { DeleteIpForwardEntry2(row) };
        (error != ERROR_SUCCESS && error != ERROR_NOT_FOUND).then(|| {
            format!(
                "failed to delete Wintun route {key}: {}",
                std::io::Error::from_raw_os_error(error as i32)
            )
        })
    };
    match windows_ipv4_route_table() {
        Ok(table) => {
            for entry in table.iter().filter(|entry| {
                entry.interface_index == adapter_index
                    && ip_forward_row_is_egrio_owned(entry.raw_row.as_ref())
            }) {
                let (Ok(prefix_length), Some(row)) = (
                    ipv4_prefix_length_from_netmask(entry.netmask),
                    entry.raw_row.as_ref(),
                ) else {
                    continue;
                };
                let key =
                    windows_wintun_route_cidr_key(IpAddr::V4(entry.destination), prefix_length);
                if !keep.contains(&key) {
                    errors.extend(delete(row, &key));
                }
            }
        }
        Err(error) => errors.push(error),
    }
    match windows_ipv6_route_table() {
        Ok(table) => {
            for entry in table.iter().filter(|entry| {
                entry.interface_index == adapter_index
                    && ip_forward_row_is_egrio_owned(entry.raw_row.as_ref())
            }) {
                let Some(row) = entry.raw_row.as_ref() else {
                    continue;
                };
                let key = windows_wintun_route_cidr_key(
                    IpAddr::V6(entry.destination),
                    entry.prefix_length,
                );
                if !keep.contains(&key) {
                    errors.extend(delete(row, &key));
                }
            }
        }
        Err(error) => errors.push(error),
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// The pure ownership filter behind [`windows_wintun_observe_capture_route_keys`]:
/// a route is Egrio-owned iff it points at the Egrio adapter and Egrio installed
/// it (`MIB_IPPROTO_NETMGMT`/`NlroManual`), which excludes the on-link,
/// multicast, and broadcast routes Windows auto-creates on the same interface
/// with other ownership stamps. Keys are deduplicated and sorted so the
/// observed set is order-stable.
pub(super) fn egrio_owned_capture_route_keys(
    adapter_index: u32,
    v4: &[WindowsIpv4RouteTableEntry],
    v6: &[WindowsIpv6RouteTableEntry],
) -> Vec<String> {
    let mut keys = Vec::new();
    for entry in v4 {
        if entry.interface_index != adapter_index
            || !ip_forward_row_is_egrio_owned(entry.raw_row.as_ref())
        {
            continue;
        }
        let Ok(prefix_length) = ipv4_prefix_length_from_netmask(entry.netmask) else {
            continue;
        };
        keys.push(windows_wintun_route_cidr_key(
            IpAddr::V4(entry.destination),
            prefix_length,
        ));
    }
    for entry in v6 {
        if entry.interface_index != adapter_index
            || !ip_forward_row_is_egrio_owned(entry.raw_row.as_ref())
        {
            continue;
        }
        keys.push(windows_wintun_route_cidr_key(
            IpAddr::V6(entry.destination),
            entry.prefix_length,
        ));
    }
    keys.sort();
    keys.dedup();
    keys
}

fn create_windows_wintun_route(route: &WindowsWintunRoute) -> Result<(), String> {
    let row = ip_forward_row_from_wintun_route(route);
    let error = unsafe { CreateIpForwardEntry2(&row) };
    match error {
        ERROR_SUCCESS | ERROR_ALREADY_EXISTS | ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
        error => Err(format!(
            "{}",
            std::io::Error::from_raw_os_error(error as i32)
        )),
    }
}

pub(super) fn ip_forward_row_is_egrio_owned(row: Option<&MIB_IPFORWARD_ROW2>) -> bool {
    row.is_some_and(|row| row.Protocol == MIB_IPPROTO_NETMGMT && row.Origin == NlroManual)
}

pub(super) fn ip_forward_row_from_wintun_route(route: &WindowsWintunRoute) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    unsafe {
        InitializeIpForwardEntry(&mut row);
    }
    row.InterfaceIndex = route.interface_index;
    row.DestinationPrefix = IP_ADDRESS_PREFIX {
        Prefix: sockaddr_inet(route.prefix.address),
        PrefixLength: route.prefix.prefix_len,
    };
    row.NextHop = sockaddr_inet(route.gateway);
    row.SitePrefixLength = route.prefix.prefix_len;
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;
    row.Metric = route.metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row.Immortal = true;
    row.Origin = NlroManual;
    row
}
