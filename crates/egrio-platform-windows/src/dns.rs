use std::net::IpAddr;

use crate::config::WindowsWintunConfig;

/// The resolvers the Runtime DNS capability is asked to give the Wintun
/// interface: the configured virtual resolvers, as a set. They do not
/// depend on a packet session's IPv6 posture, so a spec that names them
/// reads the same for as long as the configuration does; the session adds
/// its IPv6 virtual resolver itself
/// ([`windows_session_interface_dns_servers`]).
pub fn windows_runtime_interface_dns_servers(config: &WindowsWintunConfig) -> Vec<IpAddr> {
    let mut servers = config.dns_servers.clone();
    servers.sort();
    servers.dedup();
    servers
}

/// The resolvers a packet session whose IPv6 posture is `ipv6` gives the
/// Wintun interface: the `requested` ones and, when the session tunnels
/// IPv6, the IPv6 virtual resolver (the address after the adapter's IPv6
/// address).
#[cfg(any(windows, test))]
pub(crate) fn windows_session_interface_dns_servers(
    config: &WindowsWintunConfig,
    ipv6: crate::firewall::WindowsFirewallIpv6Mode,
    requested: &[IpAddr],
) -> Result<Vec<IpAddr>, String> {
    let mut servers = requested.to_vec();
    if ipv6.tunnels_v6() {
        let address = u128::from(config.adapter_address6)
            .checked_add(1)
            .map(std::net::Ipv6Addr::from)
            .ok_or_else(|| {
                format!(
                    "Wintun IPv6 adapter address {} has no next IPv6 address for virtual DNS",
                    config.adapter_address6
                )
            })?;
        servers.push(IpAddr::V6(address));
    }
    servers.sort();
    servers.dedup();
    Ok(servers)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;
    use crate::firewall::WindowsFirewallIpv6Mode;

    /// What the session gives the interface for the resolvers `config`
    /// has the Runtime ask for.
    fn session_servers(
        config: &WindowsWintunConfig,
        ipv6: WindowsFirewallIpv6Mode,
    ) -> Result<Vec<IpAddr>, String> {
        windows_session_interface_dns_servers(
            config,
            ipv6,
            &windows_runtime_interface_dns_servers(config),
        )
    }

    #[test]
    fn a_session_that_tunnels_ipv6_adds_the_ipv6_virtual_resolver() {
        let config = WindowsWintunConfig::default();
        assert_eq!(
            windows_runtime_interface_dns_servers(&config),
            vec![IpAddr::V4("10.255.255.2".parse().unwrap())],
            "what is asked for names no IPv6 posture"
        );
        assert_eq!(
            session_servers(&config, WindowsFirewallIpv6Mode::Tunnel).unwrap(),
            vec![
                IpAddr::V4("10.255.255.2".parse().unwrap()),
                IpAddr::V6("fd11:5ca1:ab1e::2".parse().unwrap()),
            ]
        );
    }

    #[test]
    fn a_session_that_does_not_tunnel_ipv6_keeps_only_configured_servers() {
        for ipv6 in [WindowsFirewallIpv6Mode::Block, WindowsFirewallIpv6Mode::Off] {
            let config = WindowsWintunConfig {
                dns_servers: vec![
                    IpAddr::V6("2001:db8::53".parse().unwrap()),
                    IpAddr::V4("192.0.2.53".parse().unwrap()),
                    IpAddr::V4("192.0.2.53".parse().unwrap()),
                ],
                ..WindowsWintunConfig::default()
            };

            assert_eq!(
                session_servers(&config, ipv6).unwrap(),
                vec![
                    IpAddr::V4("192.0.2.53".parse().unwrap()),
                    IpAddr::V6("2001:db8::53".parse().unwrap()),
                ]
            );
        }
    }

    #[test]
    fn the_ipv6_virtual_resolver_is_added_once_and_must_exist() {
        let config = WindowsWintunConfig {
            dns_servers: vec![
                IpAddr::V6("fd11:5ca1:ab1e::2".parse().unwrap()),
                IpAddr::V4("10.255.255.2".parse().unwrap()),
                IpAddr::V4("10.255.255.2".parse().unwrap()),
            ],
            ..WindowsWintunConfig::default()
        };
        assert_eq!(
            session_servers(&config, WindowsFirewallIpv6Mode::Tunnel).unwrap(),
            vec![
                IpAddr::V4("10.255.255.2".parse().unwrap()),
                IpAddr::V6("fd11:5ca1:ab1e::2".parse().unwrap()),
            ]
        );

        let overflow = WindowsWintunConfig {
            adapter_address6: Ipv6Addr::from(u128::MAX),
            ..WindowsWintunConfig::default()
        };
        assert!(session_servers(&overflow, WindowsFirewallIpv6Mode::Tunnel)
            .unwrap_err()
            .contains("no next IPv6 address"));
        assert!(session_servers(&overflow, WindowsFirewallIpv6Mode::Block).is_ok());
    }
}
