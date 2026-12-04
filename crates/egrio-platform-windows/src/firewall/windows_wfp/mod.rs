//! Leak protection through the Windows Filtering Platform, with no driver of
//! Egrio's own: a dynamic session's provider, sublayers and filters, which
//! the Base Filtering Engine releases with the session. This file holds the
//! provider's keys and sublayer definitions; its parts hold the rest:
//!
//! - `conditions` — a filter's conditions as the engine takes them;
//! - `engine` — the open engine: adding, and enumerating what is Egrio's;
//! - `session` — the session that holds a plan's filters while its tunnel
//!   carries packets.

use std::collections::BTreeSet;
use std::ffi::c_void;
use std::net::IpAddr;
use std::ptr;

use windows_sys::core::{GUID, PWSTR};
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, FWP_E_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteById0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmProviderAdd0, FwpmSubLayerAdd0, FwpmTransactionAbort0,
    FwpmTransactionBegin0, FwpmTransactionCommit0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_INTERFACE_INDEX, FWPM_CONDITION_INTERFACE_TYPE,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_FILTER_ENUM_TEMPLATE0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_PROVIDER0, FWPM_SESSION0,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB,
    FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0,
    FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME, FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED,
    FWP_FILTER_ENUM_OVERLAPPING, FWP_MATCH_EQUAL, FWP_UINT16, FWP_UINT32, FWP_UINT64,
    FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0,
    FWP_VALUE0_0,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

use super::{
    WfpCondition, WindowsFirewallKillSwitchAction, WindowsFirewallKillSwitchFilterPlan,
    WindowsFirewallKillSwitchFilterSpec, WindowsFirewallKillSwitchLayer,
    WindowsFirewallSublayerKind,
};

mod conditions;
mod engine;
mod session;

use conditions::*;
use engine::*;
pub use session::*;

const EGRIO_WFP_PROVIDER_KEY: GUID = GUID::from_u128(0x2d606d68_04e0_4562_aa73_01fabf004a40);
const EGRIO_WFP_PROVIDER_NAME: &str = "Egrio";
const EGRIO_WFP_PROVIDER_DESCRIPTION: &str = "Egrio Windows TUN leak-prevention provider";
const EGRIO_WFP_SESSION_DESCRIPTION: &str =
    "Egrio owns this dynamic WFP session while Windows TUN mode is active";
const EGRIO_WFP_SUBLAYER_KEY: GUID = GUID::from_u128(0x58c4a8e7_4982_4d63_86a6_6b218f467907);
const EGRIO_WFP_SUBLAYER_WEIGHT: u16 = 0x7000;
const EGRIO_WFP_DNS_SUBLAYER_KEY: GUID = GUID::from_u128(0x3c5ee724_8b01_4f2e_8f4c_9cd316bc1d03);
const EGRIO_WFP_DNS_SUBLAYER_WEIGHT: u16 = 0x7200;

#[derive(Clone, Copy)]
struct WfpSublayerSpec {
    key: GUID,
    weight: u16,
    name: &'static str,
    description: &'static str,
}

const EGRIO_WFP_SUBLAYERS: [WfpSublayerSpec; 2] = [
    WfpSublayerSpec {
        key: EGRIO_WFP_SUBLAYER_KEY,
        weight: EGRIO_WFP_SUBLAYER_WEIGHT,
        name: "Egrio TUN leak protection",
        description: "Egrio-owned WFP sublayer for Windows TUN leak-protection rules",
    },
    WfpSublayerSpec {
        key: EGRIO_WFP_DNS_SUBLAYER_KEY,
        weight: EGRIO_WFP_DNS_SUBLAYER_WEIGHT,
        name: "Egrio DNS leak prevention",
        description:
            "Egrio-owned WFP sublayer for ALE remote-port 53 DNS permit-list and block rules",
    },
];

fn sublayer_key(kind: WindowsFirewallSublayerKind) -> GUID {
    match kind {
        WindowsFirewallSublayerKind::Traffic => EGRIO_WFP_SUBLAYER_KEY,
        WindowsFirewallSublayerKind::DnsLeakPrevention => EGRIO_WFP_DNS_SUBLAYER_KEY,
    }
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

fn display_data(name: &mut [u16], description: &mut [u16]) -> FWPM_DISPLAY_DATA0 {
    FWPM_DISPLAY_DATA0 {
        name: name.as_mut_ptr() as PWSTR,
        description: description.as_mut_ptr() as PWSTR,
    }
}

use crate::scm::wide_null;

fn ensure_wfp_add_ok(status: u32, operation: &str) -> Result<(), String> {
    if status == ERROR_SUCCESS || status == FWP_E_ALREADY_EXISTS as u32 {
        Ok(())
    } else {
        Err(wfp_status_error(operation, status))
    }
}

fn ensure_wfp_ok(status: u32, operation: &str) -> Result<(), String> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(wfp_status_error(operation, status))
    }
}

fn wfp_status_error(operation: &str, status: u32) -> String {
    format!("{operation} failed with WFP status 0x{status:08x}")
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use windows_sys::Win32::NetworkManagement::IpHelper::{
        IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IF_TYPE_IEEE80216_WMAN, IF_TYPE_PPP,
        IF_TYPE_WWANPP, IF_TYPE_WWANPP2,
    };

    use super::super::{
        windows_firewall_kill_switch_filter_plan, WindowsFirewallIpv6Mode,
        WindowsFirewallKillSwitchFilterPlanInput,
    };
    use super::*;

    fn guid_string(guid: GUID) -> String {
        let data4 = guid.data4;
        format!(
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            guid.data1,
            guid.data2,
            guid.data3,
            data4[0],
            data4[1],
            data4[2],
            data4[3],
            data4[4],
            data4[5],
            data4[6],
            data4[7]
        )
    }

    #[test]
    fn egrio_wfp_keys_and_uplink_types_are_stable() {
        assert_eq!(
            guid_string(EGRIO_WFP_PROVIDER_KEY),
            "2d606d68-04e0-4562-aa73-01fabf004a40"
        );
        assert_eq!(
            guid_string(EGRIO_WFP_SUBLAYER_KEY),
            "58c4a8e7-4982-4d63-86a6-6b218f467907"
        );
        assert_eq!(
            super::super::plan::UPLINK_INTERFACE_TYPES,
            [
                IF_TYPE_ETHERNET_CSMACD,
                IF_TYPE_PPP,
                IF_TYPE_IEEE80211,
                IF_TYPE_IEEE80216_WMAN,
                IF_TYPE_WWANPP,
                IF_TYPE_WWANPP2,
            ]
        );
    }

    #[test]
    fn wide_null_terminates_without_losing_text() {
        let encoded = wide_null("Egrio");

        assert_eq!(encoded.last(), Some(&0));
        assert_eq!(
            String::from_utf16(&encoded[..encoded.len() - 1]).unwrap(),
            "Egrio"
        );
    }

    #[test]
    fn tunneled_plan_conditions_map_to_wfp_for_live_executable() {
        let this_program = std::env::current_exe().unwrap();
        let mapped =
            windows_firewall_kill_switch_filter_plan(WindowsFirewallKillSwitchFilterPlanInput {
                wintun_interface_index: 42,
                protected_app_paths: vec![this_program.to_str().unwrap().into()],
                ipv6: WindowsFirewallIpv6Mode::Tunnel,
                allow_lan: true,
                excluded_prefixes: vec!["100.64.0.0/10".parse().unwrap()],
                fake_ip_prefixes: vec![
                    "198.18.0.0/16".parse().unwrap(),
                    "fd11:5ca1:ab1e:1::c612:0/112".parse().unwrap(),
                ],
            });
        for filter in &mapped.filters {
            let mut resources = FilterConditionResources::default();
            for condition in &filter.conditions {
                build_wfp_condition(condition, &mut resources).expect("condition maps to WFP");
            }
        }
    }

    #[test]
    fn wfp_layer_and_action_mappings_are_stable() {
        assert_eq!(
            guid_string(layer_key(WindowsFirewallKillSwitchLayer::AleAuthConnectV4)),
            guid_string(FWPM_LAYER_ALE_AUTH_CONNECT_V4)
        );
        assert_eq!(
            action_type(WindowsFirewallKillSwitchAction::Permit),
            FWP_ACTION_PERMIT
        );
        assert_eq!(
            action_type(WindowsFirewallKillSwitchAction::Block),
            FWP_ACTION_BLOCK
        );
    }

    #[test]
    fn interface_index_and_type_conditions_map_to_wfp_uint32() {
        let mut resources = FilterConditionResources::default();
        let index = build_wfp_condition(&WfpCondition::InterfaceIndex(42), &mut resources)
            .expect("interface index condition");
        let if_type = build_wfp_condition(&WfpCondition::InterfaceType(71), &mut resources)
            .expect("interface type condition");

        assert_eq!(
            guid_string(index.fieldKey),
            guid_string(FWPM_CONDITION_INTERFACE_INDEX)
        );
        assert_eq!(index.matchType, FWP_MATCH_EQUAL);
        assert_eq!(index.conditionValue.r#type, FWP_UINT32);
        assert_eq!(unsafe { index.conditionValue.Anonymous.uint32 }, 42);

        assert_eq!(
            guid_string(if_type.fieldKey),
            guid_string(FWPM_CONDITION_INTERFACE_TYPE)
        );
        assert_eq!(if_type.matchType, FWP_MATCH_EQUAL);
        assert_eq!(if_type.conditionValue.r#type, FWP_UINT32);
        assert_eq!(unsafe { if_type.conditionValue.Anonymous.uint32 }, 71);
    }

    #[test]
    fn remote_address_conditions_map_to_wfp_addr_masks() {
        let mut resources = FilterConditionResources::default();
        let v4 = build_wfp_condition(
            &WfpCondition::RemoteAddress("198.51.100.0/24".parse().unwrap()),
            &mut resources,
        )
        .expect("IPv4 remote address condition");
        let v6 = build_wfp_condition(
            &WfpCondition::RemoteAddress("fd7a:115c:a1e0::/48".parse().unwrap()),
            &mut resources,
        )
        .expect("IPv6 remote address condition");

        assert_eq!(
            guid_string(v4.fieldKey),
            guid_string(FWPM_CONDITION_IP_REMOTE_ADDRESS)
        );
        assert_eq!(v4.matchType, FWP_MATCH_EQUAL);
        assert_eq!(v4.conditionValue.r#type, FWP_V4_ADDR_MASK);
        let v4_mask = unsafe {
            v4.conditionValue
                .Anonymous
                .v4AddrMask
                .as_ref()
                .expect("v4 mask")
        };
        assert_eq!(v4_mask.addr, u32::from(Ipv4Addr::new(198, 51, 100, 0)));
        assert_eq!(v4_mask.mask, 0xffff_ff00);

        assert_eq!(
            guid_string(v6.fieldKey),
            guid_string(FWPM_CONDITION_IP_REMOTE_ADDRESS)
        );
        assert_eq!(v6.matchType, FWP_MATCH_EQUAL);
        assert_eq!(v6.conditionValue.r#type, FWP_V6_ADDR_MASK);
        let v6_mask = unsafe {
            v6.conditionValue
                .Anonymous
                .v6AddrMask
                .as_ref()
                .expect("v6 mask")
        };
        assert_eq!(
            Ipv6Addr::from(v6_mask.addr),
            "fd7a:115c:a1e0::".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(v6_mask.prefixLength, 48);
    }

    #[test]
    fn remote_port_condition_maps_to_wfp_uint16() {
        let mut resources = FilterConditionResources::default();
        let condition = build_wfp_condition(&WfpCondition::RemotePort(53), &mut resources)
            .expect("remote port condition");

        assert_eq!(
            guid_string(condition.fieldKey),
            guid_string(FWPM_CONDITION_IP_REMOTE_PORT)
        );
        assert_eq!(condition.matchType, FWP_MATCH_EQUAL);
        assert_eq!(condition.conditionValue.r#type, FWP_UINT16);
        assert_eq!(unsafe { condition.conditionValue.Anonymous.uint16 }, 53);
    }

    #[test]
    fn provider_data_tag_round_trips_the_logical_filter_key() {
        let mut provider_key = EGRIO_WFP_PROVIDER_KEY;
        let mut key_bytes = b"block-default-ale-auth-connect-v4".to_vec();
        let filter = FWPM_FILTER0 {
            providerKey: &mut provider_key,
            providerData: FWP_BYTE_BLOB {
                size: key_bytes.len() as u32,
                data: key_bytes.as_mut_ptr(),
            },
            ..FWPM_FILTER0::default()
        };

        assert!(filter_provider_is_egrio(&filter));
        assert_eq!(
            filter_provider_data_key(&filter).as_deref(),
            Some("block-default-ale-auth-connect-v4")
        );
    }

    #[test]
    fn observe_decode_skips_foreign_providers_and_rejects_invalid_egrio_filters() {
        let mut foreign = GUID::from_u128(0x1);
        let filter = FWPM_FILTER0 {
            providerKey: &mut foreign,
            ..FWPM_FILTER0::default()
        };
        assert!(!filter_provider_is_egrio(&filter));
        assert_eq!(egrio_filter_key(&filter).unwrap(), None);

        let filter = FWPM_FILTER0::default();
        assert!(!filter_provider_is_egrio(&filter));
        assert_eq!(filter_provider_data_key(&filter), None);
        assert_eq!(egrio_filter_key(&filter).unwrap(), None);

        let mut provider_key = EGRIO_WFP_PROVIDER_KEY;
        let filter = FWPM_FILTER0 {
            filterId: 41,
            providerKey: &mut provider_key,
            ..FWPM_FILTER0::default()
        };
        let error = egrio_filter_key(&filter).unwrap_err();
        assert!(error.contains("filter 41"));

        let mut provider_key = EGRIO_WFP_PROVIDER_KEY;
        let mut invalid = vec![0xff_u8, 0xfe, 0xfd];
        let filter = FWPM_FILTER0 {
            filterId: 42,
            providerKey: &mut provider_key,
            providerData: FWP_BYTE_BLOB {
                size: invalid.len() as u32,
                data: invalid.as_mut_ptr(),
            },
            ..FWPM_FILTER0::default()
        };
        assert!(filter_provider_is_egrio(&filter));
        assert_eq!(filter_provider_data_key(&filter), None);
        let error = egrio_filter_key(&filter).unwrap_err();
        assert!(error.contains("filter 42"));
    }

    #[test]
    fn guid_eq_distinguishes_the_provider_key_from_a_near_miss() {
        assert!(guid_eq(&EGRIO_WFP_PROVIDER_KEY, &EGRIO_WFP_PROVIDER_KEY));
        let near_miss = GUID::from_u128(0x2d606d68_04e0_4562_aa73_01fabf004a41);
        assert!(!guid_eq(&EGRIO_WFP_PROVIDER_KEY, &near_miss));
    }
}
