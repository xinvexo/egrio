//! A plan's filter conditions as the engine takes them: each typed condition
//! lowered to its WFP field, match type and value.

use super::*;

#[derive(Default)]
pub(super) struct FilterConditionResources {
    app_ids: Vec<AppIdBlob>,
    v4_addr_masks: Vec<Box<FWP_V4_ADDR_AND_MASK>>,
    v6_addr_masks: Vec<Box<FWP_V6_ADDR_AND_MASK>>,
}

struct AppIdBlob {
    ptr: *mut FWP_BYTE_BLOB,
}

impl Drop for AppIdBlob {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            let mut memory = self.ptr as *mut c_void;
            unsafe { FwpmFreeMemory0(&mut memory) };
            self.ptr = ptr::null_mut();
        }
    }
}

pub(super) fn build_wfp_condition(
    condition: &WfpCondition,
    resources: &mut FilterConditionResources,
) -> Result<FWPM_FILTER_CONDITION0, String> {
    match condition {
        WfpCondition::AppIdFromPath(path) => {
            let app_id = app_id_blob_from_path(path)?;
            let app_id_ptr = app_id.ptr;
            resources.app_ids.push(app_id);
            Ok(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        byteBlob: app_id_ptr,
                    },
                },
            })
        }
        WfpCondition::InterfaceIndex(interface_index) => Ok(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_INTERFACE_INDEX,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint32: *interface_index,
                },
            },
        }),
        WfpCondition::InterfaceType(interface_type) => Ok(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_INTERFACE_TYPE,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint32: *interface_type,
                },
            },
        }),
        WfpCondition::RemoteAddress(prefix) => match prefix.address {
            IpAddr::V4(address) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(prefix.prefix_len))
                    .unwrap_or(0);
                resources.v4_addr_masks.push(Box::new(FWP_V4_ADDR_AND_MASK {
                    addr: u32::from(address),
                    mask,
                }));
                let v4_addr_mask = resources
                    .v4_addr_masks
                    .last_mut()
                    .expect("just inserted WFP IPv4 address mask")
                    .as_mut() as *mut FWP_V4_ADDR_AND_MASK;
                Ok(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V4_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v4AddrMask: v4_addr_mask,
                        },
                    },
                })
            }
            IpAddr::V6(address) => {
                resources.v6_addr_masks.push(Box::new(FWP_V6_ADDR_AND_MASK {
                    addr: address.octets(),
                    prefixLength: prefix.prefix_len,
                }));
                let v6_addr_mask = resources
                    .v6_addr_masks
                    .last_mut()
                    .expect("just inserted WFP IPv6 address mask")
                    .as_mut() as *mut FWP_V6_ADDR_AND_MASK;
                Ok(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V6_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: v6_addr_mask,
                        },
                    },
                })
            }
        },
        WfpCondition::RemotePort(remote_port) => Ok(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint16: *remote_port,
                },
            },
        }),
    }
}

fn app_id_blob_from_path(path: &str) -> Result<AppIdBlob, String> {
    let path = wide_null(path);
    let mut app_id = ptr::null_mut();
    ensure_wfp_ok(
        unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut app_id) },
        "resolve WFP app id from executable path",
    )?;

    Ok(AppIdBlob { ptr: app_id })
}

pub(super) fn layer_key(layer: WindowsFirewallKillSwitchLayer) -> GUID {
    match layer {
        WindowsFirewallKillSwitchLayer::AleAuthConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        WindowsFirewallKillSwitchLayer::AleAuthConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    }
}

pub(super) fn action_type(action: WindowsFirewallKillSwitchAction) -> u32 {
    match action {
        WindowsFirewallKillSwitchAction::Permit => FWP_ACTION_PERMIT,
        WindowsFirewallKillSwitchAction::Block => FWP_ACTION_BLOCK,
    }
}
