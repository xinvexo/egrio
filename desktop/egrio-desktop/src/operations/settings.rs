//! Profile network settings and persisted app settings: the startup switches,
//! theme and language, and GEODATA.

use crate::desktop_behavior::{
    autostart_enabled, load_check_updates, load_language_preference, load_silent_start,
    load_theme_preference, save_check_updates, save_language_preference, save_silent_start,
    save_theme_preference, set_autostart, DesktopBehaviorSettings, LanguagePreference,
    ThemePreference,
};
use crate::profile_configuration::ProfileConfigurationUpdateReport;
use crate::profile_network_settings::{
    load_active_profile_network_settings, ProfileNetworkSetting, ProfileNetworkSettings,
};
use crate::profile_source::FieldChange;
use crate::runtime::DesktopRuntime;
use crate::user_error::UserError;

pub fn profile_network_settings(
    runtime: &DesktopRuntime,
) -> Result<Option<ProfileNetworkSettings>, String> {
    let mut settings = load_active_profile_network_settings()?;
    if let Some(settings) = settings.as_mut() {
        if let Some(policy) = runtime
            .effective_core_policy()
            .filter(|policy| policy.profile_id == settings.profile_id)
        {
            settings.effective_ipv6 = Some(policy.ipv6_enabled);
            settings.effective_allow_lan = runtime.effective_listener().map(listener_allows_lan);
        }
    }
    Ok(settings)
}

fn listener_allows_lan(address: std::net::SocketAddr) -> bool {
    let ip = address.ip();
    !ip.is_loopback()
        && !matches!(ip, std::net::IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some_and(|ip| ip.is_loopback()))
}

pub async fn set_profile_network_setting(
    runtime: &DesktopRuntime,
    profile_id: String,
    setting: ProfileNetworkSetting,
    enabled: bool,
    expected_source_revision: String,
) -> Result<ProfileConfigurationUpdateReport, UserError> {
    runtime
        .configure_profile(
            profile_id,
            crate::profile_configuration::ProfileConfigurationIntent::Network {
                setting,
                enabled,
                expected_source_revision,
            },
        )
        .await
}

/// Makes `changes` to the keys of the profile's `dns` section. The Core has
/// no update of its DNS alone, so a running Core of the profile takes the
/// profile whole (see [`DesktopRuntime::apply_active_profile`]).
pub async fn edit_profile_dns(
    runtime: &DesktopRuntime,
    profile_id: String,
    changes: Vec<FieldChange>,
    expected_source_revision: String,
) -> Result<ProfileConfigurationUpdateReport, UserError> {
    runtime
        .configure_profile_document(profile_id.clone(), move |store| {
            store.edit_profile_dns(&profile_id, &changes, &expected_source_revision)
        })
        .await
        .map(|((), report)| report)
}

/// Makes `changes` to the keys of the profile's `tun` section (`route-exclude-address`),
/// applying any updated tunnel exclusions to the running Runtime in place.
pub async fn edit_profile_tun(
    runtime: &DesktopRuntime,
    profile_id: String,
    changes: Vec<FieldChange>,
    expected_source_revision: String,
) -> Result<ProfileConfigurationUpdateReport, UserError> {
    runtime
        .configure_profile_document(profile_id.clone(), move |store| {
            store.edit_profile_tun(&profile_id, &changes, &expected_source_revision)
        })
        .await
        .map(|((), report)| report)
}

pub fn geodata_status() -> Result<crate::geodata::GeoDataStatus, String> {
    crate::geodata::status()
}

pub async fn update_geodata(
    runtime: &DesktopRuntime,
) -> Result<crate::geodata::GeoDataUpdateReport, UserError> {
    crate::geodata::update(runtime).await
}

pub async fn reapply_profile(
    runtime: &DesktopRuntime,
    profile_id: String,
) -> Result<ProfileConfigurationUpdateReport, UserError> {
    runtime
        .configure_profile_document(profile_id.clone(), move |store| {
            store.profile_configuration_snapshot(&profile_id).map(drop)
        })
        .await
        .map(|((), report)| report)
}

/// The startup and window switches: `autostart` read live from the OS login
/// items, the rest from the profile store.
pub fn desktop_behavior() -> Result<DesktopBehaviorSettings, String> {
    Ok(DesktopBehaviorSettings {
        autostart: autostart_enabled()?,
        silent_start: load_silent_start()?,
        check_updates: load_check_updates()?,
        theme: load_theme_preference()?,
        language: load_language_preference()?,
    })
}

/// Registers or clears the OS login item, then returns every switch so the
/// caller reconciles in one step.
pub fn set_autostart_enabled(enabled: bool) -> Result<DesktopBehaviorSettings, UserError> {
    set_autostart(enabled)?;
    desktop_behavior().map_err(UserError::message)
}

pub fn set_silent_start(enabled: bool) -> Result<DesktopBehaviorSettings, UserError> {
    save_silent_start(enabled).map_err(UserError::message)?;
    desktop_behavior().map_err(UserError::message)
}

pub fn set_check_updates(enabled: bool) -> Result<DesktopBehaviorSettings, UserError> {
    save_check_updates(enabled).map_err(UserError::message)?;
    desktop_behavior().map_err(UserError::message)
}

pub fn set_theme_preference(theme: ThemePreference) -> Result<DesktopBehaviorSettings, UserError> {
    save_theme_preference(theme).map_err(UserError::message)?;
    desktop_behavior().map_err(UserError::message)
}

pub fn set_language_preference(
    language: LanguagePreference,
) -> Result<DesktopBehaviorSettings, UserError> {
    save_language_preference(language).map_err(UserError::message)?;
    desktop_behavior().map_err(UserError::message)
}

#[cfg(test)]
mod tests {
    use super::listener_allows_lan;

    #[test]
    fn effective_lan_access_requires_a_non_loopback_listener() {
        for address in ["127.0.0.1:7890", "[::1]:7890", "[::ffff:127.0.0.1]:7890"] {
            assert!(!listener_allows_lan(address.parse().unwrap()));
        }
        for address in ["0.0.0.0:7890", "[::]:7890", "192.0.2.1:7890"] {
            assert!(listener_allows_lan(address.parse().unwrap()));
        }
    }
}
