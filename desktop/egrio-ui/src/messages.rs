//! The message record behind the message panel: operation failures, results
//! that do not show in place, and what happened in the background. Nothing
//! pops up: the title bar's capsule counts the messages and shows the newest
//! unread one on one line until it is read. The record lives in
//! memory for the process's lifetime, newest first, at most [`LIMIT`] long.
//! Titles and structured details are stored semantically and rendered against
//! the current [`Text`] so switching the interface language updates existing
//! messages and open dialog alerts immediately.

use std::borrow::Cow;
use std::collections::VecDeque;

use egrio_core::PortUnavailable;
use egrio_desktop::user_error::UserError;

use crate::text::Text;

pub const LIMIT: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Tun,
    SystemProxy,
    Configuration,
    Connections,
    Listener,
    Settings,
    Geodata,
    Rules,
    Update,
    /// What a launch could not do before the interface came up.
    Startup,
}

/// Semantic title of a message or modal dialog alert, independent of the
/// active interface language so consecutive repeats fold across language
/// switches and existing entries re-render when the language changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Title {
    SystemProxyOnFailed,
    SystemProxyOffFailed,
    TunOnFailed,
    TunOffFailed,
    TunApproval,
    TunNotRestored,
    TunInterrupted,
    TunRecovered,
    TunRecoveryFailed,
    GuardReasserted,
    GuardYielded,
    PortFallback {
        requested: u16,
        actual: u16,
    },
    ModeFailed,
    GlobalOutboundFailed,
    SelectFailed,
    ConfigurationPending,
    ConfigurationCleanupPending,
    ConfigurationRejected,
    ConfigurationDegraded,
    SessionRestoreFailed,
    NodeAddFailed,
    NodeUpdateFailed,
    NodeDeleteFailed,
    NodesReorderFailed,
    GroupAddFailed,
    GroupUpdateFailed,
    GroupDeleteFailed,
    GroupsReorderFailed,
    MembersReorderFailed,
    RuleAddFailed,
    RuleUpdateFailed,
    RulesDeleteFailed,
    RulesReorderFailed,
    RuleSetsFailed,
    NoRuleSetsToUpdate,
    ProvidersRefreshed {
        updated: usize,
        unchanged: usize,
        failed: usize,
    },
    ProvidersRefreshFailed,
    ProviderFetchFailed,
    EnvironmentInstallFailed,
    EnvironmentRemoveFailed,
    TunSaveFailed,
    DnsSaveFailed,
    SaveFailed,
    LogLevelFailed,
    ThemeFailed,
    LanguageFailed,
    GeodataUpdated,
    GeodataCurrent,
    GeodataUpdateFailed,
    GeodataDownloaded,
    GeodataDownloadFailed,
    NewVersion(String),
    UpdateCheckFailed,
    UpgradeFailed,
    ProfileSaveFailed,
    DownloadFailed,
    FileReadFailed,
    ImportFailed,
    ApplyFailed,
    DeleteFailed,
    RenameFailed,
    ReapplyFailed,
}

impl Title {
    pub fn text(&self, text: Text) -> Cow<'static, str> {
        match self {
            Self::SystemProxyOnFailed => Cow::Borrowed(text.system_proxy_on_failed()),
            Self::SystemProxyOffFailed => Cow::Borrowed(text.system_proxy_off_failed()),
            Self::TunOnFailed => Cow::Borrowed(text.tun_on_failed()),
            Self::TunOffFailed => Cow::Borrowed(text.tun_off_failed()),
            Self::TunApproval => Cow::Borrowed(text.tun_approval()),
            Self::TunNotRestored => Cow::Borrowed(text.tun_not_restored()),
            Self::TunInterrupted => Cow::Borrowed(text.tun_interrupted()),
            Self::TunRecovered => Cow::Borrowed(text.tun_recovered()),
            Self::TunRecoveryFailed => Cow::Borrowed(text.tun_recovery_failed()),
            Self::GuardReasserted => Cow::Borrowed(text.guard_reasserted()),
            Self::GuardYielded => Cow::Borrowed(text.guard_yielded()),
            Self::PortFallback { requested, actual } => {
                Cow::Owned(text.port_fallback(*requested, *actual))
            }
            Self::ModeFailed => Cow::Borrowed(text.mode_failed()),
            Self::GlobalOutboundFailed => Cow::Borrowed(text.global_outbound_failed()),
            Self::SelectFailed => Cow::Borrowed(text.select_failed()),
            Self::ConfigurationPending => Cow::Borrowed(text.configuration_pending()),
            Self::ConfigurationCleanupPending => {
                Cow::Borrowed(text.configuration_cleanup_pending())
            }
            Self::ConfigurationRejected => Cow::Borrowed(text.configuration_rejected()),
            Self::ConfigurationDegraded => Cow::Borrowed(text.configuration_degraded()),
            Self::SessionRestoreFailed => Cow::Borrowed(text.session_restore_failed()),
            Self::NodeAddFailed => Cow::Borrowed(text.node_add_failed()),
            Self::NodeUpdateFailed => Cow::Borrowed(text.node_update_failed()),
            Self::NodeDeleteFailed => Cow::Borrowed(text.node_delete_failed()),
            Self::NodesReorderFailed => Cow::Borrowed(text.nodes_reorder_failed()),
            Self::GroupAddFailed => Cow::Borrowed(text.group_add_failed()),
            Self::GroupUpdateFailed => Cow::Borrowed(text.group_update_failed()),
            Self::GroupDeleteFailed => Cow::Borrowed(text.group_delete_failed()),
            Self::GroupsReorderFailed => Cow::Borrowed(text.groups_reorder_failed()),
            Self::MembersReorderFailed => Cow::Borrowed(text.members_reorder_failed()),
            Self::RuleAddFailed => Cow::Borrowed(text.rule_add_failed()),
            Self::RuleUpdateFailed => Cow::Borrowed(text.rule_update_failed()),
            Self::RulesDeleteFailed => Cow::Borrowed(text.rules_delete_failed()),
            Self::RulesReorderFailed => Cow::Borrowed(text.rules_reorder_failed()),
            Self::RuleSetsFailed => Cow::Borrowed(text.rule_sets_failed()),
            Self::NoRuleSetsToUpdate => Cow::Borrowed(text.no_rule_sets_to_update()),
            Self::ProvidersRefreshed {
                updated,
                unchanged,
                failed,
            } => Cow::Owned(text.providers_refreshed(*updated, *unchanged, *failed)),
            Self::ProvidersRefreshFailed => Cow::Borrowed(text.providers_refresh_failed()),
            Self::ProviderFetchFailed => Cow::Borrowed(text.provider_fetch_failed()),
            Self::EnvironmentInstallFailed => Cow::Borrowed(text.environment_install_failed()),
            Self::EnvironmentRemoveFailed => Cow::Borrowed(text.environment_remove_failed()),
            Self::TunSaveFailed => Cow::Borrowed(text.tun_save_failed()),
            Self::DnsSaveFailed => Cow::Borrowed(text.dns_save_failed()),
            Self::SaveFailed => Cow::Borrowed(text.save_failed()),
            Self::LogLevelFailed => Cow::Borrowed(text.log_level_failed()),
            Self::ThemeFailed => Cow::Borrowed(text.theme_failed()),
            Self::LanguageFailed => Cow::Borrowed(text.language_failed()),
            Self::GeodataUpdated => Cow::Borrowed(text.geodata_updated()),
            Self::GeodataCurrent => Cow::Borrowed(text.geodata_current()),
            Self::GeodataUpdateFailed => Cow::Borrowed(text.geodata_update_failed()),
            Self::GeodataDownloaded => Cow::Borrowed(text.geodata_downloaded()),
            Self::GeodataDownloadFailed => Cow::Borrowed(text.geodata_download_failed()),
            Self::NewVersion(version) => Cow::Owned(text.new_version(version)),
            Self::UpdateCheckFailed => Cow::Borrowed(text.update_check_failed()),
            Self::UpgradeFailed => Cow::Borrowed(text.upgrade_failed()),
            Self::ProfileSaveFailed => Cow::Borrowed(text.profile_save_failed()),
            Self::DownloadFailed => Cow::Borrowed(text.download_failed()),
            Self::FileReadFailed => Cow::Borrowed(text.file_read_failed()),
            Self::ImportFailed => Cow::Borrowed(text.import_failed()),
            Self::ApplyFailed => Cow::Borrowed(text.apply_failed()),
            Self::DeleteFailed => Cow::Borrowed(text.delete_failed()),
            Self::RenameFailed => Cow::Borrowed(text.rename_failed()),
            Self::ReapplyFailed => Cow::Borrowed(text.reapply_failed()),
        }
    }
}

/// Optional body of a message or modal dialog alert, formatted against [`Text`]
/// when rendered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Detail {
    PortUnavailable {
        requested: u16,
        cause: PortUnavailable,
    },
    Error(UserError),
}

impl Detail {
    pub fn text<'a>(&'a self, text: Text) -> Cow<'a, str> {
        match self {
            Self::PortUnavailable { requested, cause } => Cow::Owned(match cause {
                PortUnavailable::InUse => text.port_in_use(*requested),
                PortUnavailable::Reserved => text.port_reserved(*requested),
            }),
            Self::Error(error) => Cow::Owned(text.user_error(error)),
        }
    }
}

impl From<UserError> for Detail {
    fn from(error: UserError) -> Self {
        Self::Error(error)
    }
}

impl From<String> for Detail {
    fn from(value: String) -> Self {
        Self::Error(UserError::Message(value))
    }
}

impl From<&str> for Detail {
    fn from(value: &str) -> Self {
        Self::Error(UserError::Message(value.into()))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    pub id: u64,
    pub level: Level,
    pub source: Source,
    pub title: Title,
    pub detail: Option<Detail>,
    pub at_unix: i64,
    /// How many times it happened in a row.
    pub count: u32,
    pub unread: bool,
}

#[derive(Debug, Default)]
pub struct MessageLog {
    entries: VecDeque<Message>,
    next_id: u64,
}

impl MessageLog {
    /// Records a message; the same source and title right after the newest
    /// entry folds into it, counting once more.
    pub fn push(
        &mut self,
        level: Level,
        source: Source,
        title: Title,
        detail: Option<Detail>,
        at_unix: i64,
    ) {
        if let Some(newest) = self.entries.front_mut() {
            if newest.source == source && newest.title == title {
                newest.count += 1;
                newest.level = level;
                newest.detail = detail;
                newest.at_unix = at_unix;
                newest.unread = true;
                return;
            }
        }
        self.next_id += 1;
        self.entries.push_front(Message {
            id: self.next_id,
            level,
            source,
            title,
            detail,
            at_unix,
            count: 1,
            unread: true,
        });
        self.entries.truncate(LIMIT);
    }

    pub fn mark_read(&mut self) {
        for entry in &mut self.entries {
            entry.unread = false;
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// The newest message not read yet.
    pub fn newest_unread(&self) -> Option<&Message> {
        self.entries.iter().find(|entry| entry.unread)
    }

    pub fn highest_unread(&self) -> Option<Level> {
        self.entries
            .iter()
            .filter(|entry| entry.unread)
            .map(|entry| entry.level)
            .max()
    }

    /// Newest first.
    pub fn entries(&self) -> impl Iterator<Item = &Message> {
        self.entries.iter()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::Lang;

    #[test]
    fn repeats_fold_into_the_newest_entry_and_count() {
        let mut log = MessageLog::default();
        log.push(Level::Warning, Source::Tun, Title::TunInterrupted, None, 1);
        log.push(
            Level::Warning,
            Source::Tun,
            Title::TunInterrupted,
            Some("again".into()),
            5,
        );
        let entries: Vec<_> = log.entries().collect();
        assert_eq!(entries.len(), 1);
        assert_eq!((entries[0].count, entries[0].at_unix), (2, 5));
        assert_eq!(
            entries[0]
                .detail
                .as_ref()
                .map(|d| d.text(Text(Lang::En)).into_owned()),
            Some("again".into())
        );

        log.push(Level::Info, Source::Tun, Title::TunRecovered, None, 6);
        log.push(Level::Warning, Source::Tun, Title::TunInterrupted, None, 7);
        assert_eq!(
            log.entries().count(),
            3,
            "only a repeat of the newest entry folds"
        );
    }

    #[test]
    fn unread_messages_and_levels_reset_when_read() {
        let mut log = MessageLog::default();
        let unread = |log: &MessageLog| {
            (
                log.newest_unread().map(|entry| entry.title.clone()),
                log.highest_unread(),
            )
        };
        log.push(Level::Error, Source::Tun, Title::TunOnFailed, None, 1);
        log.push(
            Level::Info,
            Source::Configuration,
            Title::ConfigurationPending,
            None,
            2,
        );
        assert_eq!(
            unread(&log),
            (Some(Title::ConfigurationPending), Some(Level::Error))
        );
        log.mark_read();
        assert_eq!(unread(&log), (None, None));
        log.push(
            Level::Info,
            Source::Configuration,
            Title::ConfigurationPending,
            None,
            3,
        );
        assert_eq!(
            unread(&log),
            (Some(Title::ConfigurationPending), Some(Level::Info)),
            "a repeat is unread again"
        );
        assert_eq!(log.len(), 2);
    }

    #[test]
    fn the_record_keeps_the_newest_entries() {
        let mut log = MessageLog::default();
        for index in 0..LIMIT + 10 {
            log.push(
                Level::Info,
                Source::Update,
                Title::NewVersion(index.to_string()),
                None,
                index as i64,
            );
        }
        assert_eq!(log.entries().count(), LIMIT);
        assert_eq!(
            log.entries().next().unwrap().title,
            Title::NewVersion((LIMIT + 9).to_string())
        );
    }

    #[test]
    fn stored_messages_render_in_whichever_language_is_requested() {
        let mut log = MessageLog::default();
        log.push(
            Level::Warning,
            Source::Listener,
            Title::PortFallback {
                requested: 7890,
                actual: 7891,
            },
            Some(Detail::PortUnavailable {
                requested: 7890,
                cause: PortUnavailable::InUse,
            }),
            10,
        );
        let entry = log.newest_unread().unwrap();
        assert_eq!(
            entry.title.text(Text(Lang::Zh)),
            "端口 7890 不可用，已改用 7891"
        );
        assert_eq!(
            entry.detail.as_ref().unwrap().text(Text(Lang::Zh)),
            "7890 已被其他程序占用"
        );
        assert_eq!(
            entry.title.text(Text(Lang::En)),
            "Port 7890 is unavailable; using 7891"
        );
        assert_eq!(
            entry.detail.as_ref().unwrap().text(Text(Lang::En)),
            "Another program uses 7890"
        );
    }
}
