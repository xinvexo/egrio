//! Structured user-facing errors produced by the desktop product backend.
//!
//! Product-level validation, reference-integrity, store, remote-fetch,
//! behavior and TUN-environment conditions are represented as typed variants so
//! `egrio-ui` renders them in the active interface language and re-renders
//! stored messages or open dialog alerts when the user switches languages.
//! [`Display`](std::fmt::Display) formats the canonical English diagnostic used
//! in logs and headless error chains.

use std::fmt;
use std::path::Path;

use egrio_core::ProxySupportIssue;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UserError {
    NoDataDir,
    NoActiveProfile,
    UnsupportedStoreSchema(i64),
    ProfileChanged,
    RuleProviderChanged,
    RecordNotFound,
    ProfileNameEmpty,
    ActiveProfileRequiresStopAndDelete,
    GlobalOutboundEmpty,
    InvalidGlobalOutbound(String),
    SelectedGroupGone,
    InvalidGroupMember,
    SavedButRuntimeFailed(Box<UserError>),
    RuleSetsCachedButRuntimeFailed(Box<UserError>),

    EntryNameEmpty,
    NameAlreadyUsed(String),
    DuplicateEntryName(String),
    SelectedInGroup {
        member: String,
        group: String,
    },
    SelectedAsGlobalOutbound(String),
    RoutedByRules {
        name: String,
        count: usize,
    },
    UsedAsDialerProxy {
        node: String,
        dialer: String,
    },
    InvalidGroupMemberEntry(String),
    InvalidReorder,
    UnsupportedNode(ProxySupportIssue),

    RulesGone,
    UnknownRuleOutbound(String),
    RuleMissingOutbound,
    RuleSetOnlyOnRuleSetRule,
    RuleSetNameEmpty,
    RuleSetNameHasComma,
    RuleSetAlreadyExists(String),
    RuleSetIntervalZero,
    UnsupportedRuleSetBehavior(String),
    UnsupportedRuleSetSource(String),
    RuleProviderMissingName,
    RuleProviderNotDeclared(String),
    RuleProviderNotFound(String),
    RuleProviderNoSource(String),
    RuleProviderBadBehavior(String),
    RuleProviderEmptyContent,
    RuleDownloadProfileChanged,
    RuleDownloadIncomplete,
    ItemFailures(Vec<(String, UserError)>),
    GeoDataUpdating,
    GeoDataApply(Box<UserError>),

    SubscriptionLinkList,
    ProfileNotMapping,
    UnsupportedTrafficMode(String),
    MixedPortZero,
    BindAddressIpv6Brackets,
    BindAddressInvalid,
    DnsEnableNotBool,
    UnsupportedDnsMode(String),
    DnsBootstrapRequiresIp,
    InvalidDnsServer,
    DnsUpstreamCredentials,
    UnsupportedDnsTransport(String),
    DnsPortZero,
    DnsPathRequiresHttp,
    DnsField {
        field: String,
        cause: Box<UserError>,
    },

    UnsupportedUrlScheme {
        scheme: String,
        https_only: bool,
    },
    UrlMissingHost,
    UrlHasCredentials,
    UrlForbiddenDestination(String),
    TooManyRedirects(usize),
    HttpStatus(u16),
    DownloadTimedOut {
        secs: u64,
        stalled: bool,
    },
    DownloadTooLarge(u64),
    Sha256Mismatch(String),
    PathIo {
        path: String,
        error: String,
    },

    LoginItemsApprovalRequired,
    LoginItemUnchanged,
    TunModeIsOn,
    TunSessionEnded,
    TunRecoveryFailed(Box<UserError>),
    CoreNotRunning,
    CoreStopping,
    ServiceNotInstalled,
    ServiceNotRegisteredFromThisApp,
    ServiceNotRunning,
    ServiceRegistrationFailed,
    ServiceRestartPending,
    ServiceStillAnswers,
    ServiceDidNotStart,
    ElevationCancelled,
    ElevationNotAuthorized,
    WintunMissing,
    ServiceExecutableMissing(String),
    PkexecMissing,

    /// Lower-level OS, TLS/HTTP transport, YAML syntax, or Core diagnostic text.
    Message(String),
}

impl UserError {
    pub fn message(text: impl Into<String>) -> Self {
        Self::Message(text.into())
    }

    pub fn path_io(path: &Path, error: impl fmt::Display) -> Self {
        Self::PathIo {
            path: path.display().to_string(),
            error: error.to_string(),
        }
    }
}

impl From<String> for UserError {
    fn from(diagnostic: String) -> Self {
        Self::Message(diagnostic)
    }
}

impl fmt::Display for UserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoDataDir => f.write_str("could not resolve application data directory"),
            Self::NoActiveProfile => f.write_str("no active profile: apply a profile first"),
            Self::UnsupportedStoreSchema(v) => write!(f, "unsupported profile store schema {v}"),
            Self::ProfileChanged => f.write_str("The profile changed while this edit was open"),
            Self::RuleProviderChanged => {
                f.write_str("the profile's rule provider changed; discarded the outdated download")
            }
            Self::RecordNotFound => f.write_str("record not found"),
            Self::ProfileNameEmpty => f.write_str("profile name cannot be empty"),
            Self::ActiveProfileRequiresStopAndDelete => {
                f.write_str("active profile requires stop and delete")
            }
            Self::GlobalOutboundEmpty => f.write_str("global outbound cannot be empty"),
            Self::InvalidGlobalOutbound(name) => {
                write!(
                    f,
                    "global outbound is not available in this profile: {name}"
                )
            }
            Self::SelectedGroupGone => f.write_str("selected policy group no longer exists"),
            Self::InvalidGroupMember => f.write_str("invalid selectable group member"),
            Self::SavedButRuntimeFailed(cause) => {
                write!(f, "profile saved but Runtime update failed: {cause}")
            }
            Self::RuleSetsCachedButRuntimeFailed(cause) => write!(
                f,
                "the rule sets were cached but the running profile did not take them: {cause}"
            ),
            Self::EntryNameEmpty => f.write_str("the entry has no name"),
            Self::NameAlreadyUsed(name) => write!(f, "The name '{name}' is already used"),
            Self::DuplicateEntryName(name) => {
                write!(
                    f,
                    "more than one entry is named {name}; fix it in the editor"
                )
            }
            Self::SelectedInGroup { member, group } => {
                write!(
                    f,
                    "{member} is selected in {group}; select another one first"
                )
            }
            Self::SelectedAsGlobalOutbound(name) => {
                write!(f, "{name} is the global outbound; select another one first")
            }
            Self::RoutedByRules { name, count } => {
                let rules = if *count == 1 {
                    "rule routes"
                } else {
                    "rules route"
                };
                write!(f, "{count} {rules} to {name}; change or delete them first")
            }
            Self::UsedAsDialerProxy { node, dialer } => {
                write!(f, "{node} connects through {dialer}; change it first")
            }
            Self::InvalidGroupMemberEntry(member) => {
                write!(f, "the group cannot have this member: {member}")
            }
            Self::InvalidReorder => f.write_str("the new order does not list every entry once"),
            Self::UnsupportedNode(issue) => fmt::Display::fmt(issue, f),
            Self::RulesGone => f.write_str("the rules to delete no longer exist"),
            Self::UnknownRuleOutbound(outbound) => {
                write!(f, "the rule's outbound is not in this profile: {outbound}")
            }
            Self::RuleMissingOutbound => f.write_str("the rule has no outbound"),
            Self::RuleSetOnlyOnRuleSetRule => {
                f.write_str("only a RULE-SET rule writes a rule-providers entry")
            }
            Self::RuleSetNameEmpty => f.write_str("rule set name cannot be empty"),
            Self::RuleSetNameHasComma => f.write_str("rule set name cannot contain commas"),
            Self::RuleSetAlreadyExists(name) => write!(f, "rule set '{name}' already exists"),
            Self::RuleSetIntervalZero => f.write_str("rule set interval must be greater than zero"),
            Self::UnsupportedRuleSetBehavior(behavior) => {
                write!(f, "unsupported rule set behavior: {behavior}")
            }
            Self::UnsupportedRuleSetSource(kind) => {
                write!(f, "unsupported rule set source type: {kind}")
            }
            Self::RuleProviderMissingName => {
                f.write_str("rule set rule is missing its provider name")
            }
            Self::RuleProviderNotDeclared(name) => {
                write!(f, "rule provider '{name}' is not declared in the source")
            }
            Self::RuleProviderNotFound(name) => write!(f, "rule provider '{name}' not found"),
            Self::RuleProviderNoSource(name) => {
                write!(
                    f,
                    "rule provider '{name}' {}",
                    crate::profile_source::NO_CONTENT
                )
            }
            Self::RuleProviderBadBehavior(name) => {
                write!(
                    f,
                    "rule provider '{name}' has an unsupported or missing behavior"
                )
            }
            Self::RuleProviderEmptyContent => f.write_str("The rule set has no parseable entries"),
            Self::RuleDownloadProfileChanged => {
                f.write_str("the profile changed while its rule sets were downloading")
            }
            Self::RuleDownloadIncomplete => f.write_str("the rule set download did not finish"),
            Self::GeoDataUpdating => f.write_str("GEODATA is already updating"),
            Self::GeoDataApply(cause) => write!(
                f,
                "GEODATA was saved but the running profile did not take it: {cause}"
            ),
            Self::ItemFailures(items) => {
                for (index, (name, err)) in items.iter().enumerate() {
                    if index > 0 {
                        f.write_str("; ")?;
                    }
                    write!(f, "{name}: {err}")?;
                }
                Ok(())
            }
            Self::SubscriptionLinkList => f.write_str(
                "the URL answered with a list of share links, not a Clash configuration; \
                 use the provider's Clash subscription link",
            ),
            Self::ProfileNotMapping => f.write_str("profile YAML must be a mapping"),
            Self::UnsupportedTrafficMode(mode) => {
                write!(f, "unsupported mode: {mode}; it is rule, global or direct")
            }
            Self::MixedPortZero => {
                f.write_str("mixed-port: 0 is unsupported: the Core requires a mixed listener")
            }
            Self::BindAddressIpv6Brackets => {
                f.write_str("bind-address brackets must contain an IPv6 address")
            }
            Self::BindAddressInvalid => f.write_str("bind-address must be an IP address or '*'"),
            Self::DnsEnableNotBool => f.write_str("dns.enable must be a boolean"),
            Self::UnsupportedDnsMode(mode) => {
                write!(f, "unsupported dns.enhanced-mode: {mode}")
            }
            Self::DnsBootstrapRequiresIp => f.write_str(
                "dns.default-nameserver must use numeric addresses to avoid bootstrap recursion",
            ),
            Self::InvalidDnsServer => {
                f.write_str("A DNS server must be system, an IP address, or a DNS URL")
            }
            Self::DnsUpstreamCredentials => {
                f.write_str("DNS upstream credentials/fragments are unsupported")
            }
            Self::UnsupportedDnsTransport(scheme) => {
                write!(f, "unsupported DNS transport: {scheme}")
            }
            Self::DnsPortZero => f.write_str("DNS upstream port must be nonzero"),
            Self::DnsPathRequiresHttp => {
                f.write_str("only HTTP/HTTPS DNS upstreams accept a path/query")
            }
            Self::DnsField { field, cause } => write!(f, "{field}: {cause}"),
            Self::UnsupportedUrlScheme { scheme, https_only } => {
                if *https_only {
                    write!(
                        f,
                        "unsupported URL scheme '{scheme}'; only https is allowed here"
                    )
                } else {
                    write!(
                        f,
                        "unsupported URL scheme '{scheme}'; only http and https are allowed"
                    )
                }
            }
            Self::UrlMissingHost => f.write_str("URL must include a host"),
            Self::UrlHasCredentials => f.write_str("URL must not contain embedded credentials"),
            Self::UrlForbiddenDestination(host) => {
                write!(f, "URL must not point at the host or its LAN ({host})")
            }
            Self::TooManyRedirects(max) => write!(f, "URL redirected more than {max} times"),
            Self::HttpStatus(status) => write!(f, "HTTP {status}"),
            Self::DownloadTimedOut { secs, stalled } => {
                if *stalled {
                    write!(f, "download stalled: nothing arrived for {secs}s")
                } else {
                    write!(f, "download timed out after {secs}s")
                }
            }
            Self::DownloadTooLarge(limit) => {
                write!(f, "download exceeds the {limit} byte limit")
            }
            Self::Sha256Mismatch(name) => write!(f, "{name} does not match its SHA-256"),
            Self::PathIo { path, error } => write!(f, "{path}: {error}"),
            Self::LoginItemsApprovalRequired => {
                f.write_str("allow Egrio in System Settings > General > Login Items")
            }
            Self::LoginItemUnchanged => f.write_str("the login item did not change"),
            Self::TunModeIsOn => f.write_str("TUN mode is on"),
            Self::TunSessionEnded => f.write_str("the TUN mode platform session ended"),
            Self::TunRecoveryFailed(cause) => write!(f, "TUN mode could not be restored: {cause}"),
            Self::CoreNotRunning => f.write_str("native Core is not running"),
            Self::CoreStopping => f.write_str("native Core is stopping"),
            Self::ServiceNotInstalled => f.write_str("the Egrio service is not installed"),
            Self::ServiceNotRegisteredFromThisApp => {
                f.write_str("the Egrio service is not registered from this app")
            }
            Self::ServiceNotRunning => f.write_str("the Egrio service is not running"),
            Self::ServiceRegistrationFailed => {
                f.write_str("the Egrio service could not be registered")
            }
            Self::ServiceRestartPending => {
                f.write_str("the updated Egrio service is installed and waiting to restart")
            }
            Self::ServiceStillAnswers => f.write_str("the Egrio service still answers"),
            Self::ServiceDidNotStart => f.write_str("the Egrio service did not start"),
            Self::ElevationCancelled => f.write_str("administrator approval was cancelled"),
            Self::ElevationNotAuthorized => {
                f.write_str("administrator authorization was not granted")
            }
            Self::WintunMissing => f.write_str("wintun.dll is missing beside Egrio"),
            Self::ServiceExecutableMissing(name) => {
                write!(f, "{name} is missing beside Egrio")
            }
            Self::PkexecMissing => f.write_str("pkexec is not installed"),
            Self::Message(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for UserError {}
