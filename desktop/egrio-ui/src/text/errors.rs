//! Bilingual rendering of structured backend errors and node support issues.
//!
//! Node issues use the Core's English diagnostic and an exhaustive Chinese
//! translation. Product errors have their own interface wording in both languages.

use egrio_core::ProxySupportIssue;
use egrio_desktop::user_error::UserError;

use super::{Lang, Text};

impl Text {
    pub fn proxy_support_issue(&self, issue: &ProxySupportIssue) -> String {
        match self.0 {
            Lang::En => issue.to_string(),
            Lang::Zh => match issue {
                ProxySupportIssue::UnsupportedProtocol(proto) => format!("暂不支持 {proto} 节点"),
                ProxySupportIssue::MissingServerAddress => "节点缺少服务器地址".into(),
                ProxySupportIssue::OpenVpnMissingConfig => {
                    "OpenVPN 节点未指定 config（.ovpn 文件）".into()
                }
                ProxySupportIssue::WireGuardMissingAddress => {
                    "WireGuard 节点缺少隧道地址（ip 或 ipv6）".into()
                }
                ProxySupportIssue::DialerProxyUnknown(via) => {
                    format!("前置代理“{via}”不在当前配置的节点或策略组中")
                }
                ProxySupportIssue::DialerProxyLoop(via) => format!("前置代理链路在“{via}”处成环"),
                ProxySupportIssue::DialerProxyUnusable { via, issue } => {
                    format!("前置代理“{via}”不可用：{}", self.proxy_support_issue(issue))
                }
                ProxySupportIssue::UnsupportedOption(reason) => reason.clone(),
            },
        }
    }

    pub fn unsupported_node_hint(&self, issue: &ProxySupportIssue) -> String {
        self.unsupported_hint(&self.proxy_support_issue(issue))
    }

    pub fn item_failures(&self, items: &[(String, UserError)]) -> String {
        items
            .iter()
            .map(|(name, err)| self.message_line(name, &self.user_error(err)))
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn user_error(&self, error: &UserError) -> String {
        match error {
            UserError::ItemFailures(items) => self.item_failures(items),
            _ if self.0 == Lang::En => error.to_string(),
            UserError::GeoDataUpdating => "GEODATA 正在更新".into(),
            UserError::GeoDataApply(cause) => self.message_line(
                "GEODATA 已保存，但未能应用到运行中的配置",
                &self.user_error(cause),
            ),
            UserError::NoActiveProfile => self.nodes_no_profile().into(),
            UserError::NoDataDir => "无法定位应用数据目录".into(),
            UserError::UnsupportedStoreSchema(v) => {
                format!("不支持的配置存储版本 {v}")
            }
            UserError::ProfileChanged => "配置文件已被修改".into(),
            UserError::RuleProviderChanged => "规则集定义已变更，过期下载结果已丢弃".into(),
            UserError::RecordNotFound => "找不到对应条目".into(),
            UserError::ProfileNameEmpty => "配置名称不能为空".into(),
            UserError::ActiveProfileRequiresStopAndDelete => "该配置正在使用中".into(),
            UserError::GlobalOutboundEmpty => "全局出站不能为空".into(),
            UserError::InvalidGlobalOutbound(name) => {
                format!("当前配置中没有全局出站“{name}”")
            }
            UserError::SelectedGroupGone => "所选策略组已不存在".into(),
            UserError::InvalidGroupMember => "所选成员不在该策略组中".into(),
            UserError::SavedButRuntimeFailed(cause) => {
                format!(
                    "配置已保存，但未能应用到运行中的 Core：{}",
                    self.user_error(cause)
                )
            }
            UserError::RuleSetsCachedButRuntimeFailed(cause) => {
                format!(
                    "规则集已保存，但未能应用到运行中的配置：{}",
                    self.user_error(cause)
                )
            }
            UserError::EntryNameEmpty => "名称不能为空".into(),
            UserError::NameAlreadyUsed(name) => {
                format!("名称“{name}”已被使用")
            }
            UserError::DuplicateEntryName(name) => {
                format!("配置中存在多个名为“{name}”的条目")
            }
            UserError::SelectedInGroup { member, group } => {
                format!("策略组“{group}”当前选中的是“{member}”")
            }
            UserError::SelectedAsGlobalOutbound(name) => {
                format!("“{name}”是当前选中的全局出站")
            }
            UserError::RoutedByRules { name, count } => {
                format!("有 {count} 条规则指向“{name}”")
            }
            UserError::UsedAsDialerProxy { node, dialer } => {
                format!("节点“{node}”使用“{dialer}”作为前置代理")
            }
            UserError::InvalidGroupMemberEntry(member) => {
                format!("策略组不能包含成员“{member}”")
            }
            UserError::InvalidReorder => "新顺序与当前条目列表不一致".into(),
            UserError::UnsupportedNode(issue) => self.proxy_support_issue(issue),
            UserError::RulesGone => "要删除的规则已不存在".into(),
            UserError::UnknownRuleOutbound(outbound) => {
                format!("当前配置中没有出站“{outbound}”")
            }
            UserError::RuleMissingOutbound => "规则缺少出站".into(),
            UserError::RuleSetOnlyOnRuleSetRule => "只有 RULE-SET 规则包含规则集定义".into(),
            UserError::RuleSetNameEmpty => "规则集名称不能为空".into(),
            UserError::RuleSetNameHasComma => "规则集名称不能包含逗号".into(),
            UserError::RuleSetAlreadyExists(name) => {
                format!("规则集“{name}”已存在")
            }
            UserError::RuleSetIntervalZero => "更新间隔必须为大于 0 的秒数".into(),
            UserError::UnsupportedRuleSetBehavior(behavior) => {
                format!("不支持的规则集匹配行为：{behavior}")
            }
            UserError::UnsupportedRuleSetSource(kind) => {
                format!("不支持的规则集加载方式：{kind}")
            }
            UserError::RuleProviderMissingName => "RULE-SET 规则缺少规则集名称".into(),
            UserError::RuleProviderNotDeclared(name) => {
                format!("配置中未定义规则集“{name}”")
            }
            UserError::RuleProviderNotFound(name) => {
                format!("找不到规则集“{name}”")
            }
            UserError::RuleProviderNoSource(name) => {
                format!("规则集“{name}”没有可加载的来源")
            }
            UserError::RuleProviderBadBehavior(name) => {
                format!("规则集“{name}”缺少或使用了不支持的 behavior")
            }
            UserError::RuleProviderEmptyContent => "规则集内容没有可解析的条目".into(),
            UserError::RuleDownloadProfileChanged => "规则集下载期间配置已变更".into(),
            UserError::RuleDownloadIncomplete => "规则集下载未完成".into(),
            UserError::SubscriptionLinkList => {
                "该地址返回的是分享链接列表，不是 Clash YAML 配置".into()
            }
            UserError::ProfileNotMapping => "配置文件顶层必须是 YAML 键值映射".into(),
            UserError::UnsupportedTrafficMode(mode) => {
                format!("不支持的 mode“{mode}”，可用：rule、global、direct")
            }
            UserError::MixedPortZero => "不支持 mixed-port: 0，Core 需要本地混合监听端口".into(),
            UserError::BindAddressIpv6Brackets => "bind-address 方括号内必须是 IPv6 地址".into(),
            UserError::BindAddressInvalid => "bind-address 必须是 IP 地址或 *".into(),
            UserError::DnsEnableNotBool => "dns.enable 必须是布尔值".into(),
            UserError::UnsupportedDnsMode(mode) => {
                format!("不支持的 dns.enhanced-mode：{mode}")
            }
            UserError::DnsBootstrapRequiresIp => {
                "dns.default-nameserver 必须使用数字 IP 地址".into()
            }
            UserError::InvalidDnsServer => {
                "DNS 服务器必须是 system、IP 地址或有效的 DNS URL".into()
            }
            UserError::DnsUpstreamCredentials => "DNS 上游地址不支持内嵌凭据或 URL 片段".into(),
            UserError::UnsupportedDnsTransport(scheme) => {
                format!("不支持的 DNS 传输协议：{scheme}")
            }
            UserError::DnsPortZero => "DNS 上游端口不能为 0".into(),
            UserError::DnsPathRequiresHttp => "只有 HTTP/HTTPS DNS 上游支持路径或查询参数".into(),
            UserError::DnsField { field, cause } => {
                self.message_line(field, &self.user_error(cause))
            }
            UserError::UnsupportedUrlScheme { scheme, https_only } => {
                if *https_only {
                    format!("不支持的 URL 协议“{scheme}”，此处仅允许 https")
                } else {
                    format!("不支持的 URL 协议“{scheme}”，仅允许 http 与 https")
                }
            }
            UserError::UrlMissingHost => "URL 缺少主机名".into(),
            UserError::UrlHasCredentials => "URL 不能包含内嵌凭据".into(),
            UserError::UrlForbiddenDestination(host) => {
                format!("URL 不能指向本机或局域网地址（{host}）")
            }
            UserError::TooManyRedirects(max) => {
                format!("URL 重定向超过 {max} 次")
            }
            UserError::HttpStatus(status) => format!("HTTP {status}"),
            UserError::DownloadTimedOut {
                secs,
                stalled: true,
            } => {
                format!("下载中断：{secs} 秒内未收到数据")
            }
            UserError::DownloadTimedOut {
                secs,
                stalled: false,
            } => {
                format!("下载超时（{secs} 秒）")
            }
            UserError::DownloadTooLarge(limit) => {
                format!("文件超过大小上限（{limit} 字节）")
            }
            UserError::Sha256Mismatch(name) => {
                format!("{name} 的 SHA-256 校验不匹配")
            }
            UserError::PathIo { path, error } => self.message_line(path, error),
            UserError::LoginItemsApprovalRequired => {
                "需要在系统设置的“登录项与扩展”中允许 Egrio".into()
            }
            UserError::LoginItemUnchanged => "登录项状态未改变".into(),
            UserError::TunModeIsOn => "TUN 模式正在运行".into(),
            UserError::TunSessionEnded => "平台的 TUN 会话已结束".into(),
            UserError::TunRecoveryFailed(cause) => {
                self.message_line(self.tun_recovery_failed(), &self.user_error(cause))
            }
            UserError::CoreNotRunning => "Core 未运行".into(),
            UserError::CoreStopping => "Core 正在停止".into(),
            UserError::ServiceNotInstalled => "Egrio 服务尚未安装".into(),
            UserError::ServiceNotRegisteredFromThisApp => {
                "系统中注册的 Egrio 服务不属于当前应用".into()
            }
            UserError::ServiceNotRunning => "Egrio 服务未运行".into(),
            UserError::ServiceRegistrationFailed => "未能注册 Egrio 服务".into(),
            UserError::ServiceRestartPending => "新版 Egrio 服务已安装，正在等待重启切换".into(),
            UserError::ServiceStillAnswers => "Egrio 服务仍在运行".into(),
            UserError::ServiceDidNotStart => "Egrio 服务未能启动".into(),
            UserError::ElevationCancelled => "已取消管理员授权".into(),
            UserError::ElevationNotAuthorized => "未获得管理员授权".into(),
            UserError::WintunMissing => "应用目录缺少 wintun.dll".into(),
            UserError::ServiceExecutableMissing(name) => {
                format!("应用旁缺少 {name}")
            }
            UserError::PkexecMissing => "系统未安装 pkexec".into(),
            UserError::Message(message) => message.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structured_errors_and_node_issues_render_in_both_languages() {
        let zh = Text(Lang::Zh);
        let en = Text(Lang::En);

        let routed_one = UserError::RoutedByRules {
            name: "HK".into(),
            count: 1,
        };
        let routed_many = UserError::RoutedByRules {
            name: "HK".into(),
            count: 3,
        };
        assert_eq!(zh.user_error(&routed_one), "有 1 条规则指向“HK”");
        assert_eq!(
            en.user_error(&routed_one),
            "1 rule routes to HK; change or delete them first"
        );
        assert_eq!(
            en.user_error(&routed_many),
            "3 rules route to HK; change or delete them first"
        );

        let nested = ProxySupportIssue::DialerProxyUnusable {
            via: "Relay".into(),
            issue: Box::new(ProxySupportIssue::UnsupportedProtocol("vmess".into())),
        };
        assert_eq!(
            zh.unsupported_node_hint(&nested),
            "Egrio 暂不能连接此节点：前置代理“Relay”不可用：暂不支持 vmess 节点"
        );
        assert_eq!(
            en.unsupported_node_hint(&nested),
            "Egrio can't connect through this node yet: dialer-proxy 'Relay' cannot be used: vmess nodes are not supported yet"
        );

        assert_eq!(
            zh.user_error(&UserError::ElevationCancelled),
            "已取消管理员授权"
        );
        assert_eq!(
            en.user_error(&UserError::ElevationCancelled),
            "administrator approval was cancelled"
        );
        assert_eq!(
            zh.user_error(&UserError::ElevationNotAuthorized),
            "未获得管理员授权"
        );
        assert_eq!(
            en.user_error(&UserError::ElevationNotAuthorized),
            "administrator authorization was not granted"
        );
        assert_eq!(
            zh.user_error(&UserError::PkexecMissing),
            "系统未安装 pkexec"
        );
        assert_eq!(
            zh.user_error(&UserError::ServiceDidNotStart),
            "Egrio 服务未能启动"
        );
    }
}
