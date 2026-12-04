//! Every string the interface shows, in Chinese and English. Each string is a
//! method: a missing translation or a wrong argument fails to compile.
//! Chinese uses full-width punctuation; English plurals are decided here.

pub use egrio_desktop::ui_text::Lang;

mod errors;
mod profiles;
mod rules_settings;
mod telemetry;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Text(pub Lang);

impl Text {
    pub fn current() -> Self {
        Self(Lang::current())
    }
}

/// Static bilingual documentation or label text paired at compile time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Doc {
    pub zh: &'static str,
    pub en: &'static str,
}

impl Doc {
    pub const fn text(&self, lang: Lang) -> &'static str {
        match lang {
            Lang::Zh => self.zh,
            Lang::En => self.en,
        }
    }
}

pub const fn doc(zh: &'static str, en: &'static str) -> Doc {
    Doc { zh, en }
}

macro_rules! strings {
    ($($name:ident => $zh:literal, $en:literal;)*) => {
        impl crate::text::Text {
            $(pub fn $name(&self) -> &'static str {
                match self.0 {
                    crate::text::Lang::Zh => $zh,
                    crate::text::Lang::En => $en,
                }
            })*
        }
    };
}

pub(super) use strings;

strings! {
    nav_activity => "活动", "Activity";
    nav_nodes => "节点", "Nodes";
    nav_policies => "策略", "Policies";
    nav_profiles => "配置", "Profiles";
    nav_rules => "规则", "Rules";
    nav_connections => "连接", "Connections";
    nav_logs => "日志", "Logs";
    nav_settings => "设置", "Settings";

    system_proxy => "系统代理", "System Proxy";
    tun => "TUN 模式", "TUN Mode";
    mode => "模式", "Mode";
    mode_rule => "规则", "Rule";
    mode_global => "全局", "Global";
    mode_direct => "直连", "Direct";
    needs_profile => "没有配置", "No profile";

    system_proxy_on_failed => "开启系统代理失败", "Couldn't turn on System Proxy";
    system_proxy_off_failed => "关闭系统代理失败", "Couldn't turn off System Proxy";
    tun_on_failed => "开启 TUN 模式失败", "Couldn't turn on TUN Mode";
    rule_sets_downloading => "正在下载规则集", "Downloading rule sets";
    rule_sets_failed => "规则集下载失败，请切换节点", "Couldn't download the rule sets; switch nodes";
    tun_off_failed => "关闭 TUN 模式失败", "Couldn't turn off TUN Mode";
    tun_approval => "TUN 模式需要批准", "TUN Mode needs approval";
    tun_not_restored => "TUN 环境未就绪，TUN 模式没有开启", "TUN Mode stayed off: its environment isn't ready";
    mode_failed => "切换代理模式失败", "Couldn't switch the mode";

    guard_reasserted => "系统代理被其他程序修改，已恢复", "Another program changed the system proxy; restored";
    guard_yielded => "系统代理被其他程序接管，Egrio 已关闭系统代理", "Another program took over the system proxy; Egrio turned System Proxy off";
    tun_interrupted => "TUN 模式中断，正在恢复", "TUN Mode was interrupted; restoring";
    tun_recovered => "TUN 模式已恢复", "TUN Mode restored";
    tun_recovery_failed => "TUN 模式未能恢复", "TUN Mode could not be restored";

    configuration_pending => "配置等待应用", "Configuration is pending";
    configuration_cleanup_pending => "配置已应用，旧连接仍在清理", "Configuration applied; connection cleanup pending";
    configuration_rejected => "配置变更被拒绝", "Configuration change rejected";
    configuration_degraded => "配置应用未完成", "Configuration update incomplete";

    loading => "加载中…", "Loading…";
    fetch_failed => "获取失败", "Unavailable";
    view_all => "查看全部", "View All";
    copy => "复制", "Copy";
    copied => "已复制", "Copied";

    messages => "消息", "Messages";
    messages_empty => "没有消息", "No messages";
    messages_clear => "清空", "Clear";
    source_tun => "TUN 模式", "TUN Mode";
    source_system_proxy => "系统代理", "System Proxy";
    source_configuration => "配置", "Configuration";
    source_connections => "连接", "Connections";
    source_listener => "本机代理", "Local Proxy";
    source_startup => "启动", "Startup";
    source_rules => "规则", "Rules";
    source_update => "更新", "Updates";
    source_settings => "设置", "Settings";
    source_geodata => "GEODATA", "GEODATA";
    session_restore_failed => "恢复上次会话的网络设置失败", "Couldn't restore the last session's network settings";

    tray_show => "显示主界面", "Show Main Window";
    tray_quit => "退出", "Quit";
    tray_outbound_mode => "出站模式", "Outbound Mode";
    tray_latency_test => "延迟测试", "Test Latency";
    tray_latency_testing => "延迟测试中…", "Testing Latency…";
    select_failed => "切换节点失败", "Couldn't switch the node";

    menu_file => "文件", "File";
    menu_hide => "隐藏 Egrio", "Hide Egrio";
    menu_quit => "退出 Egrio", "Quit Egrio";
    menu_edit => "编辑", "Edit";
    menu_undo => "撤销", "Undo";
    menu_redo => "重做", "Redo";
    menu_cut => "剪切", "Cut";
    menu_copy => "拷贝", "Copy";
    menu_paste => "粘贴", "Paste";
    menu_select_all => "全选", "Select All";
    menu_window => "窗口", "Window";
    menu_minimize => "最小化", "Minimize";
    menu_close => "关闭", "Close";

    delete => "删除", "Delete";
    cancel => "取消", "Cancel";
    ok => "确定", "OK";
    revert => "还原", "Revert";
    save => "保存", "Save";
    updated_just_now => "刚刚更新", "Updated just now";
}

impl Text {
    /// Modal alert shown before any window exists when startup fails.
    pub fn startup_failed(&self, message: &str) -> String {
        match self.0 {
            Lang::Zh => format!("启动未完成，原配置数据已保留。请处理以下错误后重新启动。\n{message}"),
            Lang::En => format!(
                "Egrio could not finish starting. Your profile data was kept; resolve the error below and launch Egrio again.\n{message}"
            ),
        }
    }

    pub fn windows_runtime_unavailable(&self, runtime: &str, error: &str) -> String {
        match self.0 {
            Lang::Zh => format!("{runtime} 或更新版本不可用：{error}"),
            Lang::En => format!("{runtime} or newer is not available: {error}"),
        }
    }

    /// A message on one line: its title, then its detail.
    pub fn message_line(&self, title: &str, detail: &str) -> String {
        match self.0 {
            Lang::Zh => format!("{title}：{detail}"),
            Lang::En => format!("{title}: {detail}"),
        }
    }

    pub fn message_count(&self, count: usize) -> String {
        match (self.0, count) {
            (Lang::Zh, _) => format!("{count} 条消息"),
            (Lang::En, 1) => "1 message".into(),
            (Lang::En, _) => format!("{count} messages"),
        }
    }

    /// When something last changed: relative within a week ("3 小时前更新",
    /// "Updated yesterday"), then the date; `None` when the time is unknown.
    pub fn updated_at(&self, updated_unix: i64, now_unix: i64) -> Option<String> {
        use chrono::{Datelike, TimeZone};
        const MINUTE: i64 = 60;
        const HOUR: i64 = 60 * MINUTE;
        const DAY: i64 = 24 * HOUR;
        if updated_unix <= 0 {
            return None;
        }
        let elapsed = (now_unix - updated_unix).max(0);
        if elapsed < MINUTE {
            return Some(self.updated_just_now().into());
        }
        let plural = |count: i64, unit: &str| {
            if count == 1 {
                format!("1 {unit} ago")
            } else {
                format!("{count} {unit}s ago")
            }
        };
        let time = match (self.0, elapsed) {
            (Lang::Zh, elapsed) if elapsed < HOUR => format!("{}分钟前", elapsed / MINUTE),
            (Lang::En, elapsed) if elapsed < HOUR => plural(elapsed / MINUTE, "minute"),
            (Lang::Zh, elapsed) if elapsed < DAY => format!("{}小时前", elapsed / HOUR),
            (Lang::En, elapsed) if elapsed < DAY => plural(elapsed / HOUR, "hour"),
            (Lang::Zh, elapsed) if elapsed < 2 * DAY => "昨天".into(),
            (Lang::En, elapsed) if elapsed < 2 * DAY => "yesterday".into(),
            (Lang::Zh, elapsed) if elapsed < 3 * DAY => "前天".into(),
            (Lang::Zh, elapsed) if elapsed < 7 * DAY => format!("{}天前", elapsed / DAY),
            (Lang::En, elapsed) if elapsed < 7 * DAY => plural(elapsed / DAY, "day"),
            _ => {
                let date = chrono::Local.timestamp_opt(updated_unix, 0).single()?;
                let this_year = chrono::Local
                    .timestamp_opt(now_unix, 0)
                    .single()
                    .is_some_and(|now| now.year() == date.year());
                match (self.0, this_year) {
                    (Lang::Zh, true) => format!("{}月{}日", date.month(), date.day()),
                    (Lang::Zh, false) => {
                        format!("{}年{}月{}日", date.year(), date.month(), date.day())
                    }
                    (Lang::En, true) => date.format("%b %-d").to_string(),
                    (Lang::En, false) => date.format("%b %-d, %Y").to_string(),
                }
            }
        };
        Some(match self.0 {
            Lang::Zh => format!("{time}更新"),
            Lang::En => format!("Updated {time}"),
        })
    }

    pub fn port_fallback(&self, requested: u16, actual: u16) -> String {
        match self.0 {
            Lang::Zh => format!("端口 {requested} 不可用，已改用 {actual}"),
            Lang::En => format!("Port {requested} is unavailable; using {actual}"),
        }
    }

    pub fn port_in_use(&self, requested: u16) -> String {
        match self.0 {
            Lang::Zh => format!("{requested} 已被其他程序占用"),
            Lang::En => format!("Another program uses {requested}"),
        }
    }

    pub fn port_reserved(&self, requested: u16) -> String {
        match self.0 {
            Lang::Zh => format!("{requested} 被系统保留或被其他程序独占"),
            Lang::En => format!("The system reserves {requested}, or another program holds it"),
        }
    }

    pub fn tun_interrupted_tooltip(&self, reason: &egrio_desktop::user_error::UserError) -> String {
        let reason = self.user_error(reason);
        match self.0 {
            Lang::Zh => format!("TUN 模式意外中断：{reason}"),
            Lang::En => format!("TUN Mode was interrupted: {reason}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 24 * 60 * 60;

    #[test]
    fn update_times_read_relative_within_a_week() {
        // Noon on 2026-06-15 UTC: far from a year's edge in any time zone.
        let now = 1_781_524_800;
        let zh = Text(Lang::Zh);
        let en = Text(Lang::En);
        assert_eq!(zh.updated_at(0, now), None);
        assert_eq!(
            en.updated_at(now - 30, now).as_deref(),
            Some("Updated just now")
        );
        assert_eq!(
            zh.updated_at(now - 5 * 60, now).as_deref(),
            Some("5分钟前更新")
        );
        assert_eq!(
            en.updated_at(now - 60, now).as_deref(),
            Some("Updated 1 minute ago")
        );
        assert_eq!(
            en.updated_at(now - 3 * 3600, now).as_deref(),
            Some("Updated 3 hours ago")
        );
        assert_eq!(zh.updated_at(now - DAY, now).as_deref(), Some("昨天更新"));
        assert_eq!(
            en.updated_at(now - DAY, now).as_deref(),
            Some("Updated yesterday")
        );
        assert_eq!(
            zh.updated_at(now - 2 * DAY, now).as_deref(),
            Some("前天更新")
        );
        assert_eq!(
            en.updated_at(now - 3 * DAY, now).as_deref(),
            Some("Updated 3 days ago")
        );
    }

    #[test]
    fn older_update_times_read_as_a_date_with_the_year_when_it_differs() {
        let now = 1_781_524_800;
        let zh = Text(Lang::Zh);
        let en = Text(Lang::En);
        let month_ago = now - 30 * DAY;
        assert!(zh.updated_at(month_ago, now).unwrap().ends_with("日更新"));
        assert!(!en.updated_at(month_ago, now).unwrap().contains(','));
        let year_ago = now - 400 * DAY;
        assert!(zh.updated_at(year_ago, now).unwrap().contains("年"));
        assert!(en.updated_at(year_ago, now).unwrap().contains(", 2025"));
    }

    #[test]
    fn startup_failure_message_is_localized_for_both_languages() {
        let zh = Text(Lang::Zh).startup_failed("lock busy");
        let en = Text(Lang::En).startup_failed("lock busy");
        assert!(zh.starts_with("启动未完成"));
        assert!(zh.ends_with("\nlock busy"));
        assert!(en.starts_with("Egrio could not finish starting."));
        assert!(en.ends_with("\nlock busy"));
    }
}
