//! Strings for rules, rule sets, settings, updates, and DNS/TUN dialogs.

use super::{strings, Lang, Text};

strings! {
    rules_filter => "筛选类型、内容或出站", "Filter by type, content or outbound";
    rules_empty => "当前配置没有规则", "This profile has no rules";
    rules_no_match => "没有匹配的规则", "No matching rules";
    col_kind => "类型", "Type";
    col_payload => "内容", "Content";
    col_hits => "命中", "Hits";
    not_fetched => "未下载", "Not downloaded";
    not_read => "未读取", "Not read";
    test_route => "测试路由", "Test Route";
    run_test => "测试", "Test";
    route_target_placeholder => "域名或 IP", "Domain or IP";
    route_test_saved => "Core 未运行", "The Core isn't running";
    refresh_providers => "更新规则集", "Update rule sets";
    no_rule_sets_to_update => "没有可更新的规则集", "No rule sets to update";
    reset_hits => "重置命中统计", "Reset hit counts";
    add_rule => "新增规则", "Add Rule";
    edit_rule => "编辑规则", "Edit Rule";
    field_kind => "类型", "Type";
    field_payload => "内容", "Content";
    field_country => "国家或地区", "Country or region";
    field_network => "传输协议", "Transport";
    field_rule_set_source => "规则集来源", "Rule set";
    new_rule_set => "新建规则集", "New rule set";
    field_rule_set_name => "规则集名称", "Rule set name";
    field_behavior => "匹配行为", "Behavior";
    field_source_type => "加载方式", "Source";
    field_url => "URL 地址", "URL";
    field_file_path => "文件路径", "File path";
    rule_set_path_placeholder => "必填，绝对路径或 ~/…", "Required, full path or ~/…";
    behavior_domain => "domain（域名）", "domain";
    behavior_ipcidr => "ipcidr（目标网段）", "ipcidr";
    behavior_classical => "classical（完整规则）", "classical";
    source_http => "http（远程下载）", "http (URL)";
    source_file => "file（本地文件）", "file (local)";
    source_inline => "inline（内联条目）", "inline";
    inline_badge => "内联", "Inline";
    field_inline_entries => "内联条目", "Entries";
    inline_entries_empty => "没有内联条目", "No entries";
    inline_entry_add => "新增条目", "Add entry";
    inline_entry_remove => "删除条目", "Remove entry";
    pick_file => "选择…", "Choose…";
    rule_add_failed => "添加规则失败", "Couldn't add the rule";
    rule_update_failed => "更新规则失败", "Couldn't update the rule";
    rules_delete_failed => "删除规则失败", "Couldn't delete the rules";
    rules_reorder_failed => "调整规则顺序失败", "Couldn't reorder the rules";
    providers_refresh_failed => "更新规则集失败", "Couldn't update the rule sets";
    provider_fetch_failed => "加载规则集失败", "Couldn't load the rule set";

    settings_network => "网络", "Network";
    settings_general => "通用", "General";
    settings_appearance => "外观", "Appearance";
    settings_about => "关于", "About";
    environment_install => "安装环境", "Install environment";
    environment_install_failed => "环境安装失败", "Environment installation failed";
    environment_remove => "卸载环境", "Uninstall environment";
    environment_remove_failed => "环境卸载失败", "Environment uninstallation failed";
    tun_configuration => "TUN 配置", "TUN Configuration";
    tun_exclude_addresses => "排除地址", "Excluded addresses";
    tun_exclude_empty => "没有排除地址", "No excluded addresses";
    tun_exclude_add => "新增排除地址", "Add excluded address";
    tun_exclude_remove => "删除排除地址", "Remove excluded address";
    tun_save_failed => "保存 TUN 配置失败", "Couldn't save the TUN configuration";
    ipv6 => "IPv6 解析", "IPv6 DNS";
    allow_lan => "允许局域网访问", "Allow LAN Access";
    dns => "DNS", "DNS";
    dns_configuration => "DNS 配置", "DNS Configuration";
    dns_mode => "增强模式", "Enhanced mode";
    dns_fake_ip_range => "Fake-IP 地址段", "Fake-IP range";
    dns_fake_ip_filter => "Fake-IP 过滤", "Fake-IP filter";
    dns_nameserver => "DNS 服务器", "Nameservers";
    dns_direct => "直连 DNS", "Direct nameservers";
    dns_proxy_server => "节点域名 DNS", "Proxy server nameservers";
    dns_bootstrap => "引导 DNS", "Bootstrap nameservers";
    dns_use_hosts => "使用 hosts", "Use hosts";
    dns_use_system_hosts => "使用系统 hosts", "Use system hosts";
    dns_policy => "域名策略", "Nameserver policy";
    dns_policy_empty => "没有域名策略", "No policies";
    dns_policy_add => "新增域名策略", "Add policy";
    dns_policy_remove => "删除域名策略", "Remove policy";
    dns_save_failed => "保存 DNS 配置失败", "Couldn't save the DNS configuration";
    listener_port => "监听端口", "Listener port";
    autostart => "开机自启", "Launch at Login";
    silent_start => "静默启动", "Silent Start";
    log_level => "日志级别", "Log level";
    log_level_off => "关闭", "Off";
    log_level_error => "错误", "Error";
    log_level_warn => "警告", "Warning";
    log_level_info => "信息", "Info";
    log_level_debug => "调试", "Debug";
    log_level_trace => "跟踪", "Trace";
    geodata => "GEODATA", "GEODATA";
    geodata_missing => "尚未下载", "Not downloaded";
    geodata_updating => "正在下载…", "Downloading…";
    geodata_update => "更新", "Update";
    geodata_updated => "GEODATA 已更新", "GEODATA updated";
    geodata_current => "GEODATA 已是最新", "GEODATA is up to date";
    geodata_update_failed => "更新 GEODATA 失败", "Couldn't update GEODATA";
    geodata_downloaded => "GEODATA 已下载", "GEODATA downloaded";
    geodata_download_failed => "GEODATA 下载失败", "Couldn't download GEODATA";
    theme => "主题", "Theme";
    theme_system => "跟随系统", "System";
    theme_light => "浅色", "Light";
    theme_dark => "深色", "Dark";
    language => "语言", "Language";
    language_system => "跟随系统", "System";
    language_zh => "中文", "中文";
    language_en => "English", "English";
    version => "版本", "Version";
    check_updates_at_launch => "启动时检查更新", "Check for Updates at Launch";
    updates => "更新", "Updates";
    check_for_updates => "检查更新", "Check for Updates";
    checking_updates => "正在检查…", "Checking…";
    up_to_date => "已是最新版本", "Egrio is up to date";
    upgrade => "升级", "Upgrade";
    downloading_update => "正在下载新版本…", "Downloading the new version…";
    update_check_failed => "检查更新失败", "Couldn't check for updates";
    upgrade_failed => "升级失败", "Couldn't upgrade";
    save_failed => "保存设置失败", "Couldn't save the setting";
    log_level_failed => "保存日志级别失败", "Couldn't save the log level";
    theme_failed => "保存外观失败", "Couldn't save the appearance";
    language_failed => "保存语言失败", "Couldn't save the language";
}

impl Text {
    /// A newer version is out, as a message title.
    pub fn new_version(&self, version: &str) -> String {
        match self.0 {
            Lang::Zh => format!("发现新版本 {version}"),
            Lang::En => format!("Egrio {version} is available"),
        }
    }

    pub fn update_available(&self, version: &str) -> String {
        match self.0 {
            Lang::Zh => format!("新版本 {version} 可用"),
            Lang::En => format!("Version {version} is available"),
        }
    }

    pub fn rule_count(&self, count: usize) -> String {
        match (self.0, count) {
            (Lang::Zh, _) => format!("{count} 条规则"),
            (Lang::En, 1) => "1 rule".into(),
            (Lang::En, _) => format!("{count} rules"),
        }
    }

    pub fn rules_selected(&self, selected: usize, total: usize) -> String {
        match self.0 {
            Lang::Zh => format!("已选 {selected} / {total}"),
            Lang::En => format!("{selected} of {total} selected"),
        }
    }

    pub fn delete_rules(&self, count: usize) -> String {
        match (self.0, count) {
            (Lang::Zh, _) => format!("删除选中的 {count} 条规则"),
            (Lang::En, 1) => "Delete the selected rule".into(),
            (Lang::En, _) => format!("Delete the {count} selected rules"),
        }
    }

    /// How many entries a downloaded rule set has.
    pub fn entry_count(&self, count: i64) -> String {
        match (self.0, count) {
            (Lang::Zh, _) => format!("{count} 条"),
            (Lang::En, 1) => "1 entry".into(),
            (Lang::En, _) => format!("{count} entries"),
        }
    }

    pub fn route_test_failed(&self, error: &str) -> String {
        match self.0 {
            Lang::Zh => format!("测试失败：{error}"),
            Lang::En => format!("Test failed: {error}"),
        }
    }

    /// Placeholder for an inline rule-set entry row matching `behavior`.
    pub fn inline_entry_placeholder(&self, behavior: &str) -> String {
        let example = match behavior {
            "ipcidr" => "192.168.0.0/16",
            "classical" => "DOMAIN-SUFFIX,example.com",
            _ => "+.example.com",
        };
        self.required_example(example)
    }

    /// The content field's placeholder for a rule type.
    pub fn payload_placeholder(&self, kind: &str) -> String {
        let example = match kind {
            "DOMAIN" => Some("www.google.com"),
            "DOMAIN-SUFFIX" => Some("google.com"),
            "DOMAIN-KEYWORD" => Some("google"),
            "DOMAIN-REGEX" => Some(r"^(api|cdn)\."),
            "IP-CIDR" => Some("192.168.0.0/16"),
            "IP-CIDR6" => Some("2001:db8::/32"),
            "SRC-IP-CIDR" => Some("192.168.1.0/24"),
            "PROCESS-NAME" => Some("Telegram"),
            "PROCESS-PATH" => {
                return match self.0 {
                    Lang::Zh => "必填，完整路径".into(),
                    Lang::En => "Required, full path".into(),
                };
            }
            "DST-PORT" => Some("443/8000-9000"),
            "SRC-PORT" => Some("8080"),
            "AND" => Some("((DOMAIN-SUFFIX,example.com),(NETWORK,udp))"),
            "OR" => Some("((NETWORK,udp),(DST-PORT,443))"),
            "NOT" => Some("((DOMAIN-KEYWORD,ads))"),
            "GEOSITE" => Some("cn"),
            _ => None,
        };
        match example {
            Some(example) => self.required_example(example),
            None => self.field_required().into(),
        }
    }

    /// One update of every online rule set: how many changed, were already
    /// current and failed.
    pub fn providers_refreshed(&self, updated: usize, unchanged: usize, failed: usize) -> String {
        let succeeded = updated + unchanged;
        match (self.0, failed, updated, unchanged) {
            (Lang::Zh, 0, 0, _) => format!("{unchanged} 个规则集已是最新"),
            (Lang::En, 0, 0, 1) => "1 rule set is up to date".into(),
            (Lang::En, 0, 0, _) => format!("{unchanged} rule sets are up to date"),
            (Lang::Zh, 0, _, 0) => format!("已更新 {updated} 个规则集"),
            (Lang::En, 0, 1, 0) => "Updated 1 rule set".into(),
            (Lang::En, 0, _, 0) => format!("Updated {updated} rule sets"),
            (Lang::Zh, 0, _, _) => {
                format!("规则集检查完成：{updated} 个更新，{unchanged} 个未变化")
            }
            (Lang::En, 0, _, _) => {
                format!("Rule sets checked: {updated} updated, {unchanged} unchanged")
            }
            (Lang::Zh, _, 0, 0) => format!("规则集更新失败：{failed} 个失败"),
            (Lang::En, _, 0, 0) => format!("Rule sets failed to update: {failed} failed"),
            (Lang::Zh, _, _, _) => {
                format!("规则集未全部更新：{succeeded} 个成功，{failed} 个失败")
            }
            (Lang::En, _, _, _) => {
                format!("Rule sets partly updated: {succeeded} succeeded, {failed} failed")
            }
        }
    }
}
