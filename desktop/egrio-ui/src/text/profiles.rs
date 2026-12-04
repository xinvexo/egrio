//! Strings for profiles, nodes, policy groups, entry dialogs and the editor.

use super::{strings, Lang, Text};

strings! {
    global_outbound => "全局出站", "Global Outbound";
    global_outbound_failed => "切换全局出站失败", "Couldn't switch the global outbound";
    nodes_no_profile => "还没有使用中的配置", "No profile in use";
    nodes_empty => "当前配置没有节点", "This profile has no nodes";
    group_empty => "这个策略组没有成员", "This group has no members";
    not_chosen => "未选择", "None chosen";
    builtin_outbound => "内置", "Built-in";
    latency_timeout => "超时", "Timeout";
    unsupported_badge => "不支持", "Unsupported";
    press_to_test => "测速", "Test latency";
    test_all_nodes => "测试全部节点", "Test all nodes";
    add_node => "新增节点", "Add Node";
    edit_node => "编辑节点", "Edit Node";
    node_add_failed => "添加节点失败", "Couldn't add the node";
    node_update_failed => "更新节点失败", "Couldn't update the node";
    node_delete_failed => "删除节点失败", "Couldn't delete the node";
    add_group => "新增策略组", "Add Group";
    edit_group => "编辑策略组", "Edit Group";
    group_add_failed => "添加策略组失败", "Couldn't add the group";
    group_update_failed => "更新策略组失败", "Couldn't update the group";
    group_delete_failed => "删除策略组失败", "Couldn't delete the group";
    policies_empty => "当前配置没有策略组", "This profile has no groups";
    nodes_reorder_failed => "调整节点顺序失败", "Couldn't reorder the nodes";
    groups_reorder_failed => "调整策略组顺序失败", "Couldn't reorder the groups";
    members_reorder_failed => "调整成员顺序失败", "Couldn't reorder the members";

    field_name => "名称", "Name";
    field_server => "服务器", "Server";
    field_port => "端口", "Port";
    field_config_file => "配置文件", "Config file";
    field_username => "用户名", "Username";
    field_password => "密码", "Password";
    field_cipher => "加密", "Cipher";
    field_flow => "流控", "Flow";
    flow_none => "无", "None";
    field_ws_path => "WS 路径", "WS path";
    field_ws_host => "WS Host", "WS Host";
    field_grpc_service => "gRPC 服务名", "gRPC service";
    field_reality_key => "REALITY 公钥", "REALITY public key";
    field_reality_short_id => "REALITY Short ID", "REALITY Short ID";
    field_up => "上传带宽", "Upload bandwidth";
    field_down => "下载带宽", "Download bandwidth";
    field_obfs => "混淆", "Obfuscation";
    field_obfs_password => "混淆密码", "Obfuscation password";
    field_wg_ip => "IPv4 地址", "IPv4 address";
    field_wg_ipv6 => "IPv6 地址", "IPv6 address";
    field_wg_private_key => "客户端私钥", "Private key";
    field_wg_public_key => "服务端公钥", "Public key";
    field_wg_psk => "预共享密钥", "Pre-shared key";
    field_mtu => "MTU", "MTU";
    field_dialer => "前置代理", "Dialer proxy";
    field_test_url => "测试地址", "Test URL";
    field_interval => "间隔（秒）", "Interval (s)";
    field_required => "必填", "Required";
    field_optional => "可选", "Optional";
    field_not_used => "无需填写", "Not used";
    field_same_as_server => "同服务器", "Same as server";
    field_same_as_host_or_server => "同 WS Host / 服务器", "WS Host or server";
    field_same_as_sni_or_server => "同 SNI / 服务器", "SNI or server";
    field_sni_tls_only => "可选（仅 TLS 生效）", "Optional (TLS only)";
    field_reality_key_placeholder => "可选（留空用 TLS）", "Optional (TLS if empty)";
    field_dns_direct_same => "同 DNS 服务器", "Same as nameservers";
    field_dns_direct_policy => "同域名策略 / DNS 服务器", "Same as policies / nameservers";
    flag_insecure => "跳过证书验证", "Skip cert check";
    flag_fast_open => "快速打开", "Fast open";
    dialer_none => "无", "None";
    confirm_delete_entry => "确认删除", "Confirm Delete";

    add_profile => "添加配置", "Add Profile";
    profiles_empty => "还没有配置", "No profiles yet";
    reapply => "重新应用", "Reapply";
    stop_and_delete => "停止并删除", "Stop and delete";
    name_placeholder => "名称（可选）", "Name (optional)";
    url_placeholder => "https://example.com/clash.yaml", "https://example.com/clash.yaml";
    import_file => "从文件导入", "Import from File";
    default_profile_name => "导入的配置", "Imported profile";
    new_profile_name => "新配置", "New profile";
    new_blank => "新建空白配置", "New Blank Profile";
    edit_profile => "编辑配置", "Edit Profile";
    edit_file => "编辑文件", "Edit File";
    delete_while_editing => "正在编辑", "Being edited";
    sample_node_name => "示例节点", "Sample Node";
    profile_save_failed => "保存配置失败", "Couldn't save the profile";
    editor_read_failed => "未能读取配置", "Couldn't read the profile";
    format => "格式化", "Format";
    field_not_read => "Egrio 不读取此字段", "Egrio does not read this field";
    rule_kind_not_supported => "Egrio 不支持此规则类型", "Egrio does not support this rule type";
    local_profile_name => "本地配置", "Local profile";
    download_failed => "下载配置失败", "Couldn't download the profile";
    import_failed => "导入配置失败", "Couldn't import the profile";
    apply_failed => "切换配置失败", "Couldn't switch to the profile";
    delete_failed => "删除配置失败", "Couldn't delete the profile";
    rename_failed => "重命名配置失败", "Couldn't rename the profile";
    reapply_failed => "重新应用配置失败", "Couldn't reapply the profile";
    file_read_failed => "读取文件失败", "Couldn't read the file";
}

impl Text {
    pub fn latency_failed(&self, error: &str) -> String {
        match self.0 {
            Lang::Zh => format!("测速失败：{error}"),
            Lang::En => format!("Test failed: {error}"),
        }
    }

    pub fn unsupported_hint(&self, reason: &str) -> String {
        match self.0 {
            Lang::Zh => format!("Egrio 暂不能连接此节点：{reason}"),
            Lang::En => format!("Egrio can't connect through this node yet: {reason}"),
        }
    }

    /// The caption over the nodes page's tiles: its title, then how many.
    pub fn nodes_caption(&self, count: usize) -> String {
        match self.0 {
            Lang::Zh => format!("节点 {count}"),
            Lang::En => format!("Nodes {count}"),
        }
    }

    /// The caption over the profiles page's tiles: its title, then how many.
    pub fn profiles_caption(&self, count: usize) -> String {
        match self.0 {
            Lang::Zh => format!("配置 {count}"),
            Lang::En => format!("Profiles {count}"),
        }
    }

    /// The caption over a group's members: its title, then how many.
    pub fn members_caption(&self, count: usize) -> String {
        match self.0 {
            Lang::Zh => format!("成员 {count}"),
            Lang::En => format!("Members {count}"),
        }
    }

    /// The caption over the policies page's rail: its title, then how many
    /// groups.
    pub fn groups_caption(&self, count: usize) -> String {
        match self.0 {
            Lang::Zh => format!("策略组 {count}"),
            Lang::En => format!("Groups {count}"),
        }
    }

    /// Placeholder for a required field with an example format.
    pub fn required_example(&self, example: &str) -> String {
        match self.0 {
            Lang::Zh => format!("必填，如 {example}"),
            Lang::En => format!("Required, e.g. {example}"),
        }
    }

    /// Placeholder for an optional field with an example format.
    pub fn optional_example(&self, example: &str) -> String {
        match self.0 {
            Lang::Zh => format!("可选，如 {example}"),
            Lang::En => format!("Optional, e.g. {example}"),
        }
    }

    /// An option Egrio refuses, after what the option is.
    pub fn option_refused(&self, option: &str) -> String {
        match self.0 {
            Lang::Zh => format!("{option}Egrio 不支持，设置了它的节点无法使用。"),
            Lang::En => {
                format!("{option} Egrio does not support it; a node that sets it cannot be used.")
            }
        }
    }

    /// A value its field does not take, and the ones it does.
    pub fn value_not_supported(&self, values: &[&str]) -> String {
        match self.0 {
            Lang::Zh => format!("Egrio 不支持此值，可用：{}", values.join("、")),
            Lang::En => format!(
                "Egrio does not support this value. It takes: {}",
                values.join(", ")
            ),
        }
    }

    pub fn profile_stats(&self, proxies: usize, groups: usize, rules: usize) -> String {
        match self.0 {
            Lang::Zh => format!("{proxies} 节点 · {groups} 组 · {rules} 规则"),
            Lang::En => format!("{proxies} nodes · {groups} groups · {rules} rules"),
        }
    }
}
