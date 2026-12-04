//! Strings for the activity, egress, connections and logs views.

use super::{strings, Lang, Text};

strings! {
    logs_all => "全部", "All";
    logs_info => "信息", "Info";
    logs_warn => "警告", "Warnings";
    logs_error => "错误", "Errors";
    logs_clear => "清空", "Clear";
    logs_empty => "暂无日志", "No logs yet";
    logs_empty_filtered => "该级别暂无日志", "No logs at this level";

    traffic_title => "实时流量", "Live Traffic";
    download => "下载", "Download";
    upload => "上传", "Upload";
    local_proxy => "本机代理地址", "Local Proxy Address";
    local_proxy_short => "本机代理", "Local Proxy";
    not_listening => "未监听", "Not listening";
    active_connections => "活跃连接", "Active Connections";
    process_count => "进程数量", "Processes";
    active_processes => "活跃进程", "Active Processes";
    active_hosts => "活跃域名", "Active Hosts";
    active_empty => "当前没有活跃连接", "No active connections";
    uptime => "运行时长", "Uptime";
    route_title => "当前链路", "Current Route";
    route_profile => "配置档案", "Profile";
    route_outbound => "生效出站", "Active Outbound";
    refresh_egress => "刷新出口", "Refresh egress";
    egress_title => "网络出口", "Egress";
    egress_ip => "出口 IP", "Egress IP";
    egress_no_address => "没有取得出口地址", "No egress address yet";
    egress_provider => "服务商", "Provider";
    egress_location => "位置", "Location";
    egress_idle => "系统代理与 TUN 模式都没有开启", "System Proxy and TUN Mode are off";
    egress_core_stopped => "Core 未运行", "The Core isn't running";
    egress_ipv6_none => "当前无 IPv6 出口", "No IPv6 egress";
    egress_direct => "直连模式", "Direct mode";
    col_connections => "连接", "Connections";
    col_upload => "上传", "Upload";
    lan_badge => "局域网", "LAN";
    ipv6_badge => "IPv6", "IPv6";

    unknown_process => "未知进程", "Unknown Process";
    upload_total => "上传流量", "Upload";
    download_total => "下载流量", "Download";
    connections_active => "活跃连接", "Active";
    clear => "清理", "Clear";
    clear_tooltip => "清理已结束的连接", "Clear finished connections";
    close_connection => "关闭连接", "Close Connection";
    close_all_connections => "关闭全部", "Close All";
    close_all_connections_tooltip => "关闭全部活跃连接", "Close all active connections";
    close_shown_connections => "关闭当前", "Close Shown";
    flat => "平铺", "Flat";
    by_host => "域名", "Host";
    by_process => "进程", "Process";
    col_protocol => "协议", "Protocol";
    col_process => "进程", "Process";
    col_target => "目标", "Target";
    col_outbound => "出站", "Outbound";
    col_state => "状态", "State";
    col_download => "下载", "Download";
    connections_empty => "暂无连接记录", "No connection records";
    connections_no_match => "没有匹配的连接", "No matching connections";
    search_connections => "搜索连接", "Search connections";
    state_active => "活跃", "Active";
    state_completed => "已完成", "Completed";
    state_cancelled => "已取消", "Cancelled";
    state_rejected => "已拒绝", "Rejected";
    state_failed => "失败", "Failed";
    state_unknown => "结果未知", "Unknown";
    field_target => "目标", "Target";
    field_address => "地址", "Address";
    field_source => "源地址", "Source";
    field_rule => "规则", "Rule";
    field_inbound => "入站", "Inbound";
    field_outbound => "出站", "Outbound";
    field_egress_interface => "出接口", "Egress Interface";
    field_opened_at => "开始时间", "Opened";
    field_duration => "时长", "Duration";
    field_termination => "结束原因", "End Reason";
    close_detail => "关闭连接详情", "Close connection details";
    termination_completed => "正常结束", "Ended normally";
    termination_cancelled => "连接已取消", "Connection cancelled";
    termination_client_closed => "客户端已关闭连接", "Client closed the connection";
    termination_route_rejected => "被路由规则拒绝", "Rejected by a routing rule";
    termination_scoped_requires_direct => "本地接口地址需要 DIRECT 出站", "Interface-scoped address requires DIRECT";
    termination_scope_unresolved => "IPv6 接口作用域未解析", "IPv6 interface scope is unresolved";
    termination_unknown => "未收到连接结束结果", "No connection end result was received";
    outbound_config => "节点配置不可用", "Node configuration unusable";
    outbound_local => "本机拒绝", "Refused on this device";
    outbound_hop_resolve => "节点地址解析失败", "Node address did not resolve";
    outbound_hop_connect => "节点不可达", "Node unreachable";
    outbound_hop_auth => "节点拒绝认证", "Node rejected the credentials";
    outbound_hop_protocol => "节点协议错误", "Node protocol error";
    outbound_target_resolve => "目标地址解析失败", "Destination did not resolve";
    outbound_target => "目标拒绝或不可达", "Destination refused or unreachable";
    stage_admission => "接收连接", "Connection admission";
    stage_enrich => "识别目标", "Target resolution";
    stage_route => "选择路由", "Routing";
    stage_dial => "建立连接", "Connection setup";
    stage_reply => "回复客户端", "Client reply";
    stage_relay => "转发数据", "Data relay";
    side_client => "客户端", "Client";
    side_upstream => "上游", "Upstream";
    action_read => "读取", "read";
    action_write => "写入", "write";
    action_flush => "刷新缓冲区", "flush";
    action_shutdown => "关闭连接", "shutdown";
}

impl Text {
    pub fn peak(&self, rate: &str) -> String {
        match self.0 {
            Lang::Zh => format!("峰值 {rate}"),
            Lang::En => format!("Peak {rate}"),
        }
    }

    pub fn session_totals(&self, download: &str, upload: &str) -> String {
        match self.0 {
            Lang::Zh => format!("累计 ↓ {download}  ↑ {upload}"),
            Lang::En => format!("Total ↓ {download}  ↑ {upload}"),
        }
    }

    pub fn active_connections_breakdown(&self, total: u64, tcp: u64, udp: u64) -> String {
        if total == 0 {
            "0".into()
        } else {
            format!("{total} ({tcp} TCP / {udp} UDP)")
        }
    }

    pub fn tcp_udp_counts(&self, tcp: u64, udp: u64) -> String {
        format!("{tcp} TCP / {udp} UDP")
    }

    pub fn tab_count(&self, label: &str, count: usize) -> String {
        format!("{label} ({count})")
    }

    pub fn chart_description(&self, download: &str, upload: &str) -> String {
        match self.0 {
            Lang::Zh => format!("下载 {download}，上传 {upload}"),
            Lang::En => format!("Download {download}, upload {upload}"),
        }
    }

    pub fn connection_count(&self, count: usize) -> String {
        match (self.0, count) {
            (Lang::Zh, _) => format!("{count} 个连接"),
            (Lang::En, 1) => "1 connection".into(),
            (Lang::En, _) => format!("{count} connections"),
        }
    }

    pub fn termination_failure(&self, stage: &str, cause: &str) -> String {
        match self.0 {
            Lang::Zh => format!("{stage}：{cause}"),
            Lang::En => format!("{stage}: {cause}"),
        }
    }

    pub fn failure_io(&self, side: &str, action: &str, message: &str) -> String {
        match self.0 {
            Lang::Zh => format!("{side}{action}：{message}"),
            Lang::En => format!("{side} {action}: {message}"),
        }
    }

    pub fn failure_unattributed_io(&self, message: &str) -> String {
        match self.0 {
            Lang::Zh => format!("读写错误（来源未知）：{message}"),
            Lang::En => format!("I/O error (origin unknown): {message}"),
        }
    }

    pub fn failure_outbound(&self, stage: &str, message: &str) -> String {
        self.termination_failure(stage, message)
    }

    pub fn failure_os_code(&self, code: i32) -> String {
        match self.0 {
            Lang::Zh => format!("系统错误 {code}"),
            Lang::En => format!("OS error {code}"),
        }
    }

    pub fn failure_dial_timeout(&self, seconds: &str) -> String {
        match self.0 {
            Lang::Zh => format!("连接超时（{seconds} 秒）"),
            Lang::En => format!("Connection timed out ({seconds}s)"),
        }
    }

    pub fn failure_first_byte_timeout(&self, seconds: &str) -> String {
        match self.0 {
            Lang::Zh => format!("等待首个响应超时（{seconds} 秒）"),
            Lang::En => format!("First response timed out ({seconds}s)"),
        }
    }

    pub fn failure_half_close_timeout(&self, seconds: &str) -> String {
        match self.0 {
            Lang::Zh => format!("半关闭超时（{seconds} 秒）"),
            Lang::En => format!("Half-close timeout ({seconds}s)"),
        }
    }

    pub fn failure_idle_timeout(&self, seconds: &str) -> String {
        match self.0 {
            Lang::Zh => format!("空闲超时（{seconds} 秒）"),
            Lang::En => format!("Idle timeout ({seconds}s)"),
        }
    }

    pub fn close_shown_connections_tooltip(&self, count: usize) -> String {
        match (self.0, count) {
            (Lang::Zh, 0) => "关闭当前显示的活跃连接".into(),
            (Lang::Zh, _) => format!("关闭当前显示的 {count} 条活跃连接"),
            (Lang::En, 0) => "Close shown active connections".into(),
            (Lang::En, 1) => "Close 1 shown active connection".into(),
            (Lang::En, _) => format!("Close {count} shown active connections"),
        }
    }
}
