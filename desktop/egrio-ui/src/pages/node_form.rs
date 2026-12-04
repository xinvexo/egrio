//! A node's fields in the entry dialog ([`super::entry_form`]): those the
//! node's type reads ([`crate::code::schema`]) and no others. A save writes
//! the keys the fields changed and leaves the node's others as the file has
//! them; a key keeps the spelling the file uses for it.

use egrio_desktop::profile_source::{FieldChange, FieldValue};
use egrio_desktop::profile_store::{ProfileInventory, SavedProxyNode};
use serde_json::Value;

use super::entry_form::{GAP, WIDTH};
use super::form::{choice, flag, labelled};
use super::nodes::protocol_label;
use crate::code::schema;
use crate::msg::{Msg, NodesMsg};
use crate::node::{button, row, text_field, ButtonStyle, Node};
use crate::text::Text;

const PORT_WIDTH: f64 = 120.0;

/// A field that takes text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeField {
    Name,
    Kind,
    Server,
    Port,
    /// An OpenVPN node's file.
    Config,
    Uuid,
    Username,
    Password,
    Cipher,
    Network,
    Flow,
    WsPath,
    WsHost,
    GrpcService,
    Sni,
    RealityPublicKey,
    RealityShortId,
    Up,
    Down,
    Obfs,
    ObfsPassword,
    WgIp,
    WgIpv6,
    PrivateKey,
    PublicKey,
    PreSharedKey,
    Mtu,
    /// The outbound the node reaches its server through.
    Dialer,
    TestUrl,
}

/// A field that is on or off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeFlag {
    Tls,
    Insecure,
    Udp,
    FastOpen,
}

/// Top-level scalar options besides name/type/server/port and conditional
/// transport/REALITY/flow/obfs/numeric fields, with the canonical key each is written under.
const OPTIONS: [(NodeField, &str); 15] = [
    (NodeField::Config, "config"),
    (NodeField::Uuid, "uuid"),
    (NodeField::Cipher, "cipher"),
    (NodeField::Username, "username"),
    (NodeField::Password, "password"),
    (NodeField::Sni, "sni"),
    (NodeField::Up, "up"),
    (NodeField::Down, "down"),
    (NodeField::WgIp, "ip"),
    (NodeField::WgIpv6, "ipv6"),
    (NodeField::PrivateKey, "private-key"),
    (NodeField::PublicKey, "public-key"),
    (NodeField::PreSharedKey, "pre-shared-key"),
    (NodeField::Dialer, "dialer-proxy"),
    (NodeField::TestUrl, "test-url"),
];

const FLAGS: [(NodeFlag, &str); 4] = [
    (NodeFlag::Tls, "tls"),
    (NodeFlag::Insecure, "skip-cert-verify"),
    (NodeFlag::Udp, "udp"),
    (NodeFlag::FastOpen, "fast-open"),
];

/// What the fields hold.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct NodeValues {
    pub name: String,
    /// The type as Clash spells it.
    pub kind: String,
    pub server: String,
    pub port: String,
    pub config: String,
    pub uuid: String,
    pub username: String,
    pub password: String,
    pub cipher: String,
    pub network: String,
    pub flow: String,
    pub ws_path: String,
    pub ws_host: String,
    pub grpc_service: String,
    pub sni: String,
    pub reality_public_key: String,
    pub reality_short_id: String,
    pub up: String,
    pub down: String,
    pub obfs: String,
    pub obfs_password: String,
    pub wg_ip: String,
    pub wg_ipv6: String,
    pub private_key: String,
    pub public_key: String,
    pub pre_shared_key: String,
    pub mtu: String,
    pub dialer: String,
    pub test_url: String,
    pub tls: bool,
    pub insecure: bool,
    pub udp: bool,
    pub fast_open: bool,
}

impl NodeValues {
    pub fn text(&self, field: NodeField) -> &str {
        match field {
            NodeField::Name => &self.name,
            NodeField::Kind => &self.kind,
            NodeField::Server => &self.server,
            NodeField::Port => &self.port,
            NodeField::Config => &self.config,
            NodeField::Uuid => &self.uuid,
            NodeField::Username => &self.username,
            NodeField::Password => &self.password,
            NodeField::Cipher => &self.cipher,
            NodeField::Network => &self.network,
            NodeField::Flow => &self.flow,
            NodeField::WsPath => &self.ws_path,
            NodeField::WsHost => &self.ws_host,
            NodeField::GrpcService => &self.grpc_service,
            NodeField::Sni => &self.sni,
            NodeField::RealityPublicKey => &self.reality_public_key,
            NodeField::RealityShortId => &self.reality_short_id,
            NodeField::Up => &self.up,
            NodeField::Down => &self.down,
            NodeField::Obfs => &self.obfs,
            NodeField::ObfsPassword => &self.obfs_password,
            NodeField::WgIp => &self.wg_ip,
            NodeField::WgIpv6 => &self.wg_ipv6,
            NodeField::PrivateKey => &self.private_key,
            NodeField::PublicKey => &self.public_key,
            NodeField::PreSharedKey => &self.pre_shared_key,
            NodeField::Mtu => &self.mtu,
            NodeField::Dialer => &self.dialer,
            NodeField::TestUrl => &self.test_url,
        }
    }

    fn text_mut(&mut self, field: NodeField) -> &mut String {
        match field {
            NodeField::Name => &mut self.name,
            NodeField::Kind => &mut self.kind,
            NodeField::Server => &mut self.server,
            NodeField::Port => &mut self.port,
            NodeField::Config => &mut self.config,
            NodeField::Uuid => &mut self.uuid,
            NodeField::Username => &mut self.username,
            NodeField::Password => &mut self.password,
            NodeField::Cipher => &mut self.cipher,
            NodeField::Network => &mut self.network,
            NodeField::Flow => &mut self.flow,
            NodeField::WsPath => &mut self.ws_path,
            NodeField::WsHost => &mut self.ws_host,
            NodeField::GrpcService => &mut self.grpc_service,
            NodeField::Sni => &mut self.sni,
            NodeField::RealityPublicKey => &mut self.reality_public_key,
            NodeField::RealityShortId => &mut self.reality_short_id,
            NodeField::Up => &mut self.up,
            NodeField::Down => &mut self.down,
            NodeField::Obfs => &mut self.obfs,
            NodeField::ObfsPassword => &mut self.obfs_password,
            NodeField::WgIp => &mut self.wg_ip,
            NodeField::WgIpv6 => &mut self.wg_ipv6,
            NodeField::PrivateKey => &mut self.private_key,
            NodeField::PublicKey => &mut self.public_key,
            NodeField::PreSharedKey => &mut self.pre_shared_key,
            NodeField::Mtu => &mut self.mtu,
            NodeField::Dialer => &mut self.dialer,
            NodeField::TestUrl => &mut self.test_url,
        }
    }

    pub fn flag(&self, flag: NodeFlag) -> bool {
        match flag {
            NodeFlag::Tls => self.tls,
            NodeFlag::Insecure => self.insecure,
            NodeFlag::Udp => self.udp,
            NodeFlag::FastOpen => self.fast_open,
        }
    }

    fn flag_mut(&mut self, flag: NodeFlag) -> &mut bool {
        match flag {
            NodeFlag::Tls => &mut self.tls,
            NodeFlag::Insecure => &mut self.insecure,
            NodeFlag::Udp => &mut self.udp,
            NodeFlag::FastOpen => &mut self.fast_open,
        }
    }

    /// Normalized transport name (`"tcp"` when omitted).
    fn effective_network(&self) -> &str {
        let net = self.network.trim();
        if net.is_empty() {
            "tcp"
        } else {
            net
        }
    }

    /// Normalized QUIC obfuscation mode (`""` when omitted or `"none"`).
    fn effective_obfs(&self) -> &str {
        let obfs = self.obfs.trim();
        if obfs.is_empty() || obfs.eq_ignore_ascii_case("none") {
            ""
        } else {
            obfs
        }
    }

    fn has_salamander(&self) -> bool {
        reads(&self.kind, "obfs") && self.effective_obfs().eq_ignore_ascii_case("salamander")
    }

    /// Whether TLS / REALITY is active on a carrier-based node (`trojan` is
    /// always encrypted; `vless` follows `tls`).
    fn carrier_encrypted(&self) -> bool {
        match self.kind.as_str() {
            "trojan" => true,
            "vless" => self.tls,
            _ => false,
        }
    }

    fn has_reality(&self) -> bool {
        self.carrier_encrypted() && !self.reality_public_key.trim().is_empty()
    }

    fn vision_applicable(&self) -> bool {
        self.kind == "vless" && self.tls && self.effective_network().eq_ignore_ascii_case("tcp")
    }
}

/// The node a form changes, as the dialog opened on it.
#[derive(Debug, Clone, PartialEq)]
struct Original {
    values: NodeValues,
    /// Its keys besides the name, type, server and port.
    options: Value,
}

/// The fields of a new node or of a change to one.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeForm {
    original: Option<Original>,
    pub values: NodeValues,
}

/// The type as Clash spells it for a protocol the inventory names.
fn kind_of(protocol: &str) -> &str {
    schema::canonical_proxy_kind(protocol).unwrap_or(protocol)
}

/// Whether a node of `kind` reads `key`.
fn reads(kind: &str, key: &str) -> bool {
    schema::proxy_reads(kind, key)
}

fn flag_key(flag: NodeFlag) -> &'static str {
    FLAGS
        .iter()
        .find_map(|(candidate, key)| (*candidate == flag).then_some(*key))
        .unwrap_or("")
}

/// What a switch shows for a key the node leaves out.
fn default_flag(kind: &str, flag: NodeFlag) -> bool {
    schema::proxy_field(Some(kind), flag_key(flag)).is_some_and(|field| field.default_bool)
}

/// Whether `kind` requires a non-empty value for `key`.
fn field_required(kind: &str, key: &str) -> bool {
    reads(kind, key) && schema::proxy_field(Some(kind), key).is_some_and(|field| field.required)
}

/// The spelling of `key` the options use, among those `kind` reads it by,
/// and its value.
fn spelled<'a>(options: &'a Value, kind: &str, key: &str) -> Option<(&'static str, &'a Value)> {
    schema::proxy_field(Some(kind), key)?
        .names
        .iter()
        .find_map(|name| options.get(name).map(|value| (*name, value)))
}

fn scalar_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        _ => String::new(),
    }
}

fn json_to_field_value(value: &Value) -> Option<FieldValue> {
    match value {
        Value::String(text) => Some(FieldValue::Text(text.clone())),
        Value::Bool(flag) => Some(FieldValue::Flag(*flag)),
        Value::Number(num) => num.as_u64().map(FieldValue::Number),
        Value::Array(items) => items
            .iter()
            .map(|item| item.as_str().map(str::to_string))
            .collect::<Option<Vec<_>>>()
            .map(FieldValue::Names),
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| json_to_field_value(v).map(|fv| (k.clone(), fv)))
            .collect::<Option<Vec<_>>>()
            .map(FieldValue::Map),
        Value::Null => None,
    }
}

/// The ciphers a Shadowsocks node can name.
fn ciphers() -> &'static [&'static str] {
    schema::proxy_choices(Some("ss"), "cipher")
}

/// The transports a stream-carrier node can choose.
fn networks() -> Vec<String> {
    schema::proxy_choices(None, "network")
        .iter()
        .map(|net| (*net).to_string())
        .collect()
}

/// The flow modes a VLESS node can choose (`""` for none).
fn flow_modes() -> Vec<String> {
    let mut modes = vec![String::new()];
    if let Some(primary) = schema::proxy_choices(Some("vless"), "flow").first() {
        modes.push((*primary).to_string());
    }
    modes
}

/// The QUIC obfuscation modes a Hysteria2 node can choose (`""` for none).
fn obfs_modes() -> Vec<String> {
    let mut modes = vec![String::new()];
    for value in schema::proxy_choices(Some("hysteria2"), "obfs") {
        if !value.eq_ignore_ascii_case("none") {
            modes.push((*value).to_string());
        }
    }
    modes
}

fn read_ws_host(ws_opts: &Value) -> String {
    ws_opts
        .get("headers")
        .and_then(Value::as_object)
        .and_then(|headers| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, v)| scalar_text(v))
        })
        .unwrap_or_default()
}

fn build_reality_opts(
    original: Option<&Value>,
    public_key: &str,
    short_id: &str,
) -> Option<FieldValue> {
    let public_key = public_key.trim();
    let short_id = short_id.trim();
    if public_key.is_empty() {
        return None;
    }
    let mut entries = Vec::new();
    let mut wrote_key = false;
    let mut wrote_sid = false;
    if let Some(map) = original.and_then(Value::as_object) {
        for (k, v) in map {
            if k == "public-key" {
                entries.push((k.clone(), FieldValue::Text(public_key.into())));
                wrote_key = true;
            } else if k == "short-id" {
                if !short_id.is_empty() {
                    entries.push((k.clone(), FieldValue::Text(short_id.into())));
                }
                wrote_sid = true;
            } else if let Some(fv) = json_to_field_value(v) {
                entries.push((k.clone(), fv));
            }
        }
    }
    if !wrote_key {
        entries.insert(
            0,
            ("public-key".into(), FieldValue::Text(public_key.into())),
        );
    }
    if !wrote_sid && !short_id.is_empty() {
        let insert_at = entries
            .iter()
            .position(|(k, _)| k == "public-key")
            .map_or(entries.len(), |i| i + 1);
        entries.insert(
            insert_at,
            ("short-id".into(), FieldValue::Text(short_id.into())),
        );
    }
    Some(FieldValue::Map(entries))
}

fn build_ws_opts(original: Option<&Value>, path: &str, host: &str) -> Option<FieldValue> {
    let path = path.trim();
    let host = host.trim();
    let mut entries = Vec::new();
    let mut wrote_path = false;
    let mut wrote_headers = false;
    if let Some(map) = original.and_then(Value::as_object) {
        for (k, v) in map {
            if k == "path" {
                if !path.is_empty() {
                    entries.push((k.clone(), FieldValue::Text(path.into())));
                }
                wrote_path = true;
            } else if k == "headers" {
                wrote_headers = true;
                if let Some(headers) = build_ws_headers(Some(v), host) {
                    entries.push((k.clone(), headers));
                }
            } else if let Some(fv) = json_to_field_value(v) {
                entries.push((k.clone(), fv));
            }
        }
    }
    if !wrote_path && !path.is_empty() {
        entries.insert(0, ("path".into(), FieldValue::Text(path.into())));
    }
    if !wrote_headers {
        if let Some(headers) = build_ws_headers(None, host) {
            entries.push(("headers".into(), headers));
        }
    }
    (!entries.is_empty()).then_some(FieldValue::Map(entries))
}

fn build_ws_headers(original: Option<&Value>, host: &str) -> Option<FieldValue> {
    let mut entries = Vec::new();
    let mut wrote_host = false;
    if let Some(map) = original.and_then(Value::as_object) {
        for (k, v) in map {
            if k.eq_ignore_ascii_case("host") {
                if !host.is_empty() {
                    entries.push((k.clone(), FieldValue::Text(host.into())));
                }
                wrote_host = true;
            } else if let Some(fv) = json_to_field_value(v) {
                entries.push((k.clone(), fv));
            }
        }
    }
    if !wrote_host && !host.is_empty() {
        entries.insert(0, ("Host".into(), FieldValue::Text(host.into())));
    }
    (!entries.is_empty()).then_some(FieldValue::Map(entries))
}

fn build_grpc_opts(original: Option<&Value>, service: &str) -> Option<FieldValue> {
    let service = service.trim();
    let mut entries = Vec::new();
    let mut wrote_service = false;
    if let Some(map) = original.and_then(Value::as_object) {
        for (k, v) in map {
            if k == "grpc-service-name" || k == "service-name" {
                if !service.is_empty() {
                    entries.push((k.clone(), FieldValue::Text(service.into())));
                }
                wrote_service = true;
            } else if let Some(fv) = json_to_field_value(v) {
                entries.push((k.clone(), fv));
            }
        }
    }
    if !wrote_service && !service.is_empty() {
        entries.insert(
            0,
            ("grpc-service-name".into(), FieldValue::Text(service.into())),
        );
    }
    (!entries.is_empty()).then_some(FieldValue::Map(entries))
}

impl NodeForm {
    /// A new node's fields.
    pub fn new() -> Self {
        let kind = schema::editable_proxy_kinds()
            .next()
            .unwrap_or("ss")
            .to_string();
        Self {
            original: None,
            values: NodeValues {
                kind,
                cipher: ciphers().first().copied().unwrap_or_default().into(),
                network: "tcp".into(),
                udp: true,
                fast_open: true,
                ..NodeValues::default()
            },
        }
    }

    /// The fields of a change to `node`, whose entry writes `options`
    /// besides its name, type, server and port.
    pub fn edit(node: &SavedProxyNode, options: Value) -> Self {
        let kind = kind_of(&node.protocol);
        // What the type does not read is not the file's: an OpenVPN node
        // lists the server its own file names.
        let read = |key: &str, value: Option<String>| {
            value.filter(|_| reads(kind, key)).unwrap_or_default()
        };
        let mut values = NodeValues {
            name: node.name.clone(),
            kind: kind.into(),
            server: read("server", node.server.clone()),
            port: read("port", node.port.map(|port| port.to_string())),
            ..NodeValues::default()
        };
        for (field, key) in OPTIONS {
            if let Some((_, value)) = spelled(&options, kind, key).filter(|_| reads(kind, key)) {
                *values.text_mut(field) = scalar_text(value);
            }
        }
        if reads(kind, "network") {
            let net = spelled(&options, kind, "network")
                .map(|(_, value)| scalar_text(value).to_ascii_lowercase())
                .unwrap_or_default();
            values.network = if net.is_empty() { "tcp".into() } else { net };
        }
        if reads(kind, "flow") {
            if let Some((_, value)) = spelled(&options, kind, "flow") {
                values.flow = scalar_text(value);
            }
        }
        if reads(kind, "obfs") {
            if let Some((_, value)) = spelled(&options, kind, "obfs") {
                let obfs = scalar_text(value).trim().to_ascii_lowercase();
                if obfs != "none" {
                    values.obfs = obfs;
                }
            }
        }
        if reads(kind, "obfs-password") {
            if let Some((_, value)) = spelled(&options, kind, "obfs-password") {
                values.obfs_password = scalar_text(value);
            }
        }
        if reads(kind, "mtu") {
            if let Some((_, value)) = spelled(&options, kind, "mtu") {
                values.mtu = scalar_text(value);
            }
        }
        if reads(kind, "ws-opts") {
            if let Some(ws) = options.get("ws-opts") {
                values.ws_path = ws.get("path").map(scalar_text).unwrap_or_default();
                values.ws_host = read_ws_host(ws);
            }
        }
        if reads(kind, "grpc-opts") {
            if let Some(grpc) = options.get("grpc-opts") {
                values.grpc_service = grpc
                    .get("grpc-service-name")
                    .or_else(|| grpc.get("service-name"))
                    .map(scalar_text)
                    .unwrap_or_default();
            }
        }
        if reads(kind, "reality-opts") {
            if let Some(reality) = options.get("reality-opts") {
                values.reality_public_key = reality
                    .get("public-key")
                    .map(scalar_text)
                    .unwrap_or_default();
                values.reality_short_id =
                    reality.get("short-id").map(scalar_text).unwrap_or_default();
            }
        }
        for (flag, key) in FLAGS {
            *values.flag_mut(flag) = spelled(&options, kind, key)
                .and_then(|(_, value)| value.as_bool())
                .unwrap_or(default_flag(kind, flag));
        }
        Self {
            original: Some(Original {
                values: values.clone(),
                options,
            }),
            values,
        }
    }

    /// The name of the node the form changes, `None` for a new one.
    pub fn entry(&self) -> Option<&str> {
        self.original
            .as_ref()
            .map(|original| original.values.name.as_str())
    }

    pub fn set_text(&mut self, field: NodeField, value: String) {
        if field == NodeField::Kind && value != self.values.kind {
            if value == "ss" && self.values.cipher.is_empty() {
                self.values.cipher = ciphers().first().copied().unwrap_or_default().into();
            }
            if (value == "vless" || value == "trojan") && self.values.network.is_empty() {
                self.values.network = "tcp".into();
            }
            if value == "vless" && self.original.is_none() {
                // New VLESS nodes default to TLS enabled.
                self.values.tls = true;
            }
            if !reads(&self.values.kind, "fast-open") && reads(&value, "fast-open") {
                self.values.fast_open = default_flag(&value, NodeFlag::FastOpen);
            }
            if !reads(&self.values.kind, "udp") && reads(&value, "udp") {
                self.values.udp = default_flag(&value, NodeFlag::Udp);
            }
        }
        *self.values.text_mut(field) = value;
    }

    pub fn set_flag(&mut self, flag: NodeFlag, on: bool) {
        *self.values.flag_mut(flag) = on;
    }

    fn port(&self) -> Option<u16> {
        self.values
            .port
            .trim()
            .parse()
            .ok()
            .filter(|port| *port != 0)
    }

    fn mtu(&self) -> Option<u16> {
        self.values.mtu.trim().parse().ok().filter(|mtu| *mtu != 0)
    }

    /// Whether the node's protocol requires a non-empty password.
    fn password_required(kind: &str) -> bool {
        field_required(kind, "password")
    }

    /// Whether the fields hold what a node of the type needs.
    pub fn complete(&self) -> bool {
        let values = &self.values;
        let kind = values.kind.as_str();
        let filled = |field: NodeField, key: &str| {
            !field_required(kind, key) || !values.text(field).trim().is_empty()
        };
        !values.name.trim().is_empty()
            && filled(NodeField::Server, "server")
            && (!field_required(kind, "port") || self.port().is_some())
            && filled(NodeField::Config, "config")
            && filled(NodeField::Uuid, "uuid")
            && filled(NodeField::Password, "password")
            && filled(NodeField::PrivateKey, "private-key")
            && filled(NodeField::PublicKey, "public-key")
            && (!reads(kind, "ip")
                || !values.wg_ip.trim().is_empty()
                || !values.wg_ipv6.trim().is_empty())
            && (!reads(kind, "mtu") || values.mtu.trim().is_empty() || self.mtu().is_some())
            && (!values.has_salamander() || !values.obfs_password.trim().is_empty())
    }

    /// A new node's keys, in the order they are written.
    pub fn fields(&self) -> Vec<(String, FieldValue)> {
        let values = &self.values;
        let kind = values.kind.as_str();
        let text = |value: &str| FieldValue::Text(value.trim().to_string());
        let mut fields = vec![
            ("name".to_string(), text(&values.name)),
            ("type".to_string(), text(kind)),
        ];
        if reads(kind, "server") {
            fields.push(("server".into(), text(&values.server)));
        }
        if let Some(port) = self.port().filter(|_| reads(kind, "port")) {
            fields.push(("port".into(), FieldValue::Number(port.into())));
        }
        // The dialer and the test URL close the entry, after the flags.
        let (options, last) = OPTIONS.split_at(OPTIONS.len() - 2);
        let written = |(field, key): &(NodeField, &str)| {
            if *field == NodeField::Sni && kind == "vless" && !values.tls {
                return None;
            }
            let value = values.text(*field).trim();
            (reads(kind, key) && !value.is_empty()).then(|| ((*key).to_string(), text(value)))
        };
        fields.extend(options.iter().filter_map(written));

        if reads(kind, "network") {
            let net = values.effective_network();
            if !net.eq_ignore_ascii_case("tcp") {
                fields.push(("network".into(), text(net)));
            }
            if net.eq_ignore_ascii_case("ws") {
                if let Some(ws) = build_ws_opts(None, &values.ws_path, &values.ws_host) {
                    fields.push(("ws-opts".into(), ws));
                }
            } else if net.eq_ignore_ascii_case("grpc") {
                if let Some(grpc) = build_grpc_opts(None, &values.grpc_service) {
                    fields.push(("grpc-opts".into(), grpc));
                }
            }
        }
        if values.vision_applicable() && !values.flow.trim().is_empty() {
            fields.push(("flow".into(), text(&values.flow)));
        }
        if reads(kind, "reality-opts") && values.carrier_encrypted() {
            if let Some(reality) =
                build_reality_opts(None, &values.reality_public_key, &values.reality_short_id)
            {
                fields.push(("reality-opts".into(), reality));
            }
        }
        if reads(kind, "obfs") {
            let obfs = values.effective_obfs();
            if !obfs.is_empty() {
                fields.push(("obfs".into(), text(obfs)));
                let obfs_password = values.obfs_password.trim();
                if reads(kind, "obfs-password") && !obfs_password.is_empty() {
                    fields.push(("obfs-password".into(), text(obfs_password)));
                }
            }
        }
        if let Some(mtu) = self.mtu().filter(|_| reads(kind, "mtu")) {
            fields.push(("mtu".into(), FieldValue::Number(mtu.into())));
        }

        for (flag, key) in FLAGS {
            if flag == NodeFlag::Insecure
                && (values.has_reality() || (kind == "vless" && !values.tls))
            {
                continue;
            }
            let on = values.flag(flag);
            if reads(kind, key) && on != default_flag(kind, flag) {
                fields.push((key.into(), FieldValue::Flag(on)));
            }
        }
        fields.extend(last.iter().filter_map(written));
        fields
    }

    /// What a save changes of the node the form was opened on: the keys
    /// whose fields changed, and with another type the keys the form
    /// edits that the new type does not read, which go.
    pub fn changes(&self) -> Vec<FieldChange> {
        let Some(original) = &self.original else {
            return Vec::new();
        };
        let (values, was) = (&self.values, &original.values);
        let kind = values.kind.as_str();
        let text = |value: &str| Some(FieldValue::Text(value.to_string()));
        let mut changes: Vec<FieldChange> = Vec::new();
        if values.name.trim() != was.name {
            changes.push(("name".into(), text(values.name.trim())));
        }
        if kind != was.kind {
            changes.push(("type".into(), text(kind)));
        }
        let server = if reads(kind, "server") {
            values.server.trim()
        } else {
            ""
        };
        if server != was.server {
            changes.push((
                "server".into(),
                (!server.is_empty()).then(|| FieldValue::Text(server.into())),
            ));
        }
        let port = self.port().filter(|_| reads(kind, "port"));
        if port != was.port.parse().ok() {
            changes.push((
                "port".into(),
                port.map(|port| FieldValue::Number(port.into())),
            ));
        }
        // The key a field is written under: the spelling the file uses
        // while the type reads it, else the usual one; a spelling the type
        // does not read goes.
        let spelling = |changes: &mut Vec<FieldChange>, key: &'static str| {
            let old = spelled(&original.options, &was.kind, key)
                .filter(|_| reads(&was.kind, key))
                .map(|(name, _)| name);
            let field = schema::proxy_field(Some(kind), key).filter(|_| reads(kind, key));
            let target =
                field.map(|field| old.filter(|name| field.names.contains(name)).unwrap_or(key));
            if let Some(old) = old.filter(|old| Some(*old) != target) {
                changes.push((old.into(), None));
            }
            (target, old.is_some() && old == target)
        };
        for (field, key) in OPTIONS {
            let (Some(target), present) = spelling(&mut changes, key) else {
                continue;
            };
            let value = if field == NodeField::Sni && kind == "vless" && !values.tls {
                ""
            } else {
                values.text(field).trim()
            };
            if present && value == was.text(field) {
                continue;
            }
            if !value.is_empty() {
                changes.push((target.into(), text(value)));
            } else if present {
                changes.push((target.into(), None));
            }
        }

        // Network (`tcp` / `ws` / `grpc`).
        if let (Some(target), present) = spelling(&mut changes, "network") {
            let net = values.effective_network();
            let was_net = was.effective_network();
            if net != was_net || (!present && !net.eq_ignore_ascii_case("tcp")) {
                if net.eq_ignore_ascii_case("tcp") {
                    if present {
                        changes.push((target.into(), None));
                    }
                } else {
                    changes.push((target.into(), text(net)));
                }
            }
        }

        // Flow (`xtls-rprx-vision` on VLESS + TLS + TCP).
        if let (Some(target), present) = spelling(&mut changes, "flow") {
            let flow = if values.vision_applicable() {
                values.flow.trim()
            } else {
                ""
            };
            if !(present && flow == was.flow) {
                if !flow.is_empty() {
                    changes.push((target.into(), text(flow)));
                } else if present {
                    changes.push((target.into(), None));
                }
            }
        }

        // Nested option blocks: `ws-opts`, `grpc-opts`, `reality-opts`.
        if let (Some(target), present) = spelling(&mut changes, "ws-opts") {
            let active = values.effective_network().eq_ignore_ascii_case("ws");
            if !active {
                if present {
                    changes.push((target.into(), None));
                }
            } else if values.ws_path.trim() != was.ws_path || values.ws_host.trim() != was.ws_host {
                let next = build_ws_opts(
                    original.options.get("ws-opts"),
                    &values.ws_path,
                    &values.ws_host,
                );
                if next.is_some() || present {
                    changes.push((target.into(), next));
                }
            }
        }

        if let (Some(target), present) = spelling(&mut changes, "grpc-opts") {
            let active = values.effective_network().eq_ignore_ascii_case("grpc");
            if !active {
                if present {
                    changes.push((target.into(), None));
                }
            } else if values.grpc_service.trim() != was.grpc_service {
                let next = build_grpc_opts(original.options.get("grpc-opts"), &values.grpc_service);
                if next.is_some() || present {
                    changes.push((target.into(), next));
                }
            }
        }

        if let (Some(target), present) = spelling(&mut changes, "reality-opts") {
            if !values.carrier_encrypted() {
                if present {
                    changes.push((target.into(), None));
                }
            } else if values.reality_public_key.trim() != was.reality_public_key
                || values.reality_short_id.trim() != was.reality_short_id
            {
                let next = build_reality_opts(
                    original.options.get("reality-opts"),
                    &values.reality_public_key,
                    &values.reality_short_id,
                );
                if next.is_some() || present {
                    changes.push((target.into(), next));
                }
            }
        }

        // Hysteria2 QUIC obfuscation (`obfs` and `obfs-password`).
        if let (Some(target), present) = spelling(&mut changes, "obfs") {
            let obfs = values.effective_obfs();
            let was_obfs = was.effective_obfs();
            if obfs.is_empty() {
                if present {
                    changes.push((target.into(), None));
                }
            } else if obfs != was_obfs || !present {
                changes.push((target.into(), text(obfs)));
            }
        }
        if let (Some(target), present) = spelling(&mut changes, "obfs-password") {
            let obfs_password = if !values.effective_obfs().is_empty() {
                values.obfs_password.trim()
            } else {
                ""
            };
            if !(present && obfs_password == was.obfs_password) {
                if !obfs_password.is_empty() {
                    changes.push((target.into(), text(obfs_password)));
                } else if present {
                    changes.push((target.into(), None));
                }
            }
        }

        if let (Some(target), present) = spelling(&mut changes, "mtu") {
            let mtu = self.mtu();
            let was_mtu = was.mtu.trim().parse::<u16>().ok().filter(|&m| m != 0);
            if mtu != was_mtu || (!present && mtu.is_some()) {
                if let Some(mtu) = mtu {
                    changes.push((target.into(), Some(FieldValue::Number(mtu.into()))));
                } else if present {
                    changes.push((target.into(), None));
                }
            }
        }

        for (flag, key) in FLAGS {
            let (Some(target), present) = spelling(&mut changes, key) else {
                continue;
            };
            if flag == NodeFlag::Insecure
                && (values.has_reality() || (kind == "vless" && !values.tls))
            {
                if let Some(field) = schema::proxy_field(Some(kind), key) {
                    for alias in field.names {
                        if original.options.get(*alias).is_some()
                            && !changes.iter().any(|(existing, _)| existing == *alias)
                        {
                            changes.push(((*alias).into(), None));
                        }
                    }
                } else if present {
                    changes.push((target.into(), None));
                }
                continue;
            }
            let on = values.flag(flag);
            let written = if present {
                was.flag(flag)
            } else {
                default_flag(kind, flag)
            };
            if on != written {
                changes.push((target.into(), Some(FieldValue::Flag(on))));
            }
        }
        changes
    }
}

/// The form's rows: the fields its type reads, which take changes while
/// the dialog is `open`. `inventory` lists what the node can connect
/// through.
pub(super) fn rows(
    words: Text,
    inventory: Option<&ProfileInventory>,
    form: &NodeForm,
    open: bool,
) -> Vec<Node> {
    let values = &form.values;
    let kind = values.kind.as_str();
    let field = |field: NodeField, placeholder: &str| {
        text_field(values.text(field), placeholder, open, move |value| {
            Msg::Nodes(NodesMsg::DraftText(field, value))
        })
    };
    let field_choice = |field: NodeField, options: Vec<String>, labels: &dyn Fn(&str) -> String| {
        choice(options, values.text(field), labels, open, move |value| {
            Msg::Nodes(NodesMsg::DraftText(field, value))
        })
    };

    let half = (WIDTH - GAP) / 2.0;
    let kinds: Vec<String> = schema::editable_proxy_kinds().map(str::to_string).collect();
    let kind_label = |kind: &str| match kind {
        "ss" => protocol_label("shadowsocks").to_string(),
        other => protocol_label(other).to_string(),
    };
    let identity = row(
        GAP,
        vec![
            labelled(
                words.field_name(),
                text_field(values.name.clone(), words.field_required(), open, |value| {
                    Msg::Nodes(NodesMsg::DraftText(NodeField::Name, value))
                }),
            )
            .width(half),
            labelled(
                words.field_kind(),
                field_choice(NodeField::Kind, kinds, &kind_label),
            )
            .grow(),
        ],
    );

    // An OpenVPN node has its file where the others have a server: a path
    // typed in, or a file chosen.
    let server = if kind == "openvpn" {
        let config_hint = words.required_example("~/client.ovpn");
        Some(labelled(
            words.field_config_file(),
            row(
                8.0,
                vec![
                    field(NodeField::Config, &config_hint).grow(),
                    button(words.pick_file(), ButtonStyle::Secondary)
                        .enabled(open)
                        .on_press(Msg::Nodes(NodesMsg::PickConfig)),
                ],
            ),
        ))
    } else if reads(kind, "server") {
        Some(row(
            GAP,
            vec![
                labelled(
                    words.field_server(),
                    field(NodeField::Server, words.field_required()),
                )
                .grow(),
                labelled(
                    words.field_port(),
                    field(NodeField::Port, words.field_required()),
                )
                .width(PORT_WIDTH),
            ],
        ))
    } else {
        None
    };

    // What a node can reach its server through: the groups, then the other
    // nodes.
    let mut dialers = vec![String::new()];
    if let Some(inventory) = inventory {
        dialers.extend(
            inventory
                .groups
                .iter()
                .map(|group| &group.name)
                .chain(inventory.proxies.iter().map(|node| &node.name))
                .filter(|name| Some(name.as_str()) != form.entry())
                .cloned(),
        );
    }
    let dialer_label = |name: &str| {
        if name.is_empty() {
            words.dialer_none().to_string()
        } else {
            name.to_string()
        }
    };
    let flow_label = |flow: &str| {
        if flow.is_empty() {
            words.flow_none().to_string()
        } else {
            flow.to_string()
        }
    };

    let third = (WIDTH - 2.0 * GAP) / 3.0;
    let pair_row = |first: Node, second: Node| row(GAP, vec![first.width(half), second.grow()]);
    let triple_row = |first: Node, second: Node, last: Node| {
        row(
            GAP,
            vec![first.width(third), second.width(third), last.grow()],
        )
    };

    // The type's options, two to a row; one left over takes a whole row.
    // Stream-carrier protocols (Trojan, VLESS) group transport + SNI, REALITY,
    // and dialer/test-url into dedicated rows so `ws` keeps the same height as
    // `tcp` and `grpc` and never clips the dialog's action row.
    let mut pairs = Vec::new();
    let dialer_node = labelled(
        words.field_dialer(),
        field_choice(NodeField::Dialer, dialers, &dialer_label),
    );
    let test_url_node = labelled(
        words.field_test_url(),
        field(NodeField::TestUrl, egrio_core::DEFAULT_PROBE_TEST_URL),
    );
    let server_host = values.server.trim();
    let sni_placeholder = |ws: bool| -> &str {
        if matches!(kind, "http" | "socks5") && !values.tls {
            return words.field_sni_tls_only();
        }
        if ws {
            let ws_host = values.ws_host.trim();
            if !ws_host.is_empty() {
                ws_host
            } else if !server_host.is_empty() {
                server_host
            } else {
                words.field_same_as_host_or_server()
            }
        } else if !server_host.is_empty() {
            server_host
        } else {
            words.field_same_as_server()
        }
    };
    let ws_host_placeholder = |show_sni: bool| -> &str {
        let sni = values.sni.trim();
        if show_sni && !sni.is_empty() {
            sni
        } else if !server_host.is_empty() {
            server_host
        } else if show_sni {
            words.field_same_as_sni_or_server()
        } else {
            words.field_same_as_server()
        }
    };
    let password_placeholder = if NodeForm::password_required(kind) {
        words.field_required()
    } else {
        words.field_optional()
    };

    if reads(kind, "network") {
        let credential = if reads(kind, "uuid") {
            labelled("UUID", field(NodeField::Uuid, words.field_required()))
        } else {
            labelled(
                words.field_password(),
                field(NodeField::Password, password_placeholder),
            )
        };
        let network_node = labelled(
            words.field_network(),
            field_choice(NodeField::Network, networks(), &str::to_string),
        );
        pairs.push(pair_row(credential, network_node));

        let net = values.effective_network();
        let is_ws = net.eq_ignore_ascii_case("ws");
        let show_sni = reads(kind, "sni") && (kind != "vless" || values.tls);
        let sni_node =
            show_sni.then(|| labelled("SNI", field(NodeField::Sni, sni_placeholder(is_ws))));
        if is_ws {
            let ws_path = labelled(words.field_ws_path(), field(NodeField::WsPath, "/"));
            let ws_host = labelled(
                words.field_ws_host(),
                field(NodeField::WsHost, ws_host_placeholder(show_sni)),
            );
            pairs.push(match sni_node {
                Some(sni) => triple_row(ws_path, ws_host, sni),
                None => pair_row(ws_path, ws_host),
            });
        } else if net.eq_ignore_ascii_case("grpc") {
            let grpc_svc = labelled(
                words.field_grpc_service(),
                field(NodeField::GrpcService, "GunService"),
            );
            pairs.push(match sni_node {
                Some(sni) => pair_row(grpc_svc, sni),
                None => grpc_svc,
            });
        } else if values.vision_applicable() {
            let flow_node = labelled(
                words.field_flow(),
                field_choice(NodeField::Flow, flow_modes(), &flow_label),
            );
            pairs.push(match sni_node {
                Some(sni) => pair_row(flow_node, sni),
                None => flow_node,
            });
        } else if let Some(sni) = sni_node {
            pairs.push(sni);
        }

        if reads(kind, "reality-opts") && values.carrier_encrypted() {
            pairs.push(pair_row(
                labelled(
                    words.field_reality_key(),
                    field(
                        NodeField::RealityPublicKey,
                        words.field_reality_key_placeholder(),
                    ),
                ),
                labelled(
                    words.field_reality_short_id(),
                    field(NodeField::RealityShortId, words.field_optional()),
                ),
            ));
        }

        pairs.push(pair_row(dialer_node, test_url_node));
    } else {
        let mut options = Vec::new();
        if kind == "ss" {
            let ciphers = ciphers().iter().map(|cipher| (*cipher).into()).collect();
            options.push(labelled(
                words.field_cipher(),
                field_choice(NodeField::Cipher, ciphers, &str::to_string),
            ));
        }
        let up_placeholder = words.optional_example("20 Mbps");
        let down_placeholder = words.optional_example("100 Mbps");
        let wg_ip_placeholder = if values.wg_ipv6.trim().is_empty() {
            words.required_example("172.16.0.2")
        } else {
            words.optional_example("172.16.0.2")
        };
        let wg_ipv6_placeholder = words.optional_example("fd00::2");
        for (shown, key, label, placeholder) in [
            (
                NodeField::Username,
                "username",
                words.field_username(),
                words.field_optional(),
            ),
            (
                NodeField::Password,
                "password",
                words.field_password(),
                password_placeholder,
            ),
            (NodeField::Sni, "sni", "SNI", sni_placeholder(false)),
            (
                NodeField::Up,
                "up",
                words.field_up(),
                up_placeholder.as_str(),
            ),
            (
                NodeField::Down,
                "down",
                words.field_down(),
                down_placeholder.as_str(),
            ),
            (
                NodeField::WgIp,
                "ip",
                words.field_wg_ip(),
                wg_ip_placeholder.as_str(),
            ),
            (
                NodeField::WgIpv6,
                "ipv6",
                words.field_wg_ipv6(),
                wg_ipv6_placeholder.as_str(),
            ),
            (
                NodeField::PrivateKey,
                "private-key",
                words.field_wg_private_key(),
                words.field_required(),
            ),
            (
                NodeField::PublicKey,
                "public-key",
                words.field_wg_public_key(),
                words.field_required(),
            ),
            (
                NodeField::PreSharedKey,
                "pre-shared-key",
                words.field_wg_psk(),
                words.field_optional(),
            ),
            (NodeField::Mtu, "mtu", words.field_mtu(), "1408"),
        ] {
            if reads(kind, key) {
                options.push(labelled(label, field(shown, placeholder)));
            }
        }
        if reads(kind, "obfs") {
            let obfs_label = |mode: &str| {
                if mode.is_empty() || mode.eq_ignore_ascii_case("none") {
                    words.flow_none().to_string()
                } else {
                    mode.to_string()
                }
            };
            let selected = values.effective_obfs();
            options.push(labelled(
                words.field_obfs(),
                choice(obfs_modes(), selected, &obfs_label, open, |value| {
                    Msg::Nodes(NodesMsg::DraftText(NodeField::Obfs, value))
                }),
            ));
            if values.has_salamander() {
                options.push(labelled(
                    words.field_obfs_password(),
                    field(NodeField::ObfsPassword, words.field_required()),
                ));
            }
        }
        options.push(dialer_node);
        options.push(test_url_node);
        let mut options = options.into_iter();
        while let Some(first) = options.next() {
            pairs.push(match options.next() {
                Some(second) => pair_row(first, second),
                None => first,
            });
        }
    }

    // The switches the type has, a third of the width each.
    let labels = [
        (NodeFlag::Tls, "TLS"),
        (NodeFlag::Insecure, words.flag_insecure()),
        (NodeFlag::Udp, "UDP"),
        (NodeFlag::FastOpen, words.flag_fast_open()),
    ];
    let shown: Vec<Node> = FLAGS
        .iter()
        .zip(labels)
        .filter(|((f, key), _)| {
            if !reads(kind, key) {
                return false;
            }
            if *f == NodeFlag::Insecure
                && (values.has_reality() || (kind == "vless" && !values.tls))
            {
                return false;
            }
            true
        })
        .map(|(_, (shown, label))| {
            flag(label, values.flag(shown), open, move |on| {
                Msg::Nodes(NodesMsg::DraftFlag(shown, on))
            })
        })
        .collect();
    // A row that fills the width has one child that takes what is left.
    let fills = shown.len() == 3;
    let last = shown.len().saturating_sub(1);
    let flags: Vec<Node> = shown
        .into_iter()
        .enumerate()
        .map(|(index, flag)| {
            if fills && index == last {
                flag.grow()
            } else {
                flag.width(third)
            }
        })
        .collect();

    let mut rows = vec![identity];
    rows.extend(server);
    rows.extend(pairs);
    if !flags.is_empty() {
        rows.push(row(GAP, flags));
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::latency::tests::node;
    use crate::node::Kind;
    use crate::text::Lang;
    use serde_json::json;

    fn text(value: &str) -> Option<FieldValue> {
        Some(FieldValue::Text(value.into()))
    }

    fn change(key: &str, value: Option<FieldValue>) -> FieldChange {
        (key.to_string(), value)
    }

    /// The fields of a change to a node of `protocol` with `options`.
    fn editing(protocol: &str, options: Value) -> NodeForm {
        let mut node = node("HK");
        node.protocol = protocol.into();
        node.server = Some("hk.example.com".into());
        node.port = Some(443);
        NodeForm::edit(&node, options)
    }

    #[test]
    fn a_new_node_writes_the_keys_its_type_reads_in_order() {
        let mut form = NodeForm::new();
        assert!(!form.complete(), "a node needs a name, a server and a port");
        form.set_text(NodeField::Name, " HK ".into());
        form.set_text(NodeField::Server, "hk.example.com".into());
        form.set_text(NodeField::Port, "8388".into());
        form.set_text(NodeField::Password, "secret".into());
        // What a Shadowsocks node does not read is not written.
        form.set_text(NodeField::Sni, "example.com".into());
        form.set_flag(NodeFlag::Tls, true);
        assert!(form.complete());
        assert_eq!(
            form.fields(),
            [
                ("name".to_string(), FieldValue::Text("HK".into())),
                ("type".to_string(), FieldValue::Text("ss".into())),
                (
                    "server".to_string(),
                    FieldValue::Text("hk.example.com".into())
                ),
                ("port".to_string(), FieldValue::Number(8388)),
                ("cipher".to_string(), FieldValue::Text("aes-128-gcm".into())),
                ("password".to_string(), FieldValue::Text("secret".into())),
                ("udp".to_string(), FieldValue::Flag(true)),
            ]
        );

        form.set_text(NodeField::Port, "0".into());
        assert!(!form.complete());
        form.set_text(NodeField::Kind, "openvpn".into());
        assert!(!form.complete(), "an OpenVPN node needs its file");
        form.set_text(NodeField::Config, "~/client.ovpn".into());
        assert!(form.complete(), "and no server or port");
        assert_eq!(
            form.fields(),
            [
                ("name".to_string(), FieldValue::Text("HK".into())),
                ("type".to_string(), FieldValue::Text("openvpn".into())),
                (
                    "config".to_string(),
                    FieldValue::Text("~/client.ovpn".into())
                ),
                ("password".to_string(), FieldValue::Text("secret".into())),
            ],
            "UDP is on for it unless the file says otherwise"
        );
    }

    #[test]
    fn new_vless_node_defaults_tls_on_and_writes_vision_and_reality() {
        let mut form = NodeForm::new();
        form.set_text(NodeField::Kind, "vless".into());
        assert!(form.values.tls, "new VLESS node defaults TLS on");
        form.set_text(NodeField::Name, "Reality".into());
        form.set_text(NodeField::Server, "198.51.100.1".into());
        form.set_text(NodeField::Port, "443".into());
        assert!(!form.complete(), "VLESS requires UUID");
        form.set_text(
            NodeField::Uuid,
            "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
        );
        form.set_text(NodeField::Sni, "www.example.com".into());
        form.set_text(NodeField::Flow, "xtls-rprx-vision".into());
        form.set_text(NodeField::RealityPublicKey, "pub-key-b64".into());
        form.set_text(NodeField::RealityShortId, "01ab".into());
        form.set_flag(NodeFlag::Insecure, true);
        assert!(form.complete());

        assert_eq!(
            form.fields(),
            [
                ("name".into(), FieldValue::Text("Reality".into())),
                ("type".into(), FieldValue::Text("vless".into())),
                ("server".into(), FieldValue::Text("198.51.100.1".into())),
                ("port".into(), FieldValue::Number(443)),
                (
                    "uuid".into(),
                    FieldValue::Text("b831381d-6324-4d53-ad4f-8cda48b30811".into())
                ),
                ("sni".into(), FieldValue::Text("www.example.com".into())),
                ("flow".into(), FieldValue::Text("xtls-rprx-vision".into())),
                (
                    "reality-opts".into(),
                    FieldValue::Map(vec![
                        ("public-key".into(), FieldValue::Text("pub-key-b64".into())),
                        ("short-id".into(), FieldValue::Text("01ab".into())),
                    ])
                ),
                ("tls".into(), FieldValue::Flag(true)),
                ("udp".into(), FieldValue::Flag(true)),
            ],
            "skip-cert-verify is omitted when REALITY public key is set"
        );
    }

    #[test]
    fn editing_vless_preserves_unedited_nested_subkeys() {
        let options = json!({
            "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
            "tls": true,
            "network": "ws",
            "ws-opts": {
                "path": "/old",
                "max-early-data": 2048,
                "headers": {
                    "Host": "old.example",
                    "User-Agent": "KeepMe"
                }
            },
            "reality-opts": {
                "public-key": "old-key",
                "short-id": "0102",
                "spider-x": "/"
            }
        });
        let mut form = editing("vless", options);
        assert_eq!(form.values.ws_path, "/old");
        assert_eq!(form.values.ws_host, "old.example");
        assert_eq!(form.values.reality_public_key, "old-key");
        assert_eq!(form.values.reality_short_id, "0102");
        assert!(form.changes().is_empty());

        form.set_text(NodeField::WsPath, "/new".into());
        form.set_text(NodeField::RealityShortId, "0304".into());
        assert_eq!(
            form.changes(),
            [
                change(
                    "ws-opts",
                    Some(FieldValue::Map(vec![
                        (
                            "headers".into(),
                            FieldValue::Map(vec![
                                ("Host".into(), FieldValue::Text("old.example".into())),
                                ("User-Agent".into(), FieldValue::Text("KeepMe".into())),
                            ])
                        ),
                        ("max-early-data".into(), FieldValue::Number(2048)),
                        ("path".into(), FieldValue::Text("/new".into())),
                    ]))
                ),
                change(
                    "reality-opts",
                    Some(FieldValue::Map(vec![
                        ("public-key".into(), FieldValue::Text("old-key".into())),
                        ("short-id".into(), FieldValue::Text("0304".into())),
                        ("spider-x".into(), FieldValue::Text("/".into())),
                    ]))
                ),
            ]
        );
    }

    #[test]
    fn an_edit_writes_only_what_changed_under_the_files_spelling() {
        let options = json!({
            "pass": "old",
            "servername": "example.com",
            "allow-insecure": true,
            "alpn": ["h2"],
        });
        let mut form = editing("trojan", options);
        assert_eq!(form.entry(), Some("HK"));
        assert_eq!(form.values.password, "old");
        assert_eq!(form.values.sni, "example.com");
        assert!(form.values.insecure && !form.values.udp);
        assert!(form.changes().is_empty(), "nothing changed yet");

        form.set_text(NodeField::Name, "HK 2".into());
        form.set_text(NodeField::Password, "new".into());
        form.set_text(NodeField::Sni, String::new());
        form.set_text(NodeField::Port, "8443".into());
        form.set_text(NodeField::Dialer, "Relay".into());
        form.set_flag(NodeFlag::Insecure, false);
        form.set_flag(NodeFlag::Udp, true);
        assert_eq!(
            form.changes(),
            [
                change("name", text("HK 2")),
                change("port", Some(FieldValue::Number(8443))),
                change("pass", text("new")),
                change("servername", None),
                change("dialer-proxy", text("Relay")),
                change("allow-insecure", Some(FieldValue::Flag(false))),
                change("udp", Some(FieldValue::Flag(true))),
            ]
        );
    }

    #[test]
    fn another_type_drops_the_keys_it_does_not_read() {
        let options = json!({
            "auth": "secret",
            "sni": "example.com",
            "skip-cert-verify": true,
            "up": "20 Mbps",
            "down": "100 Mbps",
            "fast_open": false,
            "obfs": "salamander",
            "obfs_password": "obfs-secret",
            "alpn": ["h3"],
        });
        let mut form = editing("hysteria2", options);
        assert_eq!(form.values.password, "secret");
        assert_eq!(form.values.up, "20 Mbps");
        assert_eq!(form.values.down, "100 Mbps");
        assert!(!form.values.fast_open);
        assert_eq!(form.values.obfs, "salamander");
        assert_eq!(form.values.obfs_password, "obfs-secret");
        form.set_text(NodeField::Kind, "ss".into());
        assert_eq!(form.values.cipher, "aes-128-gcm");
        assert_eq!(
            form.changes(),
            [
                change("type", text("ss")),
                change("cipher", text("aes-128-gcm")),
                // Shadowsocks reads the password under another spelling.
                change("auth", None),
                change("password", text("secret")),
                change("sni", None),
                change("up", None),
                change("down", None),
                change("obfs", None),
                change("obfs_password", None),
                change("skip-cert-verify", None),
                change("fast_open", None),
            ],
            "edited keys unread by the new type go, while keys the dialog does not edit (alpn) stay"
        );

        // An OpenVPN node has its file for a server.
        let mut form = editing("trojan", json!({"password": "secret", "udp": true}));
        form.set_text(NodeField::Kind, "openvpn".into());
        form.set_text(NodeField::Config, "/etc/client.ovpn".into());
        assert_eq!(
            form.changes(),
            [
                change("type", text("openvpn")),
                change("server", None),
                change("port", None),
                change("config", text("/etc/client.ovpn")),
            ],
            "the password and UDP are read by both"
        );
    }

    #[test]
    fn hysteria2_edits_bandwidth_obfs_and_fast_open_under_the_files_spelling() {
        let mut fresh = NodeForm::new();
        fresh.set_text(NodeField::Kind, "hysteria2".into());
        assert!(fresh.values.fast_open, "Hysteria2 defaults fast-open on");
        fresh.set_text(NodeField::Name, "HY2".into());
        fresh.set_text(NodeField::Server, "hy2.example.com".into());
        fresh.set_text(NodeField::Port, "443".into());
        fresh.set_text(NodeField::Password, "secret".into());
        fresh.set_text(NodeField::Up, "30 Mbps".into());
        fresh.set_text(NodeField::Down, "200 Mbps".into());
        fresh.set_text(NodeField::Obfs, "salamander".into());
        assert!(
            !fresh.complete(),
            "Salamander obfuscation requires obfs-password"
        );
        fresh.set_text(NodeField::ObfsPassword, "salamander-key".into());
        fresh.set_flag(NodeFlag::FastOpen, false);
        assert!(fresh.complete());
        assert_eq!(
            fresh.fields(),
            [
                ("name".into(), FieldValue::Text("HY2".into())),
                ("type".into(), FieldValue::Text("hysteria2".into())),
                ("server".into(), FieldValue::Text("hy2.example.com".into())),
                ("port".into(), FieldValue::Number(443)),
                ("password".into(), FieldValue::Text("secret".into())),
                ("up".into(), FieldValue::Text("30 Mbps".into())),
                ("down".into(), FieldValue::Text("200 Mbps".into())),
                ("obfs".into(), FieldValue::Text("salamander".into())),
                (
                    "obfs-password".into(),
                    FieldValue::Text("salamander-key".into())
                ),
                ("fast-open".into(), FieldValue::Flag(false)),
            ]
        );

        // Editing preserves `auth`, `obfs_password` and `fast_open` spellings,
        // and clearing `obfs` removes both `obfs` and `obfs_password`.
        let options = json!({
            "auth": "old-auth",
            "up": "20 Mbps",
            "obfs": "salamander",
            "obfs_password": "old-psk",
            "fast_open": false,
        });
        let mut form = editing("hy2", options);
        assert_eq!(form.values.kind, "hysteria2");
        assert!(form.changes().is_empty());

        form.set_text(NodeField::Password, "new-auth".into());
        form.set_text(NodeField::Down, "100 Mbps".into());
        form.set_text(NodeField::ObfsPassword, "new-psk".into());
        form.set_flag(NodeFlag::FastOpen, true);
        assert_eq!(
            form.changes(),
            [
                change("auth", text("new-auth")),
                change("down", text("100 Mbps")),
                change("obfs_password", text("new-psk")),
                change("fast_open", Some(FieldValue::Flag(true))),
            ]
        );

        form.set_text(NodeField::Obfs, String::new());
        assert!(form.complete(), "obfs-password is ignored when obfs is off");
        assert_eq!(
            form.changes(),
            [
                change("auth", text("new-auth")),
                change("down", text("100 Mbps")),
                change("obfs", None),
                change("obfs_password", None),
                change("fast_open", Some(FieldValue::Flag(true))),
            ]
        );
    }

    #[test]
    fn enabling_reality_removes_existing_insecure_aliases() {
        for (protocol, alias) in [
            ("trojan", "skip-cert-verify"),
            ("trojan", "allow-insecure"),
            ("vless", "skip-cert-verification"),
            ("vless", "insecure"),
        ] {
            let mut options = json!({
                "password": "secret",
                "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
                "tls": true,
            });
            options[alias] = json!(true);
            let mut form = editing(protocol, options);
            assert!(form.values.insecure);
            form.set_text(NodeField::RealityPublicKey, "pub-key-b64".into());
            let changes = form.changes();
            assert!(
                changes.contains(&change(alias, None)),
                "{protocol} with {alias} must remove {alias} under REALITY: {changes:?}"
            );
            assert!(
                !changes.iter().any(|(k, v)| k == alias && v.is_some()),
                "{protocol} must never write {alias} under REALITY"
            );
        }
    }

    #[test]
    fn a_switch_shows_what_the_type_does_without_the_key() {
        let form = editing("openvpn", json!({"config": "/etc/client.ovpn"}));
        assert!(form.values.udp, "OpenVPN lets UDP through by default");
        let mut off = form.clone();
        off.set_flag(NodeFlag::Udp, false);
        assert_eq!(
            off.changes(),
            [change("udp", Some(FieldValue::Flag(false)))]
        );
        assert!(!editing("trojan", json!({"password": "x"})).values.udp);
    }

    /// Every label, placeholder and button title the rows show.
    fn shown(node: &Node, texts: &mut Vec<String>) {
        match &node.kind {
            Kind::Text(text) => texts.push(text.text.clone()),
            Kind::Button(button) => texts.extend(button.label.clone()),
            _ => {}
        }
        for child in &node.children {
            shown(child, texts);
        }
    }

    #[test]
    fn the_rows_show_only_what_the_type_reads() {
        let labels = |kind: &str, setup: &dyn Fn(&mut NodeForm)| {
            let mut form = NodeForm::new();
            form.set_text(NodeField::Kind, kind.into());
            setup(&mut form);
            let mut texts = Vec::new();
            for row in rows(Text(Lang::En), None, &form, true) {
                shown(&row, &mut texts);
            }
            texts
        };
        let has = |texts: &[String], label: &str| texts.iter().any(|text| text == label);
        let noop = |_: &mut NodeForm| {};
        let cases: [(&str, &[&str], &[&str]); 9] = [
            (
                "ss",
                &["Server", "Port", "Cipher", "Password", "UDP"],
                &[
                    "Username",
                    "UUID",
                    "SNI",
                    "TLS",
                    "Skip cert check",
                    "Config file",
                    "Transport",
                    "Private key",
                ],
            ),
            (
                "trojan",
                &[
                    "Server",
                    "Password",
                    "Transport",
                    "SNI",
                    "REALITY public key",
                    "Skip cert check",
                    "UDP",
                ],
                &[
                    "Username",
                    "UUID",
                    "Cipher",
                    "TLS",
                    "Flow",
                    "Config file",
                    "Private key",
                ],
            ),
            (
                "vless",
                &[
                    "Server",
                    "UUID",
                    "Transport",
                    "Flow",
                    "SNI",
                    "REALITY public key",
                    "TLS",
                    "Skip cert check",
                    "UDP",
                ],
                &[
                    "Username",
                    "Password",
                    "Cipher",
                    "Config file",
                    "Private key",
                ],
            ),
            (
                "hysteria2",
                &[
                    "Server",
                    "Password",
                    "SNI",
                    "Upload bandwidth",
                    "Download bandwidth",
                    "Obfuscation",
                    "Skip cert check",
                    "Fast open",
                ],
                &[
                    "Username",
                    "Cipher",
                    "TLS",
                    "UDP",
                    "Config file",
                    "Obfuscation password",
                    "Private key",
                ],
            ),
            (
                "anytls",
                &[
                    "Server",
                    "Port",
                    "Password",
                    "SNI",
                    "Skip cert check",
                    "UDP",
                ],
                &[
                    "Username",
                    "UUID",
                    "Cipher",
                    "TLS",
                    "Transport",
                    "Config file",
                    "Fast open",
                    "Private key",
                ],
            ),
            (
                "wireguard",
                &[
                    "Server",
                    "Port",
                    "IPv4 address",
                    "IPv6 address",
                    "Private key",
                    "Public key",
                    "Pre-shared key",
                    "MTU",
                    "UDP",
                ],
                &[
                    "Username",
                    "Password",
                    "Cipher",
                    "SNI",
                    "TLS",
                    "Skip cert check",
                    "Config file",
                    "Fast open",
                ],
            ),
            (
                "http",
                &["Server", "Username", "Password", "SNI", "TLS"],
                &["Cipher", "UDP", "Config file", "Private key"],
            ),
            (
                "socks5",
                &["Server", "Username", "Password", "SNI", "TLS", "UDP"],
                &["Cipher", "Config file", "Private key"],
            ),
            (
                "openvpn",
                &["Config file", "Choose…", "Username", "Password", "UDP"],
                &[
                    "Server",
                    "Port",
                    "Cipher",
                    "SNI",
                    "TLS",
                    "Skip cert check",
                    "Private key",
                ],
            ),
        ];
        for (kind, present, absent) in cases {
            let texts = labels(kind, &noop);
            for label in present
                .iter()
                .chain(&["Name", "Type", "Dialer proxy", "Test URL"])
            {
                assert!(has(&texts, label), "{kind} shows {label}: {texts:?}");
            }
            for label in absent {
                assert!(!has(&texts, label), "{kind} hides {label}");
            }
        }

        // Conditional VLESS fields: REALITY hides Skip cert check; WS shows WS fields and hides Flow;
        // gRPC shows gRPC service and hides Flow.
        let reality = labels("vless", &|f| {
            f.set_text(NodeField::RealityPublicKey, "pub".into());
        });
        assert!(!has(&reality, "Skip cert check"));

        let ws = labels("vless", &|f| {
            f.set_text(NodeField::Network, "ws".into());
        });
        assert!(has(&ws, "WS path") && has(&ws, "WS Host") && !has(&ws, "Flow"));

        let grpc = labels("vless", &|f| {
            f.set_text(NodeField::Network, "grpc".into());
        });
        assert!(has(&grpc, "gRPC service") && !has(&grpc, "Flow"));

        let salamander = labels("hysteria2", &|f| {
            f.set_text(NodeField::Obfs, "salamander".into());
        });
        assert!(has(&salamander, "Obfuscation password"));
    }

    /// Pairs every labelled text field in `node` with its label and placeholder.
    fn labelled_placeholders(node: &Node, out: &mut Vec<(String, String)>) {
        if node.children.len() == 2 {
            if let Kind::Text(label) = &node.children[0].kind {
                let mut found = Vec::new();
                fn collect_fields(node: &Node, out: &mut Vec<String>) {
                    if let Kind::TextField(field) = &node.kind {
                        out.push(field.placeholder.clone());
                    }
                    for child in &node.children {
                        collect_fields(child, out);
                    }
                }
                collect_fields(&node.children[1], &mut found);
                for placeholder in found {
                    out.push((label.text.clone(), placeholder));
                }
                return;
            }
        }
        for child in &node.children {
            labelled_placeholders(child, out);
        }
    }

    #[test]
    fn placeholders_distinguish_required_optional_and_live_defaults() {
        let map = |lang: Lang, form: &NodeForm| -> std::collections::HashMap<String, String> {
            let mut pairs = Vec::new();
            for row in rows(Text(lang), None, form, true) {
                labelled_placeholders(&row, &mut pairs);
            }
            pairs.into_iter().collect()
        };

        // Required password is enforced by `complete()` on ss/trojan/hysteria2/anytls,
        // and optional on http/socks5/openvpn.
        for kind in ["ss", "trojan", "hysteria2", "anytls"] {
            let mut form = NodeForm::new();
            form.set_text(NodeField::Kind, kind.into());
            form.set_text(NodeField::Name, "N".into());
            form.set_text(NodeField::Server, "srv.example".into());
            form.set_text(NodeField::Port, "443".into());
            assert!(!form.complete(), "{kind} requires password");
            let ph = map(Lang::En, &form);
            assert_eq!(ph["Password"], "Required");
            form.set_text(NodeField::Password, "pw".into());
            assert!(form.complete(), "{kind} complete with password");
        }
        for kind in ["http", "socks5"] {
            let mut form = NodeForm::new();
            form.set_text(NodeField::Kind, kind.into());
            form.set_text(NodeField::Name, "N".into());
            form.set_text(NodeField::Server, "proxy.example".into());
            form.set_text(NodeField::Port, "8080".into());
            assert!(form.complete(), "{kind} password is optional");
            let ph = map(Lang::En, &form);
            assert_eq!(ph["Username"], "Optional");
            assert_eq!(ph["Password"], "Optional");
            assert_eq!(ph["SNI"], "Optional (TLS only)");
            form.set_flag(NodeFlag::Tls, true);
            assert_eq!(map(Lang::En, &form)["SNI"], "proxy.example");
        }

        // Trojan live SNI / REALITY / WS / gRPC placeholders.
        let mut trojan = NodeForm::new();
        trojan.set_text(NodeField::Kind, "trojan".into());
        let empty_zh = map(Lang::Zh, &trojan);
        assert_eq!(empty_zh["名称"], "必填");
        assert_eq!(empty_zh["服务器"], "必填");
        assert_eq!(empty_zh["端口"], "必填");
        assert_eq!(empty_zh["密码"], "必填");
        assert_eq!(empty_zh["SNI"], "同服务器");
        assert_eq!(empty_zh["REALITY 公钥"], "可选（留空用 TLS）");
        assert_eq!(empty_zh["REALITY Short ID"], "可选");
        assert_eq!(empty_zh["测试地址"], egrio_core::DEFAULT_PROBE_TEST_URL);

        trojan.set_text(NodeField::Server, "us.example.com".into());
        assert_eq!(map(Lang::Zh, &trojan)["SNI"], "us.example.com");

        trojan.set_text(NodeField::Network, "ws".into());
        let ws = map(Lang::En, &trojan);
        assert_eq!(ws["WS path"], "/");
        assert_eq!(ws["WS Host"], "us.example.com");
        assert_eq!(ws["SNI"], "us.example.com");
        trojan.set_text(NodeField::WsHost, "cdn.example".into());
        assert_eq!(map(Lang::En, &trojan)["SNI"], "cdn.example");
        trojan.set_text(NodeField::WsHost, String::new());
        trojan.set_text(NodeField::Sni, "sni.example".into());
        assert_eq!(map(Lang::En, &trojan)["WS Host"], "sni.example");

        trojan.set_text(NodeField::Network, "grpc".into());
        assert_eq!(map(Lang::En, &trojan)["gRPC service"], "GunService");

        // OpenVPN config is required with an example, credentials optional.
        let mut ovpn = NodeForm::new();
        ovpn.set_text(NodeField::Kind, "openvpn".into());
        let ovpn_ph = map(Lang::Zh, &ovpn);
        assert_eq!(ovpn_ph["配置文件"], "必填，如 ~/client.ovpn");
        assert_eq!(ovpn_ph["用户名"], "可选");
        assert_eq!(ovpn_ph["密码"], "可选");

        // No text field in any protocol mode is left with an empty placeholder.
        for kind in schema::editable_proxy_kinds() {
            let mut form = NodeForm::new();
            form.set_text(NodeField::Kind, kind.into());
            for (label, placeholder) in map(Lang::En, &form) {
                assert!(
                    !placeholder.is_empty(),
                    "{kind} {label} has empty placeholder"
                );
            }
        }
    }

    #[test]
    fn wireguard_requires_tunnel_ip_and_keys_writes_numeric_mtu_and_keeps_alias_spellings() {
        let mut fresh = NodeForm::new();
        fresh.set_text(NodeField::Kind, "wireguard".into());
        assert!(fresh.values.udp, "WireGuard defaults UDP on");
        fresh.set_text(NodeField::Name, "WARP".into());
        fresh.set_text(NodeField::Server, "engage.cloudflareclient.com".into());
        fresh.set_text(NodeField::Port, "2408".into());
        fresh.set_text(NodeField::PrivateKey, "priv-b64".into());
        fresh.set_text(NodeField::PublicKey, "pub-b64".into());
        assert!(
            !fresh.complete(),
            "WireGuard requires at least one of ip or ipv6"
        );

        // IPv6-only WireGuard node is valid; adding invalid MTU rejects until fixed.
        fresh.set_text(NodeField::WgIpv6, "2606:4700:110::2".into());
        assert!(fresh.complete());
        fresh.set_text(NodeField::Mtu, "abc".into());
        assert!(!fresh.complete());
        fresh.set_text(NodeField::Mtu, "1280".into());
        assert!(fresh.complete());
        assert_eq!(
            fresh.fields(),
            [
                ("name".into(), FieldValue::Text("WARP".into())),
                ("type".into(), FieldValue::Text("wireguard".into())),
                (
                    "server".into(),
                    FieldValue::Text("engage.cloudflareclient.com".into())
                ),
                ("port".into(), FieldValue::Number(2408)),
                ("ipv6".into(), FieldValue::Text("2606:4700:110::2".into())),
                ("private-key".into(), FieldValue::Text("priv-b64".into())),
                ("public-key".into(), FieldValue::Text("pub-b64".into())),
                ("mtu".into(), FieldValue::Number(1280)),
            ]
        );

        // Editing preserves `preshared-key` and `peer-public-key` spellings and
        // leaves YAML-only `reserved` / `dns` keys untouched.
        let mut form = editing(
            "wg",
            json!({
                "ip": "172.16.0.2/32",
                "private-key": "old-priv",
                "peer-public-key": "old-pub",
                "preshared-key": "old-psk",
                "mtu": 1408,
                "reserved": [1, 2, 3],
                "dns": ["1.1.1.1"],
            }),
        );
        assert_eq!(form.values.kind, "wireguard");
        assert!(form.changes().is_empty());
        form.set_text(NodeField::PublicKey, "new-pub".into());
        form.set_text(NodeField::PreSharedKey, "new-psk".into());
        form.set_text(NodeField::Mtu, String::new());
        assert_eq!(
            form.changes(),
            [
                change("peer-public-key", text("new-pub")),
                change("preshared-key", text("new-psk")),
                change("mtu", None),
            ]
        );
    }

    #[test]
    fn anytls_creates_and_edits_preserving_alias_spellings_and_pool_options() {
        let mut fresh = NodeForm::new();
        fresh.set_text(NodeField::Kind, "anytls".into());
        assert!(fresh.values.udp, "new dialog node starts with UDP on");
        assert!(
            !editing("anytls", json!({"password": "x"})).values.udp,
            "omitted udp in YAML defaults off"
        );
        fresh.set_text(NodeField::Name, "SG-AnyTLS".into());
        fresh.set_text(NodeField::Server, "sg.example.com".into());
        fresh.set_text(NodeField::Port, "8443".into());
        assert!(!fresh.complete(), "AnyTLS requires password");
        fresh.set_text(NodeField::Password, "s3cr3t".into());
        assert!(fresh.complete());
        assert_eq!(
            fresh.fields(),
            [
                ("name".into(), FieldValue::Text("SG-AnyTLS".into())),
                ("type".into(), FieldValue::Text("anytls".into())),
                ("server".into(), FieldValue::Text("sg.example.com".into())),
                ("port".into(), FieldValue::Number(8443)),
                ("password".into(), FieldValue::Text("s3cr3t".into())),
                ("udp".into(), FieldValue::Flag(true)),
            ]
        );

        let mut form = editing(
            "anytls",
            json!({
                "pass": "old-pw",
                "servername": "cdn.example.com",
                "allow-insecure": true,
                "min-idle-session": 2,
                "padding-scheme": ["stop=4", "0=20-20"],
                "client-metadata": "",
            }),
        );
        assert_eq!(form.values.kind, "anytls");
        assert!(form.values.insecure);
        assert!(form.changes().is_empty());
        form.set_text(NodeField::Password, "new-pw".into());
        form.set_flag(NodeFlag::Insecure, false);
        assert_eq!(
            form.changes(),
            [
                change("pass", text("new-pw")),
                change("allow-insecure", Some(FieldValue::Flag(false))),
            ]
        );
    }
}
