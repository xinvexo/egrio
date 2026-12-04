//! The Clash fields Egrio reads, as a tree the editor walks: what may be
//! written where, what each field means, and which values it takes. A field
//! missing here is one the decoding ignores (`profile_source` in
//! `egrio-desktop`) or the Core's outbounds do not read, so the editor marks
//! it as not in effect; keep this table in step with them.

pub use crate::text::{doc, Doc};

/// What a scalar field takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Values {
    Free,
    Bool,
    Number,
    /// One of these, in any letter case.
    OneOf(&'static [&'static str]),
    /// A node, a group, `DIRECT` or `REJECT`.
    Policy,
    /// A node.
    Node,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    Scalar(Values),
    Map(&'static [Field]),
    List(&'static Shape),
    /// A mapping whose keys are names the profile chooses.
    Keyed(&'static Shape),
    /// A node: the common fields and those of its `type`.
    Proxy,
    /// A line of `rules`.
    Rule,
    /// Not looked into.
    Any,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    /// The name and the other spellings read for it.
    pub names: &'static [&'static str],
    pub shape: Shape,
    pub doc: Doc,
    /// An option Egrio refuses: a node that sets it is unusable, since
    /// ignoring it would connect differently than the profile asks.
    pub refused: bool,
    /// Default value when a boolean field is omitted from a proxy entry.
    pub default_bool: bool,
    /// Whether a non-empty value is required on a proxy entry of this type.
    pub required: bool,
}

impl Field {
    pub fn name(&self) -> &'static str {
        self.names[0]
    }
}

const fn field(names: &'static [&'static str], shape: Shape, doc: Doc) -> Field {
    Field {
        names,
        shape,
        doc,
        refused: false,
        default_bool: false,
        required: false,
    }
}

const fn required(names: &'static [&'static str], shape: Shape, doc: Doc) -> Field {
    Field {
        names,
        shape,
        doc,
        refused: false,
        default_bool: false,
        required: true,
    }
}

const fn flag_default_on(names: &'static [&'static str], doc: Doc) -> Field {
    Field {
        names,
        shape: BOOL,
        doc,
        refused: false,
        default_bool: true,
        required: false,
    }
}

const fn refused(names: &'static [&'static str], doc: Doc) -> Field {
    Field {
        names,
        shape: Shape::Any,
        doc,
        refused: true,
        default_bool: false,
        required: false,
    }
}

const FREE: Shape = Shape::Scalar(Values::Free);
const BOOL: Shape = Shape::Scalar(Values::Bool);
const NUMBER: Shape = Shape::Scalar(Values::Number);
const LIST: Shape = Shape::List(&FREE);

pub const ROOT: Shape = Shape::Map(&[
    field(
        &["mixed-port"],
        NUMBER,
        doc(
            "HTTP 与 SOCKS5 共用的本地监听端口。",
            "The local port that serves both HTTP and SOCKS5.",
        ),
    ),
    field(
        &["allow-lan"],
        BOOL,
        doc(
            "允许局域网内的其他设备使用监听端口。",
            "Lets other devices on the local network use the listening port.",
        ),
    ),
    field(
        &["bind-address"],
        FREE,
        doc(
            "允许局域网连接时监听的地址，`*` 为全部地址。",
            "The address listened on when LAN connections are allowed; `*` is every address.",
        ),
    ),
    field(
        &["ipv6"],
        BOOL,
        doc(
            "是否解析并连接 IPv6 地址。",
            "Whether IPv6 addresses are resolved and connected to.",
        ),
    ),
    field(
        &["mode"],
        Shape::Scalar(Values::OneOf(&["rule", "global", "direct"])),
        doc(
            "流量模式：rule 按规则，global 全部走全局出口，direct 全部直连。应用里选过模式后以所选为准。",
            "The traffic mode: rule follows the rules, global sends everything through the global outbound, direct connects everything directly. A mode picked in the app takes precedence.",
        ),
    ),
    field(
        &["tun"],
        Shape::Map(&[field(
            &["route-exclude-address"],
            LIST,
            doc(
                "TUN 模式下交给系统路由、不进入 Egrio 的目标网段或地址。",
                "Destination prefixes or addresses that TUN mode leaves to the system routes.",
            ),
        )]),
        doc(
            "TUN 模式的设置。TUN 模式由应用的开关控制，这里只读取 route-exclude-address。",
            "TUN mode settings. The app's switch turns TUN mode on; only route-exclude-address is read here.",
        ),
    ),
    field(
        &["dns"],
        Shape::Map(DNS),
        doc("DNS 解析的设置。", "How names are resolved."),
    ),
    field(
        &["hosts"],
        Shape::Keyed(&Shape::Any),
        doc(
            "固定解析：域名或通配（`+.`、`*.`）对应一个或一组 IP 地址。",
            "Fixed answers: a name or a wildcard (`+.`, `*.`) mapped to one address or a list of addresses.",
        ),
    ),
    field(
        &["proxies"],
        Shape::List(&Shape::Proxy),
        doc("节点列表。", "The nodes."),
    ),
    field(
        &["proxy-groups"],
        Shape::List(&Shape::Map(GROUP)),
        doc("策略组列表。", "The policy groups."),
    ),
    field(
        &["rules"],
        Shape::List(&Shape::Rule),
        doc(
            "规则列表，自上而下匹配，写作 `类型,内容,出口`。",
            "The rules, matched from the top, each written `TYPE,payload,outbound`.",
        ),
    ),
    field(
        &["rule-providers"],
        Shape::Keyed(&Shape::Map(PROVIDER)),
        doc(
            "规则集：RULE-SET 规则按名称引用。",
            "Rule sets, which RULE-SET rules refer to by name.",
        ),
    ),
]);

const DNS: &[Field] = &[
    field(
        &["enable"],
        BOOL,
        doc(
            "启用这里的 DNS 设置；关闭时用系统的解析。",
            "Turns these DNS settings on; when off, the system resolves names.",
        ),
    ),
    field(
        &["enhanced-mode"],
        Shape::Scalar(Values::OneOf(&["fake-ip", "redir-host", "normal"])),
        doc(
            "fake-ip 给域名分配假地址并在连接时还原域名；redir-host 与 normal 返回真实地址。",
            "fake-ip answers names with placeholder addresses and restores the name when connecting; redir-host and normal answer with real addresses.",
        ),
    ),
    field(
        &["nameserver"],
        LIST,
        doc(
            "默认的上游 DNS 服务器，可写 IP、`tls://`、`https://` 或 `system`。",
            "The default upstream servers: an IP, `tls://`, `https://` or `system`.",
        ),
    ),
    field(
        &["default-nameserver"],
        LIST,
        doc(
            "解析上游 DNS 服务器域名用的服务器，必须是 IP 地址。",
            "The servers that resolve the upstream servers' own names; numeric addresses only.",
        ),
    ),
    field(
        &["proxy-server-nameserver"],
        LIST,
        doc(
            "解析节点服务器域名用的服务器。",
            "The servers that resolve the nodes' server names.",
        ),
    ),
    field(
        &["direct-nameserver"],
        LIST,
        doc(
            "直连的连接解析域名用的服务器。",
            "The servers that resolve names for direct connections.",
        ),
    ),
    field(
        &["nameserver-policy"],
        Shape::Keyed(&Shape::Any),
        doc(
            "按域名指定服务器：域名或通配对应一个或一组服务器，逗号分隔的多个域名共用。",
            "Servers by name: a name or a wildcard mapped to one server or a list; names separated by commas share them.",
        ),
    ),
    field(
        &["fake-ip-range"],
        FREE,
        doc(
            "fake-ip 分配假地址的网段。",
            "The prefix fake-ip takes its placeholder addresses from.",
        ),
    ),
    field(
        &["fake-ip-filter"],
        LIST,
        doc(
            "不使用假地址、返回真实地址的域名或通配。",
            "Names or wildcards answered with real addresses instead of placeholders.",
        ),
    ),
    field(
        &["use-hosts"],
        BOOL,
        doc(
            "应用查询 `hosts` 里的域名时用其中的地址回答。",
            "Answers the apps' questions for names in `hosts` from it.",
        ),
    ),
    field(
        &["use-system-hosts"],
        BOOL,
        doc(
            "同时使用系统 hosts 文件里的地址。",
            "Also answers from the system's hosts file.",
        ),
    ),
];

const GROUP: &[Field] = &[
    field(&["name"], FREE, doc("策略组的名称。", "The group's name.")),
    field(
        &["type"],
        Shape::Scalar(Values::OneOf(&[
            "select",
            "url-test",
            "fallback",
            "load-balance",
        ])),
        doc(
            "select 手动选择；url-test 自动选延迟最低的；fallback 用第一个可用的；load-balance 在可用成员间分摊。",
            "select is chosen by hand; url-test picks the lowest latency; fallback uses the first member that works; load-balance spreads connections over the working members.",
        ),
    ),
    field(
        &["proxies"],
        Shape::List(&Shape::Scalar(Values::Policy)),
        doc(
            "成员：节点、其他策略组、DIRECT 或 REJECT。",
            "The members: nodes, other groups, DIRECT or REJECT.",
        ),
    ),
    field(
        &["url"],
        FREE,
        doc("测试延迟用的地址。", "The URL latency is tested against."),
    ),
    field(
        &["interval"],
        NUMBER,
        doc(
            "自动测试延迟的间隔，单位为秒。",
            "The seconds between automatic latency tests.",
        ),
    ),
];

const PROVIDER: &[Field] = &[
    field(
        &["type"],
        Shape::Scalar(Values::OneOf(&["http", "file", "inline"])),
        doc(
            "规则集的来源：http 从 url 下载，file 读取 path 指向的文件，inline 直接使用 payload 里的条目。",
            "Where the rule set comes from: http downloads it from url, file reads the file at path, inline takes the entries in payload.",
        ),
    ),
    field(
        &["url"],
        FREE,
        doc("规则集的下载地址。", "Where the rule set is downloaded from."),
    ),
    field(
        &["path"],
        FREE,
        doc(
            "file 规则集的文件：绝对路径，或以 ~/ 开头的主目录下路径。http 规则集的下载内容由应用保存，不写到这里。",
            "The file of a file rule set: an absolute path, or one under the home directory written ~/…. What an http rule set downloads is kept by the app, not written here.",
        ),
    ),
    field(
        &["payload"],
        LIST,
        doc(
            "inline 规则集的条目列表，写法与对应 behavior 的规则集正文一致。",
            "The entries of an inline rule set, written the way a rule set of its behavior writes them.",
        ),
    ),
    field(
        &["interval"],
        NUMBER,
        doc(
            "http 规则集自动更新的间隔，单位为秒。",
            "The seconds between automatic updates of an http rule set.",
        ),
    ),
    field(
        &["behavior"],
        Shape::Scalar(Values::OneOf(&["domain", "ipcidr", "classical"])),
        doc(
            "条目的含义：domain 为域名，ipcidr 为目标网段，classical 为不带出口的完整规则。",
            "What the entries are: domain names, ipcidr destination prefixes, or classical full rules without an outbound.",
        ),
    ),
];

const NAME: Field = required(&["name"], FREE, doc("节点的名称。", "The node's name."));
const SERVER: Field = required(
    &["server"],
    FREE,
    doc("服务器的域名或地址。", "The server's name or address."),
);
const PORT: Field = required(
    &["port"],
    NUMBER,
    doc("服务器的端口。", "The server's port."),
);
const DIALER: Field = field(
    &["dialer-proxy"],
    Shape::Scalar(Values::Node),
    doc(
        "前置代理：通过另一个节点或策略组连接当前节点的服务器。",
        "Reaches this node's server through another node or policy group.",
    ),
);
const TEST_URL: Field = field(
    &["test-url"],
    FREE,
    doc(
        "这个节点测试延迟用的地址。",
        "The URL this node's latency is tested against.",
    ),
);
const UDP: Field = field(
    &["udp"],
    BOOL,
    doc(
        "允许 UDP 经过这个节点；未写时 UDP 不走它。",
        "Lets UDP through this node; left out, UDP does not use it.",
    ),
);
const USERNAME: Field = field(
    &["username", "user"],
    FREE,
    doc("认证的用户名。", "The username to authenticate with."),
);
const PASSWORD: Field = field(
    &["password", "pass"],
    FREE,
    doc("认证的密码。", "The password to authenticate with."),
);
const REQUIRED_PASSWORD: Field = required(
    &["password", "pass"],
    FREE,
    doc("认证的密码。", "The password to authenticate with."),
);
const SNI: Field = field(
    &["sni", "servername", "server-name"],
    FREE,
    doc(
        "TLS 握手使用的服务器名；未写时用 server。",
        "The server name of the TLS handshake; `server` when left out.",
    ),
);
const INSECURE: Field = field(
    &[
        "skip-cert-verify",
        "skip-cert-verification",
        "allow-insecure",
        "insecure",
    ],
    BOOL,
    doc(
        "不验证服务器的证书。",
        "Skips the verification of the server's certificate.",
    ),
);
const ALPN: Field = field(
    &["alpn"],
    LIST,
    doc(
        "TLS 握手提出的应用层协议。",
        "The application protocols the TLS handshake offers.",
    ),
);
const CLIENT_FINGERPRINT: Field = field(
    &["client-fingerprint"],
    FREE,
    doc(
        "订阅常见的 TLS 指纹字段，保留兼容不报错。",
        "TLS fingerprint field common in subscriptions; accepted for compatibility.",
    ),
);
const NETWORK: Field = field(
    &["network"],
    Shape::Scalar(Values::OneOf(&["tcp", "ws", "grpc"])),
    doc(
        "传输方式：tcp、ws 或 grpc，缺省为 tcp。",
        "The transport: tcp, ws or grpc; defaults to tcp.",
    ),
);
const REALITY_OPTS: Field = field(
    &["reality-opts"],
    Shape::Map(&[
        field(
            &["public-key"],
            FREE,
            doc(
                "服务端 X25519 公钥（Base64URL，解码为 32 字节）。",
                "Server X25519 public key (Base64URL, decodes to 32 bytes).",
            ),
        ),
        field(
            &["short-id"],
            FREE,
            doc(
                "REALITY Short ID（0 到 16 位偶数长度十六进制，可省略）。",
                "REALITY Short ID (0 to 16 even hex characters; optional).",
            ),
        ),
        field(
            &["spider-x"],
            FREE,
            doc(
                "订阅伴随字段，客户端保留兼容不报错。",
                "Subscription metadata field; accepted without error.",
            ),
        ),
        refused(
            &["mldsa65-verify"],
            doc(
                "REALITY 后量子 ML-DSA-65 验签。",
                "REALITY post-quantum ML-DSA-65 certificate verification.",
            ),
        ),
    ]),
    doc(
        "REALITY TLS 1.3 传输选项（须同时启用 TLS）。",
        "REALITY TLS 1.3 transport options (requires TLS).",
    ),
);
const WS_OPTS: Field = field(
    &["ws-opts"],
    Shape::Map(&[
        field(
            &["path"],
            FREE,
            doc(
                "WebSocket 请求路径，末尾可带 `?ed=<字节数>` 开启早期数据。",
                "WebSocket request path; optional `?ed=<bytes>` suffix enables early data.",
            ),
        ),
        field(
            &["headers"],
            Shape::Keyed(&FREE),
            doc(
                "WebSocket 握手附加 HTTP 请求头（如 Host）。",
                "Extra HTTP headers for the WebSocket upgrade (such as Host).",
            ),
        ),
        field(
            &["max-early-data"],
            NUMBER,
            doc(
                "经握手请求头携带的最大早期数据字节数。",
                "Maximum early-data bytes carried in the upgrade header.",
            ),
        ),
        field(
            &["early-data-header-name"],
            FREE,
            doc(
                "携带早期数据的请求头名，缺省为 Sec-WebSocket-Protocol。",
                "Header name carrying early data; defaults to Sec-WebSocket-Protocol.",
            ),
        ),
        refused(
            &["v2ray-http-upgrade"],
            doc(
                "HTTPUpgrade 传输变体（非 RFC 6455 帧）。",
                "HTTPUpgrade transport variant (not RFC 6455 framing).",
            ),
        ),
    ]),
    doc(
        "WebSocket（network: ws）传输选项。",
        "WebSocket (`network: ws`) transport options.",
    ),
);
const GRPC_OPTS: Field = field(
    &["grpc-opts"],
    Shape::Map(&[field(
        &["grpc-service-name", "service-name"],
        FREE,
        doc(
            "gRPC 服务名；未写时用 GunService，以 `/` 开头则按原路径发送。",
            "gRPC service name; defaults to GunService, or sent verbatim when starting with `/`.",
        ),
    )]),
    doc(
        "gRPC（network: grpc）传输选项。",
        "gRPC (`network: grpc`) transport options.",
    ),
);
const SMUX: Field = refused(&["smux"], doc("流多路复用。", "Stream multiplexing."));
const WS_HEADERS_LEGACY: Field = refused(
    &["ws-headers"],
    doc(
        "旧版顶层 WebSocket 请求头，请改用 ws-opts.headers。",
        "Legacy top-level WebSocket headers; use ws-opts.headers instead.",
    ),
);
const FINGERPRINT: Field = refused(
    &["fingerprint"],
    doc("证书指纹固定。", "Certificate pinning."),
);
const CERTIFICATE: Field = refused(
    &["certificate"],
    doc("客户端证书。", "A client certificate."),
);
const PRIVATE_KEY: Field = refused(
    &["private-key", "private_key"],
    doc("客户端证书的私钥。", "A client certificate's key."),
);
const ECH: Field = refused(&["ech-opts"], doc("ECH。", "ECH."));

/// A node type: its spellings and, when Egrio supports it, the fields it
/// reads besides the common ones.
pub struct ProxyType {
    pub names: &'static [&'static str],
    /// Whether the entry dialog offers creating and editing nodes of this type.
    pub editable: bool,
    /// Whether nodes of this type read top-level `server` and `port` fields.
    pub has_endpoint: bool,
    pub fields: &'static [Field],
}

/// The fields of every node.
pub const PROXY_COMMON: &[Field] = &[
    NAME,
    field(
        &["type"],
        Shape::Scalar(Values::OneOf(&[
            "ss",
            "trojan",
            "vless",
            "hysteria2",
            "anytls",
            "wireguard",
            "http",
            "socks5",
            "openvpn",
            "direct",
        ])),
        doc(
            "节点的协议：ss、trojan、vless、hysteria2、anytls、wireguard、http、socks5、openvpn 或 direct。",
            "The node's protocol: ss, trojan, vless, hysteria2, anytls, wireguard, http, socks5, openvpn or direct.",
        ),
    ),
    SERVER,
    PORT,
    DIALER,
    TEST_URL,
];

pub const PROXY_TYPES: &[ProxyType] = &[
    ProxyType {
        names: &["ss", "shadowsocks"],
        editable: true,
        has_endpoint: true,
        fields: &[
            field(
                &["cipher", "method"],
                Shape::Scalar(Values::OneOf(&[
                    "aes-128-gcm",
                    "aes-256-gcm",
                    "chacha20-ietf-poly1305",
                    "2022-blake3-aes-128-gcm",
                    "2022-blake3-aes-256-gcm",
                    "2022-blake3-chacha20-poly1305",
                ])),
                doc("加密方式。", "The cipher."),
            ),
            REQUIRED_PASSWORD,
            UDP,
            refused(&["plugin"], doc("Shadowsocks 插件。", "A Shadowsocks plugin.")),
        ],
    },
    ProxyType {
        names: &["trojan"],
        editable: true,
        has_endpoint: true,
        fields: &[
            REQUIRED_PASSWORD,
            UDP,
            SNI,
            INSECURE,
            ALPN,
            CLIENT_FINGERPRINT,
            NETWORK,
            REALITY_OPTS,
            WS_OPTS,
            GRPC_OPTS,
            refused(
                &["ss-opts"],
                doc("Trojan 内嵌 Shadowsocks 加密。", "Trojan embedded Shadowsocks encryption."),
            ),
            SMUX,
            WS_HEADERS_LEGACY,
            FINGERPRINT,
            CERTIFICATE,
            PRIVATE_KEY,
            ECH,
        ],
    },
    ProxyType {
        names: &["vless"],
        editable: true,
        has_endpoint: true,
        fields: &[
            required(&["uuid"], FREE, doc("认证使用的 UUID。", "The UUID to authenticate with.")),
            TLS,
            UDP,
            field(
                &["flow"],
                Shape::Scalar(Values::OneOf(&[
                    "xtls-rprx-vision",
                    "xtls-rprx-vision-udp443",
                ])),
                doc(
                    "流控，仅支持 xtls-rprx-vision（须搭配 tcp 与 TLS/REALITY）。",
                    "Flow control; only xtls-rprx-vision is supported (requires tcp with TLS or REALITY).",
                ),
            ),
            SNI,
            INSECURE,
            ALPN,
            CLIENT_FINGERPRINT,
            NETWORK,
            REALITY_OPTS,
            WS_OPTS,
            GRPC_OPTS,
            field(
                &["encryption"],
                Shape::Scalar(Values::OneOf(&["none"])),
                doc("加密方式，仅支持 none。", "Encryption; only none is supported."),
            ),
            field(
                &["packet-encoding"],
                Shape::Scalar(Values::OneOf(&["xudp"])),
                doc("UDP 封包编码，仅支持 xudp。", "UDP packet encoding; only xudp is supported."),
            ),
            flag_default_on(
                &["xudp"],
                doc("启用 XUDP（默认开启）。", "Enables XUDP (on by default)."),
            ),
            refused(
                &["packet-addr"],
                doc("旧版 packetaddr UDP 编码，请改用 XUDP。", "Legacy packetaddr UDP encoding; use XUDP instead."),
            ),
            SMUX,
            WS_HEADERS_LEGACY,
            FINGERPRINT,
            CERTIFICATE,
            PRIVATE_KEY,
            ECH,
        ],
    },
    ProxyType {
        names: &["hysteria2", "hy2"],
        editable: true,
        has_endpoint: true,
        fields: &[
            required(
                &["password", "auth", "auth-str"],
                FREE,
                doc("认证的密码。", "The password to authenticate with."),
            ),
            SNI,
            INSECURE,
            ALPN,
            field(
                &["up"],
                FREE,
                doc(
                    "上传带宽，如 `20 Mbps`；写了它与 down 就按带宽发送，否则用 BBR。",
                    "The upload bandwidth, such as `20 Mbps`; with it and `down` set, sending follows the bandwidth instead of BBR.",
                ),
            ),
            field(
                &["down"],
                FREE,
                doc(
                    "下载带宽，如 `100 Mbps`。",
                    "The download bandwidth, such as `100 Mbps`.",
                ),
            ),
            flag_default_on(
                &["fast-open", "fast_open"],
                doc(
                    "不等服务器应答就发送数据，默认开启。",
                    "Sends data without waiting for the server's reply; on by default.",
                ),
            ),
            field(
                &["obfs"],
                Shape::Scalar(Values::OneOf(&["salamander", "none"])),
                doc(
                    "QUIC 混淆方式，支持 salamander。",
                    "QUIC obfuscation; supports salamander.",
                ),
            ),
            field(
                &["obfs-password", "obfs_password"],
                FREE,
                doc(
                    "Salamander 混淆密码（至少 4 字节）。",
                    "The Salamander obfuscation password (at least 4 bytes).",
                ),
            ),
            FINGERPRINT,
            CERTIFICATE,
            PRIVATE_KEY,
            ECH,
        ],
    },
    ProxyType {
        names: &["anytls"],
        editable: true,
        has_endpoint: true,
        fields: &[
            REQUIRED_PASSWORD,
            UDP,
            SNI,
            INSECURE,
            ALPN,
            CLIENT_FINGERPRINT,
            field(
                &[
                    "idle-session-check-interval",
                    "idle_session_check_interval",
                ],
                NUMBER,
                doc(
                    "空闲会话检查间隔（秒），默认 30。",
                    "Seconds between idle session checks; defaults to 30.",
                ),
            ),
            field(
                &["idle-session-timeout", "idle_session_timeout"],
                NUMBER,
                doc(
                    "空闲会话超时时间（秒），默认 30。",
                    "Seconds before an idle session expires; defaults to 30.",
                ),
            ),
            field(
                &["min-idle-session", "min_idle_session"],
                NUMBER,
                doc(
                    "池中保留的最少空闲会话数，默认 0。",
                    "Minimum idle sessions kept in the pool; defaults to 0.",
                ),
            ),
            field(
                &["disable-reuse", "disable_reuse"],
                BOOL,
                doc(
                    "禁用 TLS 会话池复用，每次连接新建 TLS 会话。",
                    "Disables TLS session pooling, dialing a fresh TLS session per stream.",
                ),
            ),
            field(
                &["client-metadata", "client_metadata"],
                FREE,
                doc(
                    "握手设置帧发送的 client 标识；未写时默认发送 egrio/<版本>，设为空字符串则不发送。",
                    "The `client` string sent in handshake settings; defaults to `egrio/<version>`, or omitted when set to `\"\"`.",
                ),
            ),
            field(
                &["padding-scheme", "padding_scheme"],
                Shape::Any,
                doc(
                    "自定义填充与分片方案（多行文本或字符串列表）；未写时采用默认方案并接受服务端下发更新。",
                    "Custom packet padding and splitting rules (multiline string or list of lines); defaults to the standard scheme and accepts server updates when omitted.",
                ),
            ),
            SMUX,
            refused(
                &["reality-opts"],
                doc("AnyTLS 不支持 REALITY 传输。", "AnyTLS does not support REALITY."),
            ),
            refused(
                &["shadow-tls-opts"],
                doc("ShadowTLS 外层封装。", "ShadowTLS outer wrapper."),
            ),
            refused(
                &["restls-opts"],
                doc("Restls 外层封装。", "Restls outer wrapper."),
            ),
            refused(
                &["jls-opts"],
                doc("JLS 外层封装。", "JLS outer wrapper."),
            ),
            FINGERPRINT,
            CERTIFICATE,
            PRIVATE_KEY,
            ECH,
        ],
    },
    ProxyType {
        names: &["wireguard", "wg"],
        editable: true,
        has_endpoint: true,
        fields: &[
            field(
                &["ip"],
                FREE,
                doc(
                    "隧道内客户端 IPv4 地址（如 `172.16.0.2`），须至少填写 ip 或 ipv6 之一。",
                    "The client's IPv4 address inside the tunnel, such as `172.16.0.2`; at least one of `ip` or `ipv6` is required.",
                ),
            ),
            field(
                &["ipv6"],
                FREE,
                doc(
                    "隧道内客户端 IPv6 地址，须至少填写 ip 或 ipv6 之一。",
                    "The client's IPv6 address inside the tunnel; at least one of `ip` or `ipv6` is required.",
                ),
            ),
            required(
                &["private-key", "private_key"],
                FREE,
                doc(
                    "客户端 X25519 私钥（Base64）。",
                    "The client's Base64-encoded X25519 private key.",
                ),
            ),
            required(
                &["public-key", "public_key", "peer-public-key", "peer_public_key"],
                FREE,
                doc(
                    "服务端 X25519 公钥（Base64）。",
                    "The server's Base64-encoded X25519 public key.",
                ),
            ),
            field(
                &["pre-shared-key", "preshared-key", "pre_shared_key", "preshared_key"],
                FREE,
                doc(
                    "可选的 32 字节预共享密钥（Base64）。",
                    "Optional Base64-encoded 32-byte pre-shared key.",
                ),
            ),
            field(
                &["reserved"],
                Shape::Any,
                doc(
                    "可选的 3 字节头部保留字段（如 `[0, 0, 0]` 或 Base64，用于 Cloudflare WARP）。",
                    "Optional 3-byte reserved header field, such as `[0, 0, 0]` or Base64, used by Cloudflare WARP.",
                ),
            ),
            field(
                &["mtu"],
                NUMBER,
                doc(
                    "隧道 MTU，默认 1408。",
                    "The tunnel MTU; defaults to 1408.",
                ),
            ),
            field(
                &["persistent-keepalive", "keepalive", "persistent_keepalive"],
                NUMBER,
                doc(
                    "保活间隔（秒）；0 或不填表示关闭定时保活。",
                    "Persistent keepalive interval in seconds; 0 or omitted disables periodic keepalive.",
                ),
            ),
            field(
                &["dns"],
                LIST,
                doc(
                    "经隧道解析目标域名的 DNS 服务器列表。",
                    "DNS servers queried through the tunnel for destination hostnames.",
                ),
            ),
            field(
                &["remote-dns-resolve", "remote_dns_resolve"],
                BOOL,
                doc(
                    "经隧道解析目标域名；配置了 dns 时默认开启。",
                    "Resolves destination hostnames through the tunnel; on by default when `dns` is set.",
                ),
            ),
            field(
                &["allowed-ips"],
                LIST,
                doc(
                    "兼容保留字段；路由由规则列表决定。",
                    "Accepted for compatibility; routing is governed by rules.",
                ),
            ),
            flag_default_on(
                &["udp"],
                doc(
                    "允许 UDP 经过这个节点，默认允许。",
                    "Lets UDP through this node; allowed by default.",
                ),
            ),
            refused(
                &["peers"],
                doc(
                    "WireGuard 多对端列表。",
                    "WireGuard multi-peer list.",
                ),
            ),
            refused(
                &["amnezia-wg-option", "amnezia_wg_option"],
                doc(
                    "AmneziaWG 混淆选项。",
                    "AmneziaWG obfuscation options.",
                ),
            ),
        ],
    },
    ProxyType {
        names: &["http"],
        editable: true,
        has_endpoint: true,
        fields: &[
            USERNAME,
            PASSWORD,
            TLS,
            SNI,
            INSECURE,
            ALPN,
            FINGERPRINT,
            CERTIFICATE,
            PRIVATE_KEY,
            ECH,
        ],
    },
    ProxyType {
        names: &["socks5"],
        editable: true,
        has_endpoint: true,
        fields: &[
            USERNAME,
            PASSWORD,
            UDP,
            TLS,
            SNI,
            INSECURE,
            ALPN,
            FINGERPRINT,
            CERTIFICATE,
            PRIVATE_KEY,
            ECH,
        ],
    },
    ProxyType {
        names: &["openvpn"],
        editable: true,
        has_endpoint: false,
        fields: &[
            required(
                &["config"],
                FREE,
                doc(
                    ".ovpn 文件的绝对路径，或以 `~/` 开头的路径；服务器取自这个文件。",
                    "The .ovpn file's absolute path, or one starting with `~/`; the server comes from this file.",
                ),
            ),
            USERNAME,
            PASSWORD,
            flag_default_on(
                &["udp"],
                doc(
                    "允许 UDP 经过这个节点，默认允许。",
                    "Lets UDP through this node; allowed by default.",
                ),
            ),
        ],
    },
    ProxyType {
        names: &["direct"],
        editable: false,
        has_endpoint: false,
        fields: &[],
    },
];

const TLS: Field = field(
    &["tls"],
    BOOL,
    doc(
        "用 TLS 连接代理服务器。",
        "Connects to the proxy server over TLS.",
    ),
);

/// A rule type as `rules` writes it, and what its payload is.
pub const RULE_KINDS: &[(&str, Doc)] = &[
    ("DOMAIN", doc("域名完全相同。", "The name is exactly this.")),
    (
        "DOMAIN-SUFFIX",
        doc(
            "域名是它或它的子域名。",
            "The name is this or a subdomain of it.",
        ),
    ),
    (
        "DOMAIN-KEYWORD",
        doc("域名包含这个词。", "The name contains this."),
    ),
    (
        "DOMAIN-REGEX",
        doc(
            "域名匹配这个正则表达式。",
            "The name matches this regular expression.",
        ),
    ),
    (
        "GEOSITE",
        doc(
            "域名属于 GeoSite 的这个分类。",
            "The name is in this GeoSite category.",
        ),
    ),
    (
        "GEOIP",
        doc(
            "目标地址属于这个国家或地区。",
            "The destination address is in this country or region.",
        ),
    ),
    (
        "IP-CIDR",
        doc(
            "目标地址在这个网段内。",
            "The destination address is in this prefix.",
        ),
    ),
    (
        "IP-CIDR6",
        doc(
            "目标 IPv6 地址在这个网段内。",
            "The destination IPv6 address is in this prefix.",
        ),
    ),
    (
        "SRC-IP-CIDR",
        doc(
            "来源地址在这个网段内。",
            "The source address is in this prefix.",
        ),
    ),
    (
        "SRC-PORT",
        doc("来源端口是它。", "The source port is this."),
    ),
    (
        "DST-PORT",
        doc("目标端口是它。", "The destination port is this."),
    ),
    (
        "PROCESS-NAME",
        doc(
            "发起连接的程序是这个名字，或在这个名字的 macOS 应用里。",
            "The connecting program has this name, or is in the macOS app of this name.",
        ),
    ),
    (
        "PROCESS-PATH",
        doc(
            "发起连接的程序是这个路径，或在这个文件夹里。",
            "The connecting program is at this path, or in this folder.",
        ),
    ),
    (
        "NETWORK",
        doc("连接是 tcp 或 udp。", "The connection is tcp or udp."),
    ),
    (
        "AND",
        doc(
            "括号里的条件全部满足。",
            "Every condition in the parentheses holds.",
        ),
    ),
    (
        "OR",
        doc(
            "括号里的条件满足任意一个。",
            "Any condition in the parentheses holds.",
        ),
    ),
    (
        "NOT",
        doc(
            "括号里的条件不满足。",
            "The condition in the parentheses does not hold.",
        ),
    ),
    (
        "RULE-SET",
        doc(
            "匹配 rule-providers 里这个名称的规则集。",
            "Matches the rule set of this name in rule-providers.",
        ),
    ),
    (
        "MATCH",
        doc(
            "匹配所有连接，写在最后，只带出口。",
            "Matches every connection; written last, with an outbound only.",
        ),
    ),
];

/// The outbounds every profile has.
pub const BUILT_IN_POLICIES: &[&str] = &["DIRECT", "REJECT"];

pub fn find<'a>(fields: &'a [Field], name: &str) -> Option<&'a Field> {
    fields.iter().find(|field| field.names.contains(&name))
}

/// The fields of a node of `kind`, after the common ones; `None` for a type
/// Egrio does not support.
pub fn proxy_type(kind: &str) -> Option<&'static ProxyType> {
    PROXY_TYPES.iter().find(|proxy| {
        proxy
            .names
            .iter()
            .any(|name| name.eq_ignore_ascii_case(kind))
    })
}

/// A node's field: a common one, or one of its type. A node whose type is
/// missing or unsupported has the fields of every type.
pub fn proxy_field(kind: Option<&str>, name: &str) -> Option<&'static Field> {
    if let Some(field) = find(PROXY_COMMON, name) {
        return Some(field);
    }
    match kind.and_then(proxy_type) {
        Some(proxy) => find(proxy.fields, name),
        None => PROXY_TYPES
            .iter()
            .filter_map(|proxy| find(proxy.fields, name))
            .find(|field| !field.refused)
            .or_else(|| {
                PROXY_TYPES
                    .iter()
                    .find_map(|proxy| find(proxy.fields, name))
            }),
    }
}

/// Canonical names of the proxy protocols editable in the node dialog.
pub fn editable_proxy_kinds() -> impl Iterator<Item = &'static str> {
    PROXY_TYPES
        .iter()
        .filter(|proxy| proxy.editable)
        .map(|proxy| proxy.names[0])
}

/// Canonical Clash `type` spelling for a supported proxy protocol or alias.
pub fn canonical_proxy_kind(kind: &str) -> Option<&'static str> {
    proxy_type(kind).map(|proxy| proxy.names[0])
}

/// Whether a proxy of `kind` reads `name` (excluding refused options and
/// `server`/`port` on endpointless protocols).
pub fn proxy_reads(kind: &str, name: &str) -> bool {
    if matches!(name, "server" | "port")
        && proxy_type(kind).is_some_and(|proxy| !proxy.has_endpoint)
    {
        return false;
    }
    proxy_field(Some(kind), name).is_some_and(|field| !field.refused)
}

/// Allowed `OneOf` choices declared for a proxy field.
pub fn proxy_choices(kind: Option<&str>, name: &str) -> &'static [&'static str] {
    match proxy_field(kind, name).map(|field| field.shape) {
        Some(Shape::Scalar(Values::OneOf(choices))) => choices,
        _ => &[],
    }
}

pub fn rule_kind(name: &str) -> Option<&'static (&'static str, Doc)> {
    RULE_KINDS
        .iter()
        .find(|(kind, _)| kind.eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rule_types_are_the_core_s() {
        for (kind, _) in RULE_KINDS {
            assert_ne!(
                egrio_core::RuleKind::from_clash_text(kind),
                egrio_core::RuleKind::Unknown,
                "{kind}"
            );
        }
        assert_eq!(
            egrio_core::RuleKind::from_clash_text("IP-ASN"),
            egrio_core::RuleKind::Unknown
        );
    }

    #[test]
    fn a_node_s_fields_follow_its_type() {
        assert!(proxy_field(Some("ss"), "cipher").is_some());
        assert!(proxy_field(Some("SS"), "method").is_some());
        assert!(proxy_field(Some("ss"), "sni").is_none());
        assert!(proxy_field(Some("trojan"), "sni").is_some());
        assert!(proxy_field(Some("trojan"), "reality-opts").is_some_and(|field| !field.refused));
        assert!(proxy_field(Some("trojan"), "ws-opts").is_some());
        assert!(proxy_field(Some("trojan"), "grpc-opts").is_some());
        assert!(proxy_field(Some("trojan"), "ss-opts").is_some_and(|field| field.refused));
        assert!(proxy_field(Some("vless"), "uuid").is_some());
        assert!(proxy_field(Some("vless"), "flow").is_some());
        assert!(proxy_field(Some("vless"), "reality-opts").is_some());
        assert!(proxy_field(Some("vless"), "packet-addr").is_some_and(|field| field.refused));
        assert!(proxy_field(Some("hy2"), "obfs").is_some_and(|field| !field.refused));
        assert!(proxy_field(Some("anytls"), "padding-scheme").is_some_and(|field| !field.refused));
        assert!(proxy_field(Some("anytls"), "min-idle-session").is_some_and(|field| !field.refused));
        assert!(proxy_field(Some("anytls"), "reality-opts").is_some_and(|field| field.refused));
        assert!(proxy_field(Some("anytls"), "shadow-tls-opts").is_some_and(|field| field.refused));
        assert!(proxy_field(Some("wireguard"), "private-key").is_some_and(|field| !field.refused));
        assert!(proxy_field(Some("wg"), "public-key").is_some_and(|field| !field.refused));
        assert!(proxy_field(Some("wireguard"), "peers").is_some_and(|field| field.refused));
        assert!(
            proxy_field(Some("wireguard"), "amnezia-wg-option").is_some_and(|field| field.refused)
        );
        assert!(proxy_field(Some("trojan"), "private-key").is_some_and(|field| field.refused));
        assert!(proxy_field(None, "private-key").is_some_and(|field| !field.refused));
        assert!(proxy_field(Some("vmess"), "cipher").is_some());
        assert!(proxy_field(None, "up").is_some());
        assert!(proxy_field(Some("direct"), "name").is_some());
        assert!(proxy_field(Some("direct"), "password").is_none());
        assert_eq!(
            editable_proxy_kinds().collect::<Vec<_>>(),
            [
                "ss",
                "trojan",
                "vless",
                "hysteria2",
                "anytls",
                "wireguard",
                "http",
                "socks5",
                "openvpn"
            ]
        );
        assert_eq!(canonical_proxy_kind("shadowsocks"), Some("ss"));
        assert_eq!(canonical_proxy_kind("hy2"), Some("hysteria2"));
        assert_eq!(canonical_proxy_kind("wg"), Some("wireguard"));
        assert!(proxy_reads("hysteria2", "fast-open"));
        assert!(proxy_reads("wireguard", "private-key"));
        assert!(!proxy_reads("openvpn", "server"));
        assert!(!proxy_reads("ss", "plugin"));
    }

    #[test]
    fn every_field_is_documented_in_both_languages() {
        fn check(fields: &[Field]) {
            for field in fields {
                assert!(!field.doc.zh.is_empty() && !field.doc.en.is_empty());
                match field.shape {
                    Shape::Map(fields) => check(fields),
                    Shape::List(Shape::Map(fields)) | Shape::Keyed(Shape::Map(fields)) => {
                        check(fields)
                    }
                    _ => {}
                }
            }
        }
        let Shape::Map(root) = ROOT else {
            unreachable!()
        };
        check(root);
        check(PROXY_COMMON);
        for proxy in PROXY_TYPES {
            check(proxy.fields);
        }
    }
}
