<div align="center">

# Egrio

![macOS](https://img.shields.io/badge/macOS-Apple%20Silicon%20%7C%20Intel-000000?logo=apple&logoColor=white)
![Windows](https://img.shields.io/badge/Windows-x64-0078D4?logo=data:image/svg%2Bxml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0id2hpdGUiPjxwYXRoIGQ9Ik0wIDBoMTEuNHYxMS40SDB6TTEyLjYgMEgyNHYxMS40SDEyLjZ6TTAgMTIuNmgxMS40VjI0SDB6TTEyLjYgMTIuNkgyNFYyNEgxMi42eiIvPjwvc3ZnPg==)
![Linux](https://img.shields.io/badge/Linux-x64%20%7C%20ARM64-FCC624?logo=linux&logoColor=white)
![Native UI](https://img.shields.io/badge/UI-AppKit%20%7C%20WinUI%203%20%7C%20GTK%204-0A7EA4)
[![License](https://img.shields.io/badge/License-GPL--3.0-75B81D)](../LICENSE)

[English](../README.md) · **简体中文**

</div>

Egrio 是使用 Rust 编写的跨平台原生桌面网络代理客户端与可复用协议核心，直接基于各操作系统原生界面库（macOS **AppKit**、Windows **WinUI 3**、Linux **GTK 4 / libadwaita**）构建，支持独立或同时开启 **系统代理** 与 IP 层 **TUN** 模式。

![Egrio 桌面界面](../design/screenshots/activity-zh.png)

| 策略 | 新增节点 |
| :---: | :---: |
| ![策略](../design/screenshots/policies-zh.png) | ![新增节点](../design/screenshots/add-node-zh.png) |
| **连接** | **规则** |
| ![连接](../design/screenshots/connections-zh.png) | ![规则](../design/screenshots/rules-zh.png) |

---

## 🖥️ 平台支持

可在 [GitHub Releases](https://github.com/xinvexo/egrio/releases) 下载各平台预编译安装包：

| 平台 | 状态 | 架构与安装包 |
| --- | --- | --- |
| macOS（13+） | ✅ 支持 | Apple 芯片（`aarch64.dmg`）、Intel（`x64.dmg`） |
| Windows（10/11） | ✅ 支持 | x64（`x64-setup.exe`） |
| Linux（Ubuntu 24.04+） | ✅ 支持 | x64（`amd64.deb`）、ARM64（`arm64.deb`） |

> Egrio 仍在持续开发中，升级前请备份重要的配置文件。

### macOS 提示「已损坏，无法打开」

公开构建版本采用 ad-hoc 签名（未经过 Apple 公证），首次打开可能被 macOS 的 Gatekeeper 隔离标记拦下。将 `Egrio.app` 拖入 `/Applications` 后，在终端执行以下命令再打开即可：

```sh
sudo xattr -r -d com.apple.quarantine /Applications/Egrio.app
```

---

## ✨ 核心特性

- **纯原生桌面界面**：基于统一声明式界面层（`egrio-ui`）直接映射到各系统原生控件（`AppKit`、`WinUI 3`、`GTK 4` / `libadwaita`），不内嵌 WebView 或浏览器运行时，低内存占用、无后台渲染开销。
- **双捕获层独立控制**：支持单独或同时开启系统代理与 IP 层 TUN（`utun`、`Wintun`、`/dev/net/tun`），内置异常退出后的系统网络状态恢复、Fake-IP / Redir-Host DNS、局域网与共享热点流量接管，以及连接级进程归因。
- **Clash YAML 配置兼容**：支持从本地文件或订阅链接导入 Clash YAML 配置，内置 `rule-providers` 规则集自动更新、GeoIP / GeoSite（`v2ray-rules-dat`）、YAML 编辑器、路由测试、节点测速与实时连接面板。
- **可复用组件与无头服务端**：核心数据面、运行时与服务端 crate（`egrio-core`、`egrio-runtime`、`egrio-sdk`、`egrio-daemon`）不依赖任何图形界面库，可独立嵌入或编译为无头服务进程。

## ⚡ 性能与资源开销

| TCP 吞吐场景 | 下行 | 上行 |
| --- | ---: | ---: |
| SOCKS5 本地转发 | **5,041 MiB/s** (42.3 Gbps) | **4,944 MiB/s** (41.5 Gbps) |
| HTTP CONNECT 本地转发 | **5,034 MiB/s** (42.2 Gbps) | **3,476 MiB/s** (29.2 Gbps) |
| 用户态 TUN（4 队列，8 并发流） | **4,038 MiB/s** (33.9 Gbps) | **3,369 MiB/s** (28.3 Gbps) |
| 用户态 TUN（单队列，8 并发流） | **2,549 MiB/s** (21.4 Gbps) | **1,715 MiB/s** (14.4 Gbps) |
| 内核 `utun`（明文单流） | **1,779 MiB/s** (14.9 Gbps) | **1,030 MiB/s** (8.6 Gbps) |
| 内核 `utun`（`SS-2022` / `VLESS+TLS` 单流） | **1,192** / **853 MiB/s** | — |

| 延迟、包率与内存指标 | 实测数据 |
| --- | ---: |
| 短连接并发突发（64 × 64） | **54,922 req/s** |
| SOCKS5 握手 / 首包延迟（p50） | **127 µs** / **168 µs** |
| 用户态 TUN UDP 收包 / 应答 | **231,345** / **140,316 pkt/s** |
| 内核 `utun` UDP（明文 / `SS-2022`） | **66,128** / **63,621 pkt/s** |
| 空闲 Core 内存（系统私有 / 活跃堆） | **2.1 MiB** / **0.1 MiB** |
| 单连接空闲堆（`DIRECT` / `TUN` TCP） | **5.4 KiB** / **10.9 KiB** |
| 加密长连接空闲堆（`SS-2022` / `VLESS-REALITY` 双端合计） | **10.0 KiB** / **10.5 KiB** |
| 300 节点 + 12,002 条规则编译耗时 / 堆占用 | **22.6 ms** / **0.74 MiB** |
| 单连接规则匹配 + 策略组解析 | **0.6 – 3.1 µs** |

> 测试环境：Apple Silicon（`arm64`），`--release`（`lto = "fat"`）。回环与内存环剥离公网 RTT 波动，`utun` 含完整内核隧道系统调用。

<details>
<summary>本地复现命令</summary>

```sh
cargo run --release -p egrio-core --example e2e_throughput
cargo run --release -p egrio-core --example e2e_packet_throughput
EGRIO_PKT_QUEUES=4 cargo run --release -p egrio-core --example e2e_packet_throughput
cargo run --release -p egrio-core --example e2e_udp_throughput
cargo run --release -p egrio-core --features bench-internals,server --example idle_flow_memory
EGRIO_DATA_DIR=$(mktemp -d) cargo run --release -p egrio-desktop --features bench-internals --example subscription_scale
```

</details>

## 🔌 支持的协议

- **客户端出站**
  - HTTP / HTTPS 代理
  - SOCKS5（TCP、TLS 与 `UDP ASSOCIATE`）
  - Shadowsocks（AEAD 与 AEAD 2022）
  - Trojan（支持 TCP、WebSocket、gRPC 传输上的 TLS 与 REALITY）
  - VLESS（支持明文、TLS、REALITY，`xtls-rprx-vision` 与 XUDP，承载于 TCP、WebSocket、gRPC）
  - Hysteria2（QUIC、Salamander 混淆与 Brutal / BBR 带宽协商）
  - AnyTLS（TLS 会话池复用、可配置 `padding-scheme` 及服务端动态下发更新、UDP-over-TCP v2）
  - OpenVPN 2.6（`tls-crypt` 与 UDP / TCP 上的 AEAD 数据通道）
  - WireGuard（客户端出站；`Noise_IKpsk2`、预共享密钥、Cookie 应答与 WARP `reserved` 头字段）
  - 支持通过 `dialer-proxy` 进行链式代理，以及 `select`、`url-test`、`fallback`、`load-balance` 策略组
- **入站与无头服务端**
  - 本地 HTTP / SOCKS5 混合监听端口与 IP 层 TUN 报文引擎
  - 无头服务端（`egrio-server`）：支持单进程多入站 HTTP / HTTPS、SOCKS5（含 TLS 与 `UDP ASSOCIATE`）、Shadowsocks（AEAD 与 AEAD 2022）、Trojan（TCP / WebSocket / gRPC 上的 TLS 与 REALITY）、VLESS（明文 / TLS / REALITY、`xtls-rprx-vision` 与 XUDP，承载于 TCP / WebSocket / gRPC）、Hysteria2（QUIC、Salamander 混淆与带宽协商 / 限速）与 AnyTLS（TLS 与 REALITY、可配置 `padding-scheme` 动态下发与 UDP-over-TCP v1/v2）

## 🛠️ 从源码构建

安装 **Rust 1.95+**（`stable`）及对应平台依赖：

- **macOS**：Xcode Command Line Tools
- **Windows**：Visual Studio C++ 生成工具（MSVC）与 Windows App Runtime 2.x；首次构建前执行一次 `cargo xtask windows-deps`
- **Linux**：GTK 4 与 libadwaita 开发包（Ubuntu 下安装 `libgtk-4-dev` 与 `libadwaita-1-dev`）

```sh
# 构建桌面客户端
cargo build --release -p egrio

# 构建当前系统的桌面安装包
cargo xtask package

# 构建无头服务端（不链接任何 GUI 或系统捕获依赖）
cargo build --release -p egrio-daemon --no-default-features --features server --bin egrio-server
```

在已安装正式版 Egrio 的机器上运行开发版时，请将环境变量 `EGRIO_DATA_DIR` 指向空目录并保持系统代理/TUN 关闭，避免与已安装实例共用配置或状态。

## 📦 仓库结构

| 路径 | 职责 |
| --- | --- |
| `crates/egrio-core` | 代理协议、规则引擎、DNS（Fake-IP / Redir-Host）与用户态 TUN 报文数据面 |
| `crates/egrio-runtime` | 捕获层、Core 与健康恢复状态机 |
| `crates/egrio-sdk` | 可嵌入的运行时装配与检查点恢复 SDK |
| `crates/egrio-platform*` | 各操作系统适配器（`macos`、`windows`、`linux`）：TUN、系统代理、物理出口绑定与进程归因 |
| `crates/egrio-service` | 负责开启 TUN 与配置路由/DNS 的特权服务 |
| `crates/egrio-daemon` | 无头守护进程与独立服务端（`egrio-server`、`egrio-node`） |
| `desktop/egrio-desktop` | 桌面产品后端：配置仓库、规则集/GeoData 拉取与连接遥测历史 |
| `desktop/egrio-ui` | 与原生控件库解耦的声明式 UI 组件、树比对与窗口状态 |
| `desktop/egrio` | 原生桌面客户端宿主（`AppKit`、`WinUI 3`、`GTK 4` / `libadwaita`） |

## ⚠️ 合规使用与免责声明

- **仅限协议研究与合规测试**：本项目仅为网络传输协议实现、数据包处理与跨平台原生客户端工程研究项目，仅限在自有设备及获得明确合法授权的网络环境中用于协议研究、企业/实验室内网互联、开发调试与合规测试。
- **不提供任何节点与接入服务**：本仓库仅包含开源软件源码及通用工具构建产物，**不内置、不提供、不出售、亦不推荐任何代理服务器、订阅链接或网络中转服务**，不存在任何付费版本、赞赏收款或商业推广合作。
- **合法合规与免责**：请使用者严格遵守所在国家或地区的法律法规及目标网络服务条款，请勿将本软件用于未经授权访问计算机信息系统、网络攻击、欺诈或违反服务条款与法律法规的场景。因不当使用本软件产生的一切风险与法律责任均由使用者自行承担，项目作者与贡献者概不负责。

## 📄 开源协议与社区

- **开源协议**：本项目基于 [GNU General Public License v3.0](../LICENSE)（`GPL-3.0-only`）开源。Windows 安装包内附官方 Wintun DLL，遵循其 [Prebuilt Binaries License](https://git.zx2c4.com/wintun/tree/prebuilt-binaries-license.txt)（`Wintun-LICENSE.txt`）。
- **交流社区**：[LINUX DO](https://linux.do)
