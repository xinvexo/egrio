<div align="center">

# Egrio

![macOS](https://img.shields.io/badge/macOS-Apple%20Silicon%20%7C%20Intel-000000?logo=apple&logoColor=white)
![Windows](https://img.shields.io/badge/Windows-x64-0078D4?logo=data:image/svg%2Bxml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0id2hpdGUiPjxwYXRoIGQ9Ik0wIDBoMTEuNHYxMS40SDB6TTEyLjYgMEgyNHYxMS40SDEyLjZ6TTAgMTIuNmgxMS40VjI0SDB6TTEyLjYgMTIuNkgyNFYyNEgxMi42eiIvPjwvc3ZnPg==)
![Linux](https://img.shields.io/badge/Linux-x64%20%7C%20ARM64-FCC624?logo=linux&logoColor=white)
![Native UI](https://img.shields.io/badge/UI-AppKit%20%7C%20WinUI%203%20%7C%20GTK%204-0A7EA4)
[![License](https://img.shields.io/badge/License-GPL--3.0-75B81D)](LICENSE)

**English** · [简体中文](docs/README.zh-CN.md)

</div>

Egrio is a native desktop proxy client and reusable network proxy engine written in Rust for **macOS** (AppKit), **Windows** (WinUI 3), and **Linux** (GTK 4 / libadwaita), with independent **System Proxy** and IP-layer **TUN** capture.

![Egrio Desktop UI](design/screenshots/activity-en.png)

| Policies | Add Node |
| :---: | :---: |
| ![Policies](design/screenshots/policies-en.png) | ![Add Node](design/screenshots/add-node-en.png) |
| **Connections** | **Rules** |
| ![Connections](design/screenshots/connections-en.png) | ![Rules](design/screenshots/rules-en.png) |

---

## 🖥️ Platform Support

Prebuilt installers are published on [GitHub Releases](https://github.com/xinvexo/egrio/releases):

| Platform | Status | Architecture & Package |
| --- | --- | --- |
| macOS (13+) | ✅ Supported | Apple Silicon (`aarch64.dmg`), Intel (`x64.dmg`) |
| Windows (10/11) | ✅ Supported | x64 (`x64-setup.exe`) |
| Linux (Ubuntu 24.04+) | ✅ Supported | x64 (`amd64.deb`), ARM64 (`arm64.deb`) |

> Egrio is under active development. Please back up important configuration profiles before upgrading.

### macOS `"Egrio" is damaged and can't be opened`

Public macOS releases are ad-hoc signed without Apple notarization and may be blocked by Gatekeeper's quarantine attribute. After dragging `Egrio.app` to `/Applications`, run the following command in Terminal once before opening it:

```sh
sudo xattr -r -d com.apple.quarantine /Applications/Egrio.app
```

---

## ✨ Highlights

- **Native Desktop UI**: Built directly on platform toolkits (`AppKit`, `WinUI 3`, `GTK 4` / `libadwaita`) over a shared declarative UI layer (`egrio-ui`) — no embedded WebView or browser runtime.
- **Independent Capture Layers**: Enable System Proxy, IP-layer TUN (`utun`, `Wintun`, `/dev/net/tun`), or both simultaneously, with crash-safe OS network recovery, Fake-IP / Redir-Host DNS, LAN/hotspot traffic handling, and per-connection process attribution.
- **Clash YAML Profiles**: Import Clash YAML configurations from local files or URLs, with `rule-providers` updates, GeoIP / GeoSite (`v2ray-rules-dat`), built-in YAML editor, route tester, latency probing, and live connection inspector.
- **Reusable Crates & Headless Server**: Core networking, runtime lifecycle, and server components (`egrio-core`, `egrio-runtime`, `egrio-sdk`, `egrio-daemon`) carry zero GUI dependencies and can be embedded or deployed standalone.

## ⚡ Performance & Footprint

| TCP Throughput | Download | Upload |
| --- | ---: | ---: |
| SOCKS5 local relay | **5,041 MiB/s** (42.3 Gbps) | **4,944 MiB/s** (41.5 Gbps) |
| HTTP CONNECT local relay | **5,034 MiB/s** (42.2 Gbps) | **3,476 MiB/s** (29.2 Gbps) |
| Userspace TUN (4 queues, 8 flows) | **4,038 MiB/s** (33.9 Gbps) | **3,369 MiB/s** (28.3 Gbps) |
| Userspace TUN (1 queue, 8 flows) | **2,549 MiB/s** (21.4 Gbps) | **1,715 MiB/s** (14.4 Gbps) |
| Kernel `utun` (plain, 1 flow) | **1,779 MiB/s** (14.9 Gbps) | **1,030 MiB/s** (8.6 Gbps) |
| Kernel `utun` (`SS-2022` / `VLESS+TLS`, 1 flow) | **1,192** / **853 MiB/s** | — |

| Latency, Packet Rate & Memory | Result |
| --- | ---: |
| Concurrent short-lived bursts (64 × 64) | **54,922 req/s** |
| SOCKS5 handshake / first-byte latency (p50) | **127 µs** / **168 µs** |
| Userspace TUN UDP ingest / reply | **231,345** / **140,316 pkt/s** |
| Kernel `utun` UDP (plain / `SS-2022`) | **66,128** / **63,621 pkt/s** |
| Idle Core memory (OS private / live heap) | **2.1 MiB** / **0.1 MiB** |
| Idle flow heap (`DIRECT` / `TUN` TCP) | **5.4 KiB** / **10.9 KiB** |
| Idle encrypted flow heap (`SS-2022` / `VLESS-REALITY`, both ends) | **10.0 KiB** / **10.5 KiB** |
| 300 nodes + 12,002 rules compile time / heap | **22.6 ms** / **0.74 MiB** |
| Per-connection route + group resolution | **0.6 – 3.1 µs** |

> Apple Silicon (`arm64`), `--release` (`lto = "fat"`). Loopback / in-memory rings isolate engine overhead from WAN RTT; `utun` includes kernel tunnel syscalls.

<details>
<summary>Reproduce benchmarks locally</summary>

```sh
cargo run --release -p egrio-core --example e2e_throughput
cargo run --release -p egrio-core --example e2e_packet_throughput
EGRIO_PKT_QUEUES=4 cargo run --release -p egrio-core --example e2e_packet_throughput
cargo run --release -p egrio-core --example e2e_udp_throughput
cargo run --release -p egrio-core --features bench-internals,server --example idle_flow_memory
EGRIO_DATA_DIR=$(mktemp -d) cargo run --release -p egrio-desktop --features bench-internals --example subscription_scale
```

</details>

## 🔌 Supported Protocols

- **Outbounds (Client)**
  - HTTP / HTTPS proxy
  - SOCKS5 (TCP, TLS, and `UDP ASSOCIATE`)
  - Shadowsocks (AEAD and AEAD 2022)
  - Trojan (TLS and REALITY over TCP, WebSocket, and gRPC)
  - VLESS (plain, TLS, and REALITY; `xtls-rprx-vision`, XUDP; over TCP, WebSocket, and gRPC)
  - Hysteria2 (QUIC, Salamander obfuscation, and Brutal / BBR bandwidth negotiation)
  - AnyTLS (TLS session pooling, configurable `padding-scheme` with dynamic server updates, and UDP-over-TCP v2)
  - OpenVPN 2.6 (`tls-crypt` and AEAD data channel over UDP and TCP)
  - WireGuard (client; `Noise_IKpsk2`, pre-shared key, cookie reply, and WARP `reserved` header)
  - Outbound chaining via `dialer-proxy`, plus `select`, `url-test`, `fallback`, and `load-balance` policy groups
- **Inbounds & Headless Server**
  - Mixed HTTP / SOCKS5 local listener and IP-layer TUN packet engine
  - Headless server (`egrio-server`): multi-inbound HTTP / HTTPS, SOCKS5 (with TLS and `UDP ASSOCIATE`), Shadowsocks (AEAD and AEAD 2022), Trojan (TLS and REALITY over TCP, WebSocket, and gRPC), VLESS (plain, TLS, and REALITY; `xtls-rprx-vision` and XUDP; over TCP, WebSocket, and gRPC), Hysteria2 (QUIC, Salamander obfuscation, and bandwidth negotiation / pacing), and AnyTLS (TLS and REALITY, configurable `padding-scheme` push, and UDP-over-TCP v1/v2)

## 🛠️ Building from Source

Install **Rust 1.95+** (`stable`) and the platform prerequisites:

- **macOS**: Xcode Command Line Tools
- **Windows**: Visual Studio C++ Build Tools (MSVC) and Windows App Runtime 2.x; run `cargo xtask windows-deps` once before building
- **Linux**: GTK 4 and libadwaita development packages (`libgtk-4-dev` and `libadwaita-1-dev` on Ubuntu)

```sh
# Build the desktop client
cargo build --release -p egrio

# Build the desktop installer/package for the current OS
cargo xtask package

# Build the headless server binary (no GUI or OS capture dependencies)
cargo build --release -p egrio-daemon --no-default-features --features server --bin egrio-server
```

When running a development build alongside an installed copy of Egrio, point `EGRIO_DATA_DIR` to an empty directory and leave capture turned off so it does not share state with the installed instance.

## 📦 Workspace Layout

| Path | Role |
| --- | --- |
| `crates/egrio-core` | Proxy protocols, rule engine, DNS (Fake-IP / Redir-Host), and userspace TUN packet data plane |
| `crates/egrio-runtime` | Capture, Core, and health-recovery state machine |
| `crates/egrio-sdk` | Embeddable runtime composition and checkpoint recovery SDK |
| `crates/egrio-platform*` | OS adapters (`macos`, `windows`, `linux`) for TUN, System Proxy, egress binding, and process attribution |
| `crates/egrio-service` | Privileged helper service for TUN setup and route/DNS management |
| `crates/egrio-daemon` | Headless daemon and standalone proxy server (`egrio-server`, `egrio-node`) |
| `desktop/egrio-desktop` | Desktop product backend: profile store, rule-set/GeoData fetchers, and telemetry history |
| `desktop/egrio-ui` | Toolkit-independent declarative UI components, reconciler, and window state |
| `desktop/egrio` | Native desktop application (`AppKit`, `WinUI 3`, `GTK 4` / `libadwaita`) |

## ⚠️ Disclaimer & Acceptable Use

- **Research & Authorized Testing Only**: Egrio is a general-purpose network protocol implementation and cross-platform client engineering project. Use it only on devices and networks you own or are explicitly authorized to test, for protocol research, intranet connectivity, software debugging, and compliance testing.
- **No Nodes or Services Provided**: This repository provides source code and standalone build artifacts only. It does **not** bundle, host, sell, or endorse any proxy servers, subscriptions, or network transit services.
- **Legal Compliance**: Users are solely responsible for complying with all applicable local laws, regulations, and third-party terms of service. Do not use this software for unauthorized access, fraud, network abuse, or any unlawful activity. The authors and contributors assume no liability for any misuse or damages arising from the use of this software.

## 📄 License & Community

- **License**: Licensed under the [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`). Windows packages bundle the official Wintun DLL under its [Prebuilt Binaries License](https://git.zx2c4.com/wintun/tree/prebuilt-binaries-license.txt) (`Wintun-LICENSE.txt`).
- **Community**: [LINUX DO](https://linux.do)
