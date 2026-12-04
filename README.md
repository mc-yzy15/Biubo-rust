# 🛡️ Biubo WAF

<p align="center">
  <img src="assets/biubo_waf_banner.svg" alt="Biubo WAF Banner" width="800px">
  <br>
  <img src="https://img.shields.io/badge/license-AGPL--3.0-blue.svg" alt="License">
  <img src="https://img.shields.io/badge/Rust-1.75%2B-orange.svg" alt="Rust">
  <img src="https://img.shields.io/badge/Release-v1.0.0--alpha-orange.svg" alt="Release">
  <img src="https://img.shields.io/badge/AI-LLM_Integrated-purple.svg" alt="AI">
  <img src="https://img.shields.io/badge/PRs-welcome-brightgreen.svg" alt="PRs Welcome">
  <br>
  <b>A Web Application Firewall that Thinks, Remembers, and Visualizes.</b>
</p>

---

## ⚡ What is Biubo WAF?

**Biubo WAF** is an **Intelligence-First Reverse Proxy** that bridges the gap between high-speed security and modern AI intuition. It sits as a guardian in front of your applications, watching every request through a dual lens of **Regex Performance** and **LLM Awareness**.

Unlike traditional WAFs that rely solely on static rules, Biubo WAF combines:
- **Lightning-fast regex matching** for known attack patterns
- **AI-powered semantic analysis** for zero-day threats and obfuscated payloads
- **Visual session replay** to see exactly what attackers did
- **Real-time global attack map** for situational awareness

> [!TIP]
> **Zero-Zero Setup**: No SQL, No Redis, No complex Nginx configs. Just Rust and the power of AI.

---

## 🎬 See it in Action

### 1. 🧠 Intelligence You Can Trust

Biubo WAF monitors every packet. From complex obfuscated payloads to sudden anomalies, watch it neutralize threats in milliseconds before they even reach your server.

<p align="center">
  <img src="assets/GIF_01_AI_DETECTION.gif" alt="AI Detection Demo" width="90%">
  <br>
  <i>Attack detected and IP instantly isolated using high-speed signature and semantic correlation.</i>
</p>

### 2. 🎥 Visual Forensics (The "DVR" for Security)

Stop guessing. Watch exactly what the attacker did on your site with our integrated `rrweb` session playback.

<p align="center">
  <img src="assets/GIF_02_RRWEB_REPLAY.gif" alt="Visual Replay Demo" width="90%">
</p>

### 3. 🗺️ Real-time Attack Visualization
Stay ahead of the threat. Visualize every incoming attack on a live global map, providing instant situational awareness.

<p align="center">
  <img src="assets/GIF_03_ATTACK_MAP.gif" alt="Global Attack Map" width="90%">
</p>

---

## ✨ Key Features

| Feature                   | Description                                                           | Status |
| :------------------------ | :-------------------------------------------------------------------- | :----- |
| **Dual-Path Detection**   | Regex (Fast Path) + LLM (Deep Path) for maximum coverage.             | ✅     |
| **Visual Session Replay** | Integrated `rrweb` to record and playback malicious sessions.         | ✅     |
| **JS Challenge**          | Client-side Challenge-Response to stop headless bots.                 | ✅     |
| **Self-Contained DB**     | Lightning-fast Msgpack storage with write-behind flushing.            | ✅     |
| **Dynamic Dashboard**     | Modern, responsive console for real-time traffic monitoring.          | ✅     |
| **Rate Limiting**         | Per-IP rate limiting with configurable thresholds.                    | ✅     |
| **IP Black/Whitelist**    | Manual IP management with persistent storage.                         | ✅     |
| **Multi-Host Support**    | Proxy multiple backend services with different rules.                 | ✅     |
| **Global Attack Map**     | Real-time 3D globe visualization of attack sources.                   | ✅     |
| **System Monitoring**     | Live CPU, memory, and network stats.                                  | ✅     |
| **Multi-Arch Support**    | Windows (x64/ARM64), Linux (x86_64/ARM64/LoongArch, incl. static musl), macOS (Intel/Apple Silicon), Docker (amd64/arm64). | ✅     |
| **i18n Support**          | Built-in English and Chinese localization.                            | ✅     |

---

## 🛠️ Tech Stack

### Backend (Rust)

- **Web Framework**: [Axum](https://github.com/tokio-rs/axum) 0.8 + Tokio async runtime
- **HTTP Client**: [reqwest](https://github.com/seanmonstar/reqwest) with rustls-tls
- **Storage**: Custom Msgpack-based key-value store with write-behind flushing
- **Concurrency**: DashMap, parking_lot for high-performance concurrent access
- **Logging**: tracing + tracing-subscriber with JSON output

### Frontend (TypeScript)

- **Framework**: React 18 + TypeScript
- **Build Tool**: Vite 6
- **i18n**: i18next + react-i18next
- **Styling**: Custom CSS with responsive design

---

## ⚙️ Configuration

Biubo WAF uses a file-based configuration system. Configuration files are stored in the `data/` directory:

| File               | Description                              |
| :----------------- | :--------------------------------------- |
| `data/RAM.msgpack` | Real-time config, blacklists, whitelists |
| `data/logs/`       | Daily traffic logs and rrweb sessions    |

### Default Settings

- **WAF Port**: `8080` (configurable via `WAF_PORT` env var)
- **Dashboard**: Access at `http://localhost:8080/biubo-cgi`
- **Log Level**: `info` (configurable via `RUST_LOG` env var)

### Configuration File

On first run, Biubo WAF generates `config.json` in the project root to persist settings (port, proxy map, SSL, LLM, cluster, etc.). Sensitive fields (passwords, API keys, secrets) are auto-hashed with bcrypt before saving.

### Environment Variables

| Variable | Description | Default |
| :--- | :--- | :--- |
| `WAF_PORT` | WAF proxy port | `8080` |
| `WAF_DASHBOARD_PASSWORD` | Dashboard login password | auto-generated |
| `WAF_DASHBOARD_PATH` | Dashboard URL path | `/biubo-cgi` |
| `WAF_CORS_ORIGINS` | Allowed CORS origins (JSON array) | `["http://ip.zplb.org.cn:7000"]` |
| `WAF_API_KEY` | Legacy LLM API key | — |
| `WAF_LLM_MODEL` | Default LLM model | `qwen-plus` |
| `WAF_LLM_BASE_URL` | Default LLM API base URL | dashscope |
| `WAF_LLM_QUICK_MODEL` | Tier 1 quick detection model | `qwen-turbo` |
| `WAF_LLM_QUICK_API_KEY` | Tier 1 LLM API key | — |
| `WAF_LLM_DEEP_MODEL` | Tier 2 deep analysis model | `qwen-plus` |
| `WAF_LLM_DEEP_API_KEY` | Tier 2 LLM API key | — |
| `WAF_RATE_LIMIT` | Per-IP rate limit (req/s) | `15` |
| `WAF_BAN_THRESHOLD` | Rate ban threshold | `30` |
| `WAF_BAN_DURATION` | Rate ban duration (minutes) | `60` |
| `WAF_CC_URL_THRESHOLD` | CC URL diversity threshold | `50` |
| `WAF_CC_UA_THRESHOLD` | CC UA diversity threshold | `10` |
| `WAF_CC_STRIKE_LIMIT` | CC strike limit before ban | `3` |
| `WAF_GRAY_ZONE_LIMIT` | Gray-zone violation limit | `5` |
| `WAF_SESSION_TIMEOUT` | Session timeout (minutes) | `20` |
| `WAF_CACHE_TTL` | Detection cache TTL (seconds) | `3600` |
| `STORAGE_DRIVER` | Storage backend (`msgpack`/`redis`/`postgresql`) | `msgpack` |
| `STORAGE_REDIS_URL` | Redis connection URL | — |
| `STORAGE_POSTGRES_URL` | PostgreSQL connection URL | — |
| `SSL_ENABLED` | Enable auto-TLS | `false` |
| `SSL_DOMAINS` | TLS domains (comma-separated) | — |
| `SSL_ACME_EMAIL` | ACME registration email | — |
| `SSL_PORT` | HTTPS listen port | `443` |
| `WAF_LOG_AUTO_DELETE` | Auto-delete old logs | `false` |
| `WAF_LOG_RETENTION_DAYS` | Log retention days | `30` |
| `WAF_TRUST_HEADERS` | Trust IP headers from proxies | `true` || `WAF_TRUST_PRIVATE_BACKENDS` | Allow private/loopback upstreams in proxy_map (set `false` to enable strict SSRF blocking) | `true` |
| `WAF_CONFIG_PATH` | Path to config.json (container volume persistence) | `./config.json` |
| `WAF_IP_HEADER_ORDER` | IP header extraction order (JSON array) | `["CF-Connecting-IP","X-Real-IP","X-Forwarded-For"]` |
| `WAF_INTERNAL_API_KEY` | Internal API key | auto-generated |
| `WAF_CLUSTER_SHARED_SECRET` | Cluster shared secret | auto-generated |
| `RUST_LOG` | Logging level | `info` |

See [.env.example](.env.example) for the full list.

#### Client IP trust model

Header-based client IP extraction (CF-Connecting-IP / X-Real-IP /
X-Forwarded-For) is **only** honored when the direct connection peer is inside
`get_ip_from_headers.trusted_proxies` (CIDR list in `data/RAM.msgpack` security
settings). With no trusted proxies configured, the socket address is the only
accepted identity — clients cannot forge headers to escape rate limiting or
bans. Deployments behind Cloudflare/nginx must add the proxy network ranges to
`trusted_proxies`.

---

## 🏗️ Architecture & Flow

### High-Level Architecture

```mermaid
graph LR
    A[Client Traffic] --> B[Biubo Gateway]
    subgraph Engine
        B --> C{Regex Match?}
        C -- No --> D{LLM Opinion?}
        D -- Hacker --> E[BLOCK]
        C -- Yes --> E
        D -- Normal --> F[PASS]
    end
    F --> G[Your Backend]
    E --> H[Visual Log + rrweb]
```

### Request Flow

```mermaid
sequenceDiagram
    participant Client
    participant Proxy as Proxy Entry
    participant Engine as WAF Engine
    participant LLM as AI Analyst
    participant DB as Storage
    participant Backend as Your Web Server

    Client->>Proxy: HTTP Request
    Proxy->>Engine: Is this safe?
    Engine->>Engine: 1. Regex Match (Fast)
    alt Regex Match found
        Engine-->>Proxy: Attack Detected!
    else Regex Clear
        Engine->>LLM: 2. Intelligence Check (Deep)
        LLM-->>Engine: JSON Opinion
    end
    Engine-->>Proxy: Final Decision
    
    alt Block
        Proxy-->>Client: 403 Forbidden / Challenge
        Proxy->>DB: Log Attack & Save Session
    else Pass
        Proxy->>Backend: Forward Request
        Backend-->>Proxy: Response
        Proxy->>Proxy: Inject Beacon (Session Replay)
        Proxy-->>Client: Final HTML
    end
```

---

## 📁 Project Structure

```
Biubo-rust/
├── src/
│   ├── api/              # HTTP API routes (Axum)
│   │   ├── routes/       # Dashboard, proxy, init handlers
│   │   └── app.rs        # App builder
│   ├── config/           # Configuration management
│   ├── core/             # Core WAF logic
│   │   ├── engine/       # Detection engine (Regex + LLM)
│   │   ├── security/     # JS challenge, rate limiting
│   │   └── session/      # Session management & GC
│   ├── data/             # Data layer
│   │   ├── analytics/    # Traffic aggregation & stats
│   │   └── storage/      # Msgpack-based storage engine
│   ├── services/         # External services
│   │   ├── llm/          # LLM client & integration
│   │   └── proxy/        # Backend forwarding logic
│   └── utils/            # Utilities (compression, parsers)
├── frontend/             # React + TypeScript dashboard
├── page/                 # Built frontend assets (served by WAF)
├── templates/            # HTML templates & JS beacons
├── systemd/              # systemd service file
├── debian/               # Debian package scripts
├── rpm/                  # RPM package spec
└── wix/                  # Windows MSI installer (WiX)
```

---

## 🚀 Quick Start

### Prerequisites

- **Rust**: 1.75 or higher
- **OS**: Windows, Linux, or macOS
- **RAM**: 256MB minimum (scales with traffic)
- **LLM API Key**: OpenAI-compatible API (optional, for AI detection)

### Installation

#### Option 1: Build from Source (Recommended)

```bash
# Clone the repository
git clone https://github.com/mc-yzy15/Biubo-rust.git
cd Biubo-rust

# Build in release mode
cargo build --release

# Run the WAF
cargo run --release
```

The default build enables all features (`full`). To build with a subset:

```bash
# Minimal build (core WAF only, no LLM/cluster/SSL/plugins)
cargo build --release --no-default-features

# Specific features
cargo build --release --no-default-features --features "llm-detection,ssl-support"
```

| Feature | Description |
| :--- | :--- |
| `full` (default) | All features below enabled |
| `llm-detection` | AI-powered threat detection |
| `advanced-rules` | Advanced rule engine |
| `cluster-mode` | Cluster support (implies `redis-support`) |
| `ssl-support` | Auto-TLS via ACME |
| `plugin-system` | Plugin loader & registry |
| `redis-support` | Redis storage backend |
| `postgres-support` | PostgreSQL storage backend |
| `commercial` | Enterprise Edition (requires license) |

#### Option 2: Docker Deployment

```bash
docker run -d \
  --name biubo-waf \
  -p 8080:8080 \
  -v $(pwd)/config:/etc/biubo-waf \
  -v $(pwd)/data:/var/lib/biubo-waf \
  zplb/biubo:1.1.0
```

#### Option 3: Pre-built Binaries

##### Windows

```powershell
# Using ZIP (portable)
Expand-Archive -Path biubo-waf-*-x86_64*.zip -DestinationPath C:\BiuboWAF
cd C:\BiuboWAF
.\biubo-waf.exe

# Using MSI installer (recommended)
msiexec /i biubo-waf-*-x86_64*.msi
```

##### Ubuntu/Debian (APT)

```bash
# x86_64
sudo dpkg -i biubo-waf-*-x86_64*.deb
sudo apt-get install -f

# ARM64 (Raspberry Pi, AWS Graviton)
sudo dpkg -i biubo-waf-*-aarch64*.deb
sudo apt-get install -f

# Start service
sudo systemctl enable --now biubo-waf
```

##### CentOS/RHEL/Fedora (YUM/DNF)

```bash
# Using YUM
sudo yum install biubo-waf-*-x86_64*.rpm

# Using DNF (Fedora/RHEL 8+)
sudo dnf install biubo-waf-*-x86_64*.rpm

# Start service
sudo systemctl enable --now biubo-waf
```

#### Loongnix/UOS (龙芯架构)

```bash
# Install DEB package (Loongnix)
sudo dpkg -i biubo-waf-*-loongarch64*.deb

# Or install RPM package (UOS)
sudo yum install biubo-waf-*-loongarch64*.rpm

# Start service
sudo systemctl enable --now biubo-waf
```

#### macOS (DMG)

```bash
# Intel (x86_64)
hdiutil attach biubo-waf-*-x86_64*.dmg
cp /Volumes/Biubo\ WAF/biubo-waf /usr/local/bin/
hdiutil detach /Volumes/Biubo\ WAF

# Apple Silicon (ARM64)
hdiutil attach biubo-waf-*-aarch64*.dmg
cp /Volumes/Biubo\ WAF/biubo-waf /usr/local/bin/
hdiutil detach /Volumes/Biubo\ WAF

# Run
biubo-waf
```

### Supported Platforms

| Platform              | Architecture | Package Formats       |
| --------------------- | ------------ | --------------------- |
| Windows               | x86_64       | ZIP, MSI              |
| Windows               | ARM64        | ZIP                   |
| Ubuntu/Debian         | x86_64       | TAR.GZ, DEB           |
| Ubuntu/Debian         | ARM64        | TAR.GZ, DEB           |
| CentOS/RHEL/Fedora    | x86_64       | TAR.GZ, RPM (YUM/DNF) |
| CentOS/RHEL/Fedora    | ARM64        | TAR.GZ, RPM (YUM/DNF) |
| Loongnix/UOS (龙芯)   | LoongArch64  | TAR.GZ, DEB, RPM      |
| macOS (Intel)         | x86_64       | TAR.GZ, DMG           |
| macOS (Apple Silicon) | ARM64        | TAR.GZ, DMG           |

---

## 🤝 Contributing

We welcome contributions! Please see our [Contributing Guide](CONTRIBUTING.md) for details.

### Development Setup

```bash
# Clone the repository
git clone https://github.com/mc-yzy15/Biubo-rust.git
cd Biubo-rust

# Install Rust (if not installed)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Build the project
cargo build

# Run tests
cargo test

# Run with debug logging
RUST_LOG=debug cargo run

# Build frontend dashboard
cd frontend
npm install
npm run dev
```

### Docker Deployment

```bash
# Run with default settings
docker run -p 8080:8080 zplb/biubo:1.1.0
```

We follow the official Rust style guidelines. Please run `cargo fmt` before submitting PRs:

```bash
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
```

---

## ❓ FAQ

- [**Developer Guide**](DEVELOPER.md) - How the engine works internally.
- [**Roadmap**](ROADMAP.md) - Our vision for P1/P2/P3.
- [**Contributing**](CONTRIBUTING.md) - We need your code and ideas!

---

## 🙏 Acknowledgements

**Biubo WAF (Rust)** is a **Rust-based rewrite and deep refactoring** of the original [**Biubo**](https://github.com/BiuboWAF/Biubo) project by [**@BiuboWAF**](https://github.com/BiuboWAF).

The original project provided the architectural foundation and core design philosophy that inspired this implementation. After thoroughly studying and understanding the original codebase, this version was **rebuilt from the ground up in Rust** — not a line-by-line translation, but a thoughtful, idiomatic re-implementation that leverages Rust's strengths (memory safety, zero-cost abstractions, fearless concurrency) and the modern async ecosystem.

### 🌟 What's new in this Rust edition

| 领域 (Area)          | 增强 (Enhancement)                                                                |
| -------------------- | --------------------------------------------------------------------------------- |
| 🚀 **Runtime**       | Built on **Tokio + Axum** for high-throughput, non-blocking I/O                   |
| 🧠 **Detection**     | **Dual-path engine**: Regex fast-path + LLM deep-path (async queue, non-blocking) |
| 🎬 **Replay**        | First-class **rrweb session replay** with encrypted storage                       |
| 🌍 **Visualization** | Real-time **3D attack map** + rrweb replay viewer dashboard                       |
| 🔌 **Plugins**       | **WASM-style plugin system** with loader, registry, and exporter queue            |
| 🌐 **Cluster**       | Native **cluster mode**: heartbeat, config sync, threat-intel sharing             |
| 🔒 **TLS**           | **Auto-TLS** via `rustls` + ACME (no OpenSSL dependency)                          |
| 💾 **Storage**       | Pluggable storage: msgpack KV → Redis → Postgres, write-behind flush              |
| 🛡️ **Security**      | **JS challenge** + **rate limiter** + **IP reputation** + **behavior profiling**  |
| 🧪 **Testing**       | Comprehensive unit + integration tests (mockito, in-memory backends)              |

### 🤝 Credits

> **Full credit goes to [@BiuboWAF](https://github.com/BiuboWAF) for the original [Biubo](https://github.com/BiuboWAF/Biubo) project.** The architectural vision, the dual-path detection philosophy, and the WAF-first mindset all originated there.
>
> This Rust edition is an **independent re-implementation** that stands on the shoulders of that original work, with substantial new code, new features, and a different technology stack.

If you use or fork this project, please retain attribution to both:

- the **original Biubo project** by `@BiuboWAF`
- this **Rust edition** by `@mc-yzy15`

---

## 📄 License

Biubo WAF is open-source software licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**.

Under the AGPL-3.0, you are free to use, modify, and distribute the Software, **provided that** any modified version that you make available over a network must also be released under AGPL-3.0 with its source code disclosed to users interacting with it.

### 🏢 Commercial License — Enterprise Edition (EE)

If your use case **cannot comply with the AGPL-3.0 obligations** (for example: offering Biubo WAF as a closed-source SaaS / managed service, or embedding it into a proprietary product without disclosing your modifications), a **separate Commercial License** is available.

#### 📦 Edition Comparison

| Edition | Throughput | Tenants | Nodes | Best For |
|---------|------------|---------|-------|----------|
| **Trial** | 5 Gbps | 1 | 1 | Evaluation & testing |
| **Starter** | 50 Gbps | 1 | 3 | Small businesses |
| **Professional** | 200 Gbps | 10 | 10 | Growing organizations |
| **Enterprise** | 1 Tbps | 50 | 50 | Large enterprises |
| **Ultimate** | Unlimited | Unlimited | Unlimited | Mission-critical deployments |
| **Pay-as-you-go** | Flexible | 1 | 1 | Variable workloads |
| **OEM** | 1 Tbps | Unlimited | Unlimited | Product integration |

#### ⚡ Enterprise Features by Edition

| Feature | Trial | Starter | Professional | Enterprise | Ultimate | Paygo | OEM |
|---------|:-----:|:-------:|:------------:|:----------:|:--------:|:-----:|:---:|
| Core WAF Engine | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Local Model Inference | — | ✅ | ✅ | ✅ | ✅ | — | — |
| Multi-Tenant Isolation | — | — | ✅ | ✅ | ✅ | — | ✅ |
| Audit & Compliance Logs | — | — | ✅ | ✅ | ✅ | — | ✅ |
| SSO (SAML/OIDC) | — | — | — | ✅ | ✅ | — | — |
| BGP Blackholing | — | — | — | ✅ | ✅ | — | — |
| GeoIP Intelligence | — | — | — | ✅ | ✅ | — | — |
| Financial Rules Pack | — | — | — | ✅ | ✅ | — | — |
| Government Rules Pack | — | — | — | ✅ | ✅ | — | — |
| APT Detection Rules | — | — | — | — | ✅ | — | — |
| RAG Learning Engine | — | — | — | — | ✅ | — | — |
| Pay-as-you-go Metering | — | — | — | — | — | ✅ | — |

#### 💰 Pricing

**Subscription Plans** (includes all updates + email support):

| Plan | CNY | USD | Savings |
|------|-----|-----|---------|
| Monthly | ¥299/mo | $49/mo | — |
| Quarterly | ¥799/qtr | $129/qtr | ~10% |
| Half-year | ¥1,499/6mo | $249/6mo | ~16% |
| **Annual** | ¥2,499/yr | $399/yr | ~30% |

**Perpetual Buyout** (one-time purchase):

| Plan | CNY | USD |
|------|-----|-----|
| Current version only | ¥9,999 | $1,499 |
| + 1 year updates | ¥14,999 | $2,299 |
| + 2 years updates | ¥19,999 | $2,999 |
| + Lifetime updates | ¥34,999 | $4,999 |

> 💡 **Free Trial**: 30-day free trial available on request.
> 🎓 **Discounts**: 50% off for educational institutions, non-profits, and open-source projects.

#### ✅ Commercial License Benefits

- Use Biubo WAF in closed-source / proprietary products
- Offer Biubo WAF as a hosted or managed service **without** source disclosure
- Receive prioritized technical support and SLAs
- Obtain indemnification
- Access Enterprise Edition exclusive features

📩 **For commercial licensing:** [yingmoliuguang@icloud.com](mailto:yingmoliuguang@icloud.com)
📧 **For technical support:** [yingmoliuguang@yeah.net](mailto:yingmoliuguang@yeah.net)

See [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md) for full terms and conditions.

---

<p align="center">
  <b>Built with ❤️ for a more secure, intelligent web.</b>
  <br><br>
  <sub>Standing on the shoulders of giants — <a href="https://github.com/BiuboWAF/Biubo">the original Biubo</a> by <a href="https://github.com/BiuboWAF">@BiuboWAF</a>.</sub>
</p>