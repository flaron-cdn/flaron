<p align="center">
  <img src="assets/wordmark.svg" alt="Flaron" width="400">
</p>
<p align="center">
  <em>Self-hosted edge infrastructure. One binary. Every continent.</em>
</p>

# Flaron

Flaron is a single Go binary that replaces an entire edge CDN stack. It combines authoritative GeoDNS (with DNSSEC and failover pools), an HTTP/2 reverse proxy, a Coraza WAF, bot protection (Shield), RAM and disk media caching (Comet), automatic TLS certificates, static hosting (Nebula), object storage (Quasar), edge rules and WASM functions (Aurora & Flares), privacy-preserving analytics, and a SvelteKit 5 admin UI—all backed by embedded Raft consensus with no external database.

Deploy the same binary to nodes anywhere in the world. They form an encrypted, self-healing cluster that serves traffic from local state even during network partitions.

![Flaron Overview Dashboard](docs/images/ui-overview.png)

## Features at a Glance

| Area | Capability |
| :--- | :--- |
| **Authoritative DNS** | 16 record types (`A`, `AAAA`, `CNAME`, `ALIAS` apex flattening, `DYNA` GeoDNS, `POOL`, `CAA`, `HTTPS`/`SVCB`, `MX`, `TXT`, `SRV`, `NS`, `PTR`, `TLSA`, `SSHFP`), online DNSSEC (ECDSA/Ed25519 + NSEC3), health-checked failover pools, AXFR/IXFR secondary & primary sync, subzone forwarding, DNS RRL, and scoped DDNS/ACME tokens. |
| **Edge Proxy & TLS** | HTTP/2 + HTTP/1.1 + WebSocket + SSE proxy, gzip compression, automatic ACME DNS-01 TLS (zero external DNS API needed), **Per-Origin TLS Verification** (`strict` / `permissive_warn` / `insecure`), and **Trusted Private Origin CAs** with pinning. |
| **Media Disk Cache (Comet)** | 3-tier pull-through disk cache (`Local SSD → mTLS Peer-Shield → Ordered Origin/S3 Pool`) with native HTTP `Range` streaming, tee-write on miss, negative caching, and per-node disk quotas. |
| **RAM Edge Cache** | Auth-aware in-memory LRU cache with singleflight coalescing, stale-while-revalidate, per-path rules, and cluster-wide purge fan-out. |
| **Bot Protection (Shield v2) & WAF** | Embedded Coraza v3 OWASP CRS WAF + Shield v2 (`interstitial` / `passive` / `off` PoW, RFC 9576/9578/9474 Blind RSA **Privacy Pass** self-hosted issuer & origin, behavioural/honeypot scoring with a11y/autofill/Tor safe mode, embeddable `/.edge/gate.js` **Form-Gate** widget, JA4 & auth bypass, cluster-synced rate limits). |
| **Identity & Access (Halo AAA)** | Multi-domain edge authentication realms under flat `/.edge/*` (`gate` & `passthrough` modes, RBAC path rules, Passkeys/WebAuthn, TOTP + SVG QR + recovery codes, scanner-safe Magic Links, HTTP-only SES v2/Mailgun/Resend/Custom email, `ES256`/`EdDSA` `X-Halo-JWT` + `/.well-known/jwks.json`, custom templates, `.onion` HTTP cookies). |
| **Edge Sovereignty** | Jurisdiction-based `ALLOW` / `DENY` policies by country, continent, or node ID (inheritable from Zones & Policy Groups), enforced across GeoDNS, HTTP `451`, Comet/RAM cache isolation, and **Strict TLS Private Key Residency**. |
| **Build at the Edge** | **Static Hosting (Nebula)**, **Edge Rules & Lookup Tables (Aurora)**, **WASM Edge Functions (Flares)**, **Local & CRDT Gossip KV (Spark & Plasma)**, and **Object Storage (Quasar)** with S3/WebDAV/internal backends. |
| **Analytics & Reports** | 4-tier bbolt-persisted metrics (`1m` / `5m` / `1h` / `1d`), daily-salted HyperLogLog unique visitors (zero IP PII on disk), Edge Node Utilisation breakdown, p50/p95/p99 latency histograms, RAM + Comet bytes saved, exact error drill-down, and CSV/JSON export. |
| **Admin UI & Live Config** | Embedded **SvelteKit 5** SPA + SSE live updates + full REST API (210+ endpoints, OpenAPI 3.1), domain-scoped RBAC, and **6-tier live Raft configuration** (zero restarts to tune origins, sites, realms, zones, or nodes). |

![Inside Flaron: Edge Request Pipeline](docs/images/infographic-edge-pipeline.png)

## Edge Sovereignty & Analytics

Flaron gives operators real control over where traffic and private keys live—and clear visibility into every site and PoP without storing visitor IP PII.

![3-Layer Edge Sovereignty & Strict Key Residency](docs/images/infographic-edge-sovereignty.png)

![Flaron Traffic & Analytics Reports](docs/images/ui-analytics.png)

## Quick Start

### 1. Bootstrap the First Node

Set a minimal host environment (mTLS certificates are required for multi-node clusters; use `FLARON_CLUSTER_INSECURE=true` only for single-node local testing):

```sh
export FLARON_NODE_ID=edge-pop-1
export FLARON_NODE_SECRET=$(openssl rand -hex 32)
export FLARON_PUBLIC_IP=198.51.100.10
export FLARON_TLS_CERT=/etc/flaron/node.crt
export FLARON_TLS_KEY=/etc/flaron/node.key
export FLARON_CA_CERT=/etc/flaron/ca.crt
export FLARON_ADMIN_HOST=admin.example.com
export FLARON_ADMIN_USER=admin
export FLARON_ADMIN_PASS='change-me-now'

flaron init
```

The first node elects itself Raft leader, creates the initial admin account, and starts serving. Everything else—sites, origins, DNS zones, Comet profiles, Shield rules, sovereignty policies, and node limits—can be managed live in the Admin UI or REST API with zero restarts.

### 2. Join Additional Nodes

Authorize the new node's IP in **Edge Nodes → Onboard Node** (or via `POST /api/v1/cluster/allowed-peers`), then start it:

```sh
export FLARON_NODE_ID=edge-pop-2
export FLARON_NODE_SECRET=$(openssl rand -hex 32)
export FLARON_PUBLIC_IP=198.51.100.20
export FLARON_PEERS=198.51.100.10:4647
export FLARON_TLS_CERT=/etc/flaron/node.crt
export FLARON_TLS_KEY=/etc/flaron/node.key
export FLARON_CA_CERT=/etc/flaron/ca.crt

flaron join
```

New nodes stream the Raft snapshot, auto-detect their GeoIP region, pull permitted certificates over mTLS `:4648`, and enter GeoDNS rotation automatically.

### 3. Restart an Existing Node

```sh
flaron serve
```

## Ports

| Port | Protocol | Exposure | Purpose |
| :--- | :--- | :--- | :--- |
| **53** | UDP + TCP | Public | Authoritative GeoDNS, DNSSEC, AXFR/IXFR, NOTIFY |
| **80** | TCP | Public | HTTP→HTTPS redirect & `health.edge.internal` drain probe |
| **443** | TCP | Public | HTTPS edge proxy (`h2`/`http1.1`, WebSocket, SSE) + host-routed Admin UI (`FLARON_ADMIN_HOST`) |
| **4647** | TCP | Peers only | Raft consensus transport (mTLS + 0-byte silent-drop allowlist) |
| **4648** | TCP | Peers only | Internal mTLS RPC (cert sync, Comet peer-shield, analytics fan-out, `/health`, `/metrics`) |
| **4649** | TCP + UDP | Peers only | Plasma CRDT KV gossip (AES-256 + 0-byte silent-drop allowlist) |
| **10000** | UDP | Optional | WebRTC network-probe ICE mux (when enabled) |

## Documentation

- [Getting Started](docs/getting-started.md) — Install, bootstrap, and route your first site
- [Architecture](docs/architecture.md) — Single-binary pipeline, Raft vs. local state, and 1 GiB node footprint
- [Configuration](docs/configuration.md) — Minimal `flaron.env` bootstrap vs. 6-tier live Raft configuration
- [Authoritative DNS](docs/dns.md) — 16 record types, Failover Pools, DNSSEC, AXFR/IXFR, RRL, DDNS & ACME tokens
- [Edge Features](docs/edge-features.md) — Comet media cache, Shield bot protection, Halo, Aurora, Flares, Nebula & Quasar
- [Edge Sovereignty](docs/sovereignty.md) — Jurisdiction rules, GeoDNS steering, HTTP `451`, cache & private-key residency
- [Analytics & Reports](docs/analytics.md) — Privacy-preserving HLL uniques, PoP utilisation, latency, and CSV/JSON export
- [Security](docs/security.md) — mTLS, silent-drop peer allowlist, per-origin TLS/CAs, Coraza WAF, and RBAC
- [Clustering](docs/clustering.md) & [Operations](docs/operations.md) — Onboarding, draining, backups, monitoring, and runbooks
- [Admin API Guide](docs/admin-api.md) & [OpenAPI 3.1 Spec](docs/openapi.yaml) — Full machine-verified REST API reference

## Building from Source

Requires **Go 1.26+** (and Node 20+ if rebuilding the embedded SvelteKit UI under `web/`).

```sh
git clone https://github.com/flaron-cdn/flaron.git
cd flaron
go build -tags coraza.disabled_operators.inspectFile -o flaron ./cmd/flaron
go test -tags coraza.disabled_operators.inspectFile -race ./...
```

## License — Why BSL?

Flaron exists so individuals, communities, non-profits, and small businesses can run real global edge infrastructure without Big-CDN lock-in, enterprise paywalls, or sudden plan rug-pulls. We use the [Business Source License 1.1](LICENSE) (BSL 1.1) to fund development honestly from large enterprises and managed CDN resellers while keeping Flaron free for everyone else—with **no license keys, no telemetry, and no phoning home**, and an **irrevocable automatic conversion to AGPL-3.0 three years after every release**.

| Use Case | License |
| :--- | :--- |
| **Copying, forking, non-production use, PRs, personal use, communities, non-profits, education, OSS, & small businesses** *(incl. indie web devs, small agencies/studios, & small MSPs hosting client sites)* | **Free** (base BSL 1.1 + honor-system Additional Use Grant — no keys or telemetry) |
| **Evaluation (any org size, any purpose)** | **Free for 90 days** from first use |
| **Standalone/competing hosted CDN offerings, commercial product embedding, or mid/large enterprise production (> 90 days)** | **Commercial license** (`licensing@flaron.dev`) |
| **Flare client SDKs** (`flare-rs`, `flare-go`, `flare-as`, `flare-zig`, `flare-c`, `flare-cpp`) | **MIT** (unrestricted) |

Read the plain-English breakdown in **[LICENSING.md](LICENSING.md)** (and the legally binding text in [LICENSE](LICENSE)).
