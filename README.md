<p align="center">
  <img src="assets/wordmark.svg" alt="Flaron" width="400">
</p>
<p align="center">
  <em>Self-hosted edge infrastructure. One binary. Every continent.</em>
</p>

# Flaron

## What is Flaron

Flaron is a single Go binary that replaces an entire edge CDN infrastructure. It combines authoritative GeoDNS, HTTPS reverse proxy, WAF, response caching, automatic TLS certificate management, real-time analytics, and an admin interface - all backed by Raft consensus clustering with no external database. Deploy the same binary to nodes on every continent and they form a self-sufficient cluster that serves traffic, replicates configuration, and manages certificates automatically.

## Features

- **Authoritative DNS** - GeoDNS with continent and country-level routing, full zone management (A, AAAA, MX, CNAME, TXT, SRV, and more)
- **HTTPS reverse proxy** - HTTP/1.1 and WebSocket passthrough, gzip compression, configurable upstreams with health checks
- **Web Application Firewall** - Coraza v3 engine with per-domain configuration, detection-only mode, paranoia levels, hot reload without restart
- **Response caching** - LRU cache respecting origin Cache-Control headers, per-domain toggle, cache status headers
- **Automatic TLS certificates** - ACME DNS-01 via Let's Encrypt, no external DNS API needed (Flaron is the DNS server), self-signed fallback on first boot
- **Real-time analytics** - 4-tier time-bucketed aggregation (1min/5min/1hr/1day), per-domain and geographic breakdowns, bbolt-persisted
- **Admin interface** - Server-rendered UI with HTMX and SSE live updates, REST API, domain-scoped user access, API key management
- **Raft consensus clustering** - Linearizable config replication across all nodes, automatic leader election, tolerates minority node failures
- **Zero external dependencies** - No database server, no Redis, no message queue. Everything is embedded. A node starts serving traffic from local state before it even contacts its peers.

## Quick start

### Initialize the first node

```sh
export FLARON_NODE_ID=edge-syd
export FLARON_NODE_SECRET=$(openssl rand -hex 32)
export FLARON_CONFIG=config.yaml

flaron init
```

The first node bootstraps a single-node Raft cluster, imports configuration from the YAML file, issues self-signed certificates for all domains, and begins serving traffic immediately. ACME replaces self-signed certs with Let's Encrypt certificates in the background.

### Join additional nodes

```sh
export FLARON_NODE_ID=edge-ams
export FLARON_NODE_SECRET=$(openssl rand -hex 32)
export FLARON_PEERS=edge-syd.example.com:4647
export FLARON_PUBLIC_IP=198.51.100.3
export FLARON_LOCATION=amsterdam

flaron join
```

New nodes receive the full cluster state via Raft snapshot, self-register in the edge-node registry (so they appear in GeoDNS responses), and begin serving traffic once caught up. `FLARON_PUBLIC_IP` is required: without it the node will not register itself in the edge registry.

### Serve (restart an existing node)

```sh
flaron serve
```

A node that already has local state starts serving immediately from its persisted configuration, then reconnects to the cluster and replays any missed log entries.

## Architecture

```
                        ┌─────────────────────────────────┐
                        │          flaron binary           │
                        │                                  │
   :53 UDP/TCP ────────►│  DNS Server (miekg/dns v2)       │
                        │       GeoDNS routing             │
                        │                                  │
   :443 HTTPS ─────────►│  WAF ─► Cache ─► Proxy ─► Origin │
   :80  HTTP redirect   │  (Coraza)  (LRU)  (stdlib)       │
                        │                                  │
   :4647 TCP (mTLS) ───►│  Raft Consensus (hashicorp/raft) │
                        │       bbolt config store         │
                        │                                  │
   :4648 HTTP ─────────►│  Admin UI + API + Health         │
                        │  Analytics + Metrics             │
                        └─────────────────────────────────┘
```

### Design principles

**Single binary, single process.** Every subsystem runs as a goroutine tree under a shared errgroup. Context cancellation triggers coordinated graceful shutdown with Raft leadership transfer.

**Consensus for correctness.** Domain configs, DNS zones, TLS cert metadata, WAF rules, and user accounts are replicated via Raft. If two nodes disagreeing would cause user-visible inconsistency, it's consensus data. Local observations (analytics, cache, health checks) stay local.

**No external state.** Configuration is stored in bbolt (the storage engine behind etcd). Reads hit an in-memory config layer for sub-microsecond lookups. The Raft log is the single source of truth - no external database to provision, back up, or lose.

**Fault isolation.** A WAF panic cannot crash DNS. A Raft transport error does not stop request serving. Subsystems are independent goroutine trees. A partitioned node continues serving traffic with its last-known configuration.

**Certificate management without external DNS APIs.** Flaron is its own authoritative DNS server, so ACME DNS-01 challenges are served directly from the Raft-replicated zone data. The leader coordinates issuance; private keys are distributed out-of-band via mTLS and stored encrypted per-node. Key material never enters the Raft log.

## Configuration

Flaron is configured through environment variables.

| Variable | Required | Description |
|----------|----------|-------------|
| `FLARON_NODE_ID` | Yes | Unique identifier for this node (e.g., `edge-syd`) |
| `FLARON_NODE_SECRET` | Yes | Node-local encryption key for certificate storage. Never replicated. |
| `FLARON_CONFIG` | Init only | Path to YAML config file for initial cluster bootstrap |
| `FLARON_PEERS` | Join only | Comma-separated list of existing peer addresses (`host:4647`) |
| `FLARON_DATA_DIR` | No | Data directory (default: `/var/lib/flaron`) |
| `FLARON_ADMIN_SECRET` | No | Admin session signing key (falls back to `FLARON_NODE_SECRET`) |

### Ports

| Port | Protocol | Purpose |
|------|----------|---------|
| 53 | UDP + TCP | Authoritative DNS |
| 80 | HTTP | HTTPS redirect |
| 443 | HTTPS | Reverse proxy (WAF, cache, proxy chain) |
| 4647 | TCP | Raft transport (mTLS, peer nodes only) |
| 4648 | HTTP | Admin UI, API, health, metrics |

Binding to privileged ports (53, 80, 443) uses `CAP_NET_BIND_SERVICE` via systemd.

## Building from source

```sh
git clone https://github.com/flaron-cdn/flaron.git
cd flaron
go build -o flaron ./cmd/flaron
```

Requires Go 1.23 or later.

### Running tests

```sh
go test ./...
```

## License

Flaron server is licensed under the [Business Source License 1.1](LICENSE) (BSL 1.1), with Atikayda Pty Ltd as the licensor. Each release converts to AGPL-3.0 three years after its release date.

All client SDKs (flare-rs, flare-go, flare-as, flare-zig, flare-c, flare-cpp) are MIT licensed.

## Contributing

Contributions are welcome. Please open an issue to discuss significant changes before submitting a pull request.

When submitting code:

1. Fork the repository and create a branch from `main`
2. Write tests for new functionality
3. Ensure `go test ./...` passes
4. Keep commits focused - one logical change per commit
5. Open a pull request with a clear description of what changed and why
