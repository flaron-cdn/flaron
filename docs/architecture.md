---
title: "Architecture"
description: "How Flaron works: consensus, DNS, proxying, certificates, analytics, and the subsystems that tie it together."
difficulty: "intermediate"
tags:
  - "architecture"
  - "raft"
  - "consensus"
  - "dns"
  - "proxy"
---

# Architecture

Flaron is a single Go binary that replaces what would typically be 9 separate services: DNS server, reverse proxy, certificate manager, WAF, cache, metrics collector, speed probes, WebRTC probes, and a fetch proxy. Every node in the cluster runs the same binary. They coordinate through Raft consensus; the leader handles writes, all nodes serve traffic.

```
                       ┌──────────────────────────┐
                       │    Internet / Clients     │
                       └──────────┬───────────────┘
                                  │
              ┌───────────────────┼───────────────────┐
              │          GeoDNS Resolution             │
              │     (all nodes authoritative)          │
              └───────────────────┬───────────────────┘
                                  │
     ┌────────────┬───────────────┼───────────────┬────────────┐
     │            │               │               │            │
┌────┴────┐ ┌────┴────┐ ┌────────┴──────┐ ┌──────┴────┐ ┌────┴────┐
│ Node A  │ │ Node B  │ │ Node C        │ │ Node D    │ │ Node E  │
│ :443    │ │ :443    │ │ :443          │ │ :443      │ │ :443    │
│ :53     │ │ :53     │ │ :53           │ │ :53       │ │ :53     │
│ :4647   │ │ :4647   │ │ :4647         │ │ :4647     │ │ :4647   │
│ :4648   │ │ :4648   │ │ :4648         │ │ :4648     │ │ :4648   │
└────┬────┘ └────┬────┘ └────────┬──────┘ └──────┬────┘ └────┬────┘
     │           │               │               │            │
     └───────────┴───────────────┼───────────────┴────────────┘
                                 │
                         Raft Consensus
                       (mTLS on :4647)
```

## Subsystem Overview

Each subsystem is a Go struct with a `Start(ctx context.Context) error` method. They all run in an `errgroup.Group` with a shared context, and cancelling the context triggers coordinated shutdown.

| Subsystem | Port | Protocol | What It Does |
|-----------|------|----------|-------------|
| DNS server | 53 | UDP+TCP | Authoritative DNS with GeoDNS routing |
| Reverse proxy | 443 | HTTPS | TLS termination, proxying to origins, WebSocket passthrough |
| HTTP redirect | 80 | HTTP | Redirects HTTP to HTTPS |
| Raft transport | 4647 | TCP (mTLS) | Consensus protocol between nodes |
| Internal API | 4648 | HTTP | Admin UI, API, health checks, metrics, cert distribution |
| WebRTC | 10000 | UDP | Network quality probes via DataChannel echo |

### Request Flow

When an HTTPS request arrives at a Flaron node:

```
Client request
  → TLS termination (cert selected from in-memory store)
  → Analytics recording (status, bytes, cache status, country)
  → WAF inspection (Coraza v3, if enabled for domain)
  → Cache check (LRU, origin-header-based, static assets only)
  → Probe.js injection (into HTML responses, if enabled)
  → Reverse proxy to origin (with geo headers added)
  → Compression (gzip)
  → Response to client
```

The middleware chain is composed in the binary's `main.go`. Each layer can short-circuit. A cache HIT skips the proxy, and a WAF block returns 403 before reaching the origin.

## Consensus Layer

### Why Raft

Every node needs to serve identical DNS answers and proxy the same domains. If two nodes disagree about whether `app.example.com` exists, one proxies it while the other returns 404. That's not acceptable for a CDN.

Flaron uses [hashicorp/raft](https://github.com/hashicorp/raft) for strong consistency:

- **Linearizable writes**: a config change is either committed on a quorum of nodes, or it fails
- **Automatic leader election**: if the leader goes down, a new one is elected within seconds
- **Log replication**: every node receives every write in order
- **Snapshotting**: new nodes get a full state transfer, then replay from the snapshot

A 5-node cluster has quorum = 3 and tolerates 2 simultaneous failures.

### Raft Timeouts

Flaron's timeouts are tuned for cross-continent latency (50-300 ms RTT between nodes):

| Parameter | Value | Why |
|-----------|-------|-----|
| Heartbeat timeout | 1500 ms | Prevents false elections during transient network blips |
| Election timeout | 3000 ms | Gives enough time for cross-continent RTT |
| Commit timeout | 100 ms | Batch window for write coalescing |
| Snapshot interval | 5 min | Balance between log compaction frequency and I/O |
| Snapshot threshold | 512 entries | Triggers snapshot after this many uncommitted entries |

Standard Raft defaults assume LAN latency and would cause unnecessary leader elections in a geographically distributed cluster.

### What Gets Replicated

The Raft log carries typed entries. Each entry is a protobuf message with a type discriminator:

| Entry Type | Description |
|-----------|-------------|
| `ConfigUpdate` | Domain proxy config, upstream mappings |
| `CertMetadata` | Certificate metadata: domain, expiry, SANs, SHA-256 fingerprint |
| `CertRenewalLock` / `CertRenewalRelease` | Coordination locks for ACME issuance |
| `DNSRecordChange` | Zone record mutations (A, AAAA, MX, CNAME, TXT, SRV, etc.) |
| `DNSZoneChange` | Zone creation/update (SOA, nameservers, TTL defaults) |
| `NodeJoin` / `NodeLeave` | Cluster membership changes |
| `WAFRuleUpdate` | Custom WAF rules and exclusion lists |
| `UserCreate` / `UserUpdate` / `UserDelete` | Admin user accounts |
| `APIKeyChange` | API key creation and revocation |
| `GlobalSettingsUpdate` | Global config (admin email, TTL defaults, signing key) |
| `OriginUpdate` | Origin server definitions |
| `DomainDelete` | Domain removal |

### What Stays Local

Not everything belongs in the consensus log. Local-only data:

| Data | Why It's Local |
|------|---------------|
| Speed probe results | Per-node latency measurements |
| Analytics metrics | Per-node traffic telemetry |
| Cache contents | Each node caches based on its own traffic pattern |
| Rate limiting counters | Per-node enforcement |
| TLS private keys + certs | Distributed via mTLS, stored encrypted per-node |
| Health check results | Each node probes origins independently |
| GeoIP database | Binary file, updated independently |

**The principle:** If disagreement between nodes would cause user-visible inconsistency, it's consensus data. If it's a local observation, it stays local.

## Data Architecture

### Storage

Each node maintains two bbolt (B+ tree) databases:

| Database | Path | Contents | Replicated? |
|----------|------|----------|-------------|
| Config store | `/var/lib/flaron/config.db` | Raft log, stable store, FSM snapshots | Yes (via Raft) |
| Metrics store | `/var/lib/flaron/analytics.db` | Analytics buckets, speed probe results | No (local only) |

Separating them means analytics corruption doesn't affect the consensus store.

### In-Memory Config

All consensus data loads into Go structs at startup and updates on every Raft `Apply`. The hot path (DNS lookups, proxy routing, TLS certificate selection) reads from memory, never from disk. Config lookups are sub-microsecond.

```
ConfigStore (in-memory)
├── Domains       map[string]*DomainConfig
├── Origins       map[string]*OriginServer
├── DNSZones      map[string]*ZoneConfig
├── DNSRecords    map[string][]*DNSRecord
├── EdgeNodes     map[string]*EdgeNode    // populated via self-registration (cert_cn bound)
├── GeoRouting    *GeoRoutingConfig
├── CertMeta      map[string]*CertMetadata
├── WAFConfig     *WAFConfig
├── Users         map[string]*User
├── APIKeys       map[string]*APIKey
└── Global        *GlobalSettings
```

### Cold Start

When a node restarts, it:

1. Opens bbolt and loads the last-known config into memory
2. Starts serving traffic immediately with persisted state
3. Connects to Raft peers and replays any missed log entries
4. Converges to current cluster state

A restart does not require cluster connectivity to begin serving. The node starts with what it last knew, then catches up.

## DNS Server

Flaron runs an authoritative DNS server using [miekg/dns](https://github.com/miekg/dns). Every node serves identical zone data from the in-memory config store.

### GeoDNS

For proxied domains, Flaron performs a GeoIP lookup on the client's source IP to determine the nearest datacenter. The DNS response returns edge node IPs in geographic priority order with failover alternatives. If the nearest edge is unhealthy (detected via origin health checks), it's deprioritized in the response.

### ACME Challenge Serving

When a certificate needs renewal, the Raft leader writes a `_acme-challenge` TXT record via the consensus log. Since Flaron **is** the authoritative DNS server, there's no external DNS API to configure. Let's Encrypt queries Flaron's DNS directly and finds the challenge token.

## Certificate Management

Flaron handles the full TLS certificate lifecycle:

1. **Self-signed on first boot**: every domain gets a self-signed cert immediately, so HTTPS works from the start
2. **ACME DNS-01 issuance**: the leader requests certificates from Let's Encrypt using DNS-01 challenges served by Flaron's own DNS
3. **Raft-coordinated locks**: only one node can renew a given domain at a time, preventing duplicate issuance
4. **Out-of-band distribution**: the leader pushes cert bundles to peers via the mTLS channel (not through the Raft log, since private keys should never be in snapshots)
5. **Fingerprint verification**: peers verify received certs against SHA-256 fingerprints stored in Raft metadata
6. **Encrypted local storage**: private keys are encrypted at rest with NaCl secretbox using the node's secret
7. **Pull on startup**: new or restarted nodes pull missing certs from peers

Renewal triggers at 30 days before expiry, giving a 30-day window to recover from partitions before certificates expire.

## WAF

Flaron embeds [Coraza v3](https://github.com/corazawaf/coraza), a Go implementation of the ModSecurity WAF engine. It runs as the first middleware in the proxy chain.

Configuration is per-domain:

- Enable/disable WAF per domain
- Set paranoia level (1-4)
- Detection-only mode (log but don't block)
- Custom exclusion rules

WAF processing is fault-isolated: a panic in the WAF middleware is caught by `recover()` and doesn't crash the binary. DNS and other subsystems continue unaffected.

## Response Cache

The built-in LRU cache stores responses for safe static content types (images, CSS, JS, fonts; 27 MIME types total). It respects origin `Cache-Control` headers:

- Caches `public` responses with `max-age`
- Respects `no-store`, `no-cache`, `private`
- Default limits: 100 MB per entry, 512 MB total
- Per-domain toggle via config
- Adds `X-Cache-Status` header: `HIT`, `MISS`, or `BYPASS`

## Analytics

Flaron collects traffic analytics in pre-aggregated time-bucketed ring buffers, not raw event logs.

| Tier | Granularity | Retention |
|------|-------------|-----------|
| 0 | 1 minute | 24 hours |
| 1 | 5 minutes | 7 days |
| 2 | 1 hour | 90 days |
| 3 | 1 day | 1 year |

Each bucket tracks request counts by status group (2xx/3xx/4xx/5xx), bandwidth, cache hit/miss/bypass ratios, WAF blocks, per-domain distribution, and geographic distribution.

Analytics persist to a local bbolt database every 5 minutes and on graceful shutdown. Cross-node aggregation happens at query time. No consensus needed.

## Hot Reload

Most configuration changes take effect without restarting:

| Component | How It Reloads |
|-----------|---------------|
| Domain config | Raft log apply updates in-memory state |
| TLS certificates | `tls.Config.GetCertificate` reads from in-memory cert store |
| WAF rules | `Reload()` rebuilds the Coraza engine and swaps it under a write lock |
| GeoIP database | File watcher detects changes and reloads atomically |

The only change that requires a restart is a binary upgrade.

## Fault Isolation

Subsystems are isolated by design:

- **WAF panics** don't crash DNS, since `recover()` in HTTP handlers catches them
- **DNS and HTTP** run in independent goroutine trees under the errgroup
- **WebRTC** connection failures are isolated per-connection
- **Raft transport errors** don't affect request serving; nodes continue with last-known config

## Library Stack

| Component | Library | License |
|-----------|---------|---------|
| Consensus | hashicorp/raft | MPL-2.0 |
| KV store | go.etcd.io/bbolt | MIT |
| DNS | miekg/dns v2 | BSD |
| ACME | go-acme/lego | MIT |
| WAF | corazawaf/coraza v3 | Apache-2.0 |
| WebRTC | pion/webrtc v4 | MIT |
| GeoIP | oschwald/geoip2-golang | ISC |
| Metrics | prometheus/client_golang | Apache-2.0 |
| UI | HTMX + uPlot | BSD/MIT |
| Serialization | protobuf | BSD |

## Resource Requirements

| Resource | Estimate |
|----------|----------|
| Memory baseline | 200-300 MB (GeoIP ~70 MB, WAF ruleset ~50 MB, certs, cache) |
| Binary size | ~24 MB (stripped, linux/amd64) |
| Deb package | ~9 MB |
| Startup to serving | < 10 seconds |
