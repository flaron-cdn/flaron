# Architecture

Flaron runs every edge CDN subsystem inside a **single Go binary** with zero external databases, caches, or message queues. Every node is identical and serves traffic from local state even if disconnected from peers.

![Inside Flaron: Single-Binary Edge Request Pipeline](images/infographic-edge-pipeline.png)

## Edge Request Pipeline (`:443` HTTPS)

Incoming requests traverse a deterministic, panic-isolated middleware pipeline:

1. **Ingress Scrub & Enrichment:** Strips client-forged `X-Forwarded-*`, `X-Flaron-*`, `X-Geo-*`, and hop-by-hop `Connection` smuggling tokens, then stamps authoritative client IP, GeoIP country/city, ASN, TLS JA4 fingerprint, and UA classification.
2. **Analytics Capture:** Times the request, tracks status codes, bytes in/out, RAM & Comet cache savings, and updates rotating daily-salted HyperLogLog unique-visitor sketches (zero raw IP PII stored).
3. **Edge Sovereignty Guard:** If the local PoP is excluded by the domain's or zone's jurisdiction policy, short-circuits immediately (`451 Unavailable For Legal Reasons`, or TLS `unrecognized_name` when strict key residency is active).
4. **Coraza WAF:** Embedded OWASP CRS inspection with cluster defaults, per-domain paranoia levels, exclusions, custom SecLang rules, and decoupled body inspection limits.
5. **Gateway Auth (Halo):** Optional cookie-authenticated gateway protecting private apps with per-path exclusions.
6. **Bot Protection (Shield):** Evaluates dynamic mitigations, AI/scraper drops, verified logged-in auth bypasses, cluster-synced rate limits, headless signals, and JS Proof-of-Work (`418` / `429`) challenges.
7. **Edge Rules (Aurora):** Ordered condition/action rules (redirects, header rewrites, lookup maps, origin routing `origin://<name>`, flare dispatch, static routing).
8. **Static Hosting (Nebula):** Serves immutable content-addressed deployments (including SPA fallback and overlay mode) pulled lazily over mTLS `:4648`.
9. **Media Disk Cache (Comet):** 3-tier pull-through disk cache (`Local Sharded SSD → mTLS Peer-Shield → Ordered Origin/Quasar S3 Pool`) with native HTTP `Range` (`206`) and streaming tee-writes.
10. **RAM Edge Cache:** Auth-aware LRU memory cache with singleflight miss coalescing and stale-while-revalidate.
11. **Edge Functions (Flares):** Sandboxed WebAssembly (`wazero`) workers with Spark/Plasma KV, Snowflake IDs, and resource limits.
12. **Origin Reverse Proxy:** HTTP/2 + HTTP/1.1 + WebSocket + SSE upstream proxy with per-origin TLS verification (`strict` / `permissive_warn` / `insecure`), pinned private origin CAs, custom timeouts, and IPv6 egress awareness.

## Consensus vs. Local State

Flaron separates **strong-consistency configuration** from **high-throughput local runtime state**:

| Plane | Transport | Storage | Contents |
| :--- | :--- | :--- | :--- |
| **Raft Consensus** | `:4647` TCP (mTLS + 0-byte silent drop) | `raft.db` (bbolt) + in-memory `config.Store` | Sites (`DomainConfig`), Origins, Trusted Origin CAs, DNS Zones/Records/Pools/DNSSEC/Tokens, Geo-Routing, Edge Nodes, Allowed Peers, WAF Config, Mitigations, Comet Profiles, Sovereignty Groups, Aurora Rules/Maps, Flares, Nebula Manifests, Quasar Buckets, Users & API Keys, Global Settings. |
| **Internal RPC** | `:4648` TCP (mTLS + CN check + silent drop) | Per-node encrypted files & bbolt | Out-of-band TLS private key push/pull & delegated issuance, Comet peer-shield blob pull, Nebula/Quasar blob replication, cluster cache purge, analytics fan-out, Shield rate-limit delta sync, `/health`, `/metrics`. |
| **Plasma Gossip** | `:4649` TCP+UDP (AES-256 + silent drop) | In-memory CRDT (`memberlist`) | Cross-edge eventually-consistent KV (LWW registers, PN-counters, OR-sets) for Flares and Nebula deployment hints. |
| **Node-Local State** | None (local disk / RAM) | `<dataDir>/{certs,analytics.db,audit.db,spark.db,comet,nebula,quasar}` | NaCl-secretbox encrypted TLS private keys (never in Raft!), 4-tier gzip-compressed analytics buckets, RAM LRU cache, Comet SSD cache, Spark local KV, persistent audit log. |

## Why Private Keys Never Enter Raft

Domain TLS private keys are stored encrypted per-node under `<dataDir>/certs/` using NaCl secretbox (key derived from host-local `FLARON_NODE_SECRET`) and replicated out-of-band over mTLS `:4648`. Only **public** `CertMetadata` (domain, SANs, expiry, SHA-256 fingerprint, issuer) enters Raft. This allows **Edge Sovereignty** to guarantee that excluded PoPs never receive or store restricted private keys.

## Live Hot Reload & Fault Isolation

- **Zero-downtime hot reload:** Every Raft FSM commit triggers targeted callbacks (reloading Coraza WAF engines, flushing origin HTTP transports on CA/origin changes, updating `slog.LevelVar`, resizing RAM/Comet caches, toggling probes, purging excluded sovereignty certs/caches) with zero process restarts.
- **Fault isolation:** Each subsystem runs in its own goroutine under a coordinated `errgroup`. A partitioned node keeps serving traffic from its last-known local state; graceful `SIGTERM` triggers Raft leadership transfer before draining and shutting down.

## Embedded Admin UI & Stack

- **Admin UI:** Embedded **SvelteKit 5** single-page app compiled into `internal/admin/dist/` and served over HTTPS `:443` via `FLARON_ADMIN_HOST` (or internal `:4648`), backed by live Server-Sent Events (SSE) and a 180+ endpoint REST API.
- **Core Libraries:** Go `1.26+`, `hashicorp/raft` + `raft-boltdb/v2`, `hashicorp/memberlist`, `miekg/dns`, `corazawaf/coraza/v3`, `go-acme/lego/v4`, `wazero`, `pion/webrtc/v4`, `prometheus/client_golang`, `bbolt`.
- **Edge Footprint:** Runs smoothly on **1 GiB RAM VPS PoPs** (~50–65 MiB idle RSS on native nodes with `GOMEMLIMIT=700MiB`, 128 MiB default RAM cache cap, and configurable per-node Comet SSD quotas).
