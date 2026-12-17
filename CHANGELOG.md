# Changelog

All notable changes to Flaron are documented in this file.

## [Unreleased]

### Added
- **Analytics & Reports Redesign**: Daily-salted HMAC HyperLogLog unique visitors (zero raw IP PII on disk, mathematically deduplicated across PoPs), single-pass `:4648` Edge Node Utilisation per-PoP summaries, bounded top-50 per-domain traffic/bandwidth/cache/error stats, 24-bin log2 latency histograms (p50/p95/p99), `X-Comet-Status` & RAM/Comet bytes-saved tracking, TLS version & continent breakdowns, gzip-compressed bbolt storage, `GET /api/v1/analytics/report`, CSV/JSON export (`GET /api/v1/analytics/export`), and redesigned `/analytics` UI with `DonutChart`.
- **3-Layer Edge Sovereignty & Jurisdiction Policies**: Declarative `ALLOW` / `DENY` / `UNRESTRICTED` policies matching `EdgeNode` countries, continents, or IDs with reusable `SovereigntyPolicyGroup` templates and Zone → Group → Domain inheritance. Enforced across GeoDNS steering, HTTP `451` / TLS handshake rejection, Comet/RAM/Nebula cache isolation & active purge, and **Strict TLS Private Key Residency** (compliant-peer delegated ACME issuance, mTLS-CN pull guard, and active key scrub).
- **Advanced Authoritative DNS Suite**: Full 16-record-type support (`A`, `AAAA`, `CNAME`, `ALIAS` apex flattening, `DYNA`, `POOL`, `CAA`, `HTTPS`, `SVCB`, `MX`, `TXT`, `SRV`, `NS`, `PTR`, `TLSA`, `SSHFP`), health-checked Failover/Weighted/Geo-Proximity `DNSPool`s, online DNSSEC (ECDSA P-256 / Ed25519 + Compact NSEC3 + DS publishing & key rollover), Secondary AXFR/IXFR + NOTIFY sync, Outbound AXFR with TSIG, Subzone Forwarding, configurable DNS RRL, and Scoped DDNS / ACME DNS-01 tokens (HTTP + RFC 2136 TSIG).
- **Comet Disk Media Cache**: 3-tier pull-through disk-backed media cache (`Local Sharded SSD + bbolt → HRW Peer-Shield :4648 mTLS → Ordered Origin/Quasar S3 Pool`) with native HTTP `Range` (`206`), tee-streaming on miss, negative caching, upstream origin auth secret (`X-Comet-Origin-Secret`), native CORS, and per-node disk quotas.
- **6-Tier Configuration Granularity Redesign**: Moved operational knobs out of `flaron.env` into live Raft inheritance (`Domain → Origin → Node → Zone → Cluster Default → Env Fallback`)—including per-origin TLS verification mode (`strict` / `permissive_warn` / `insecure`), pinned private CAs, upstream timeouts, HTTP/2 toggle, origin health checks, persisted node drain, live log level (`slog.LevelVar`), and per-node cache/probe controls.
- **Trusted Private Origin CAs**: Passive observation of untrusted origin issuers fleet-wide + 1-click Raft trust and per-origin CA pinning.
- **Shield Bot Protection & Security Center**: Declarative Shield engine (JS PoW challenges, JA4 TLS fingerprinting, headless browser scoring, logged-in origin auth bypass, cluster-synced rate limits, dynamic mitigations, Under Attack Mode) and fleet-wide Security Center UI.
- **Embedded SvelteKit 5 Admin UI**: Complete UI overhaul with calm progressive disclosure, searchable `FilterableSelect` comboboxes, live SSE updates, `⌘K` command palette, and guided 3-step peer onboarding.
- **Cluster Peer IP Allowlist**: Raft-replicated `AllowedPeer` table enforcing 0-byte silent drops on `:4647`, `:4648`, and `:4649`.
- **Edge Compute & Storage**: Aurora Rules & Lookup Tables, Corona WASM Flares, Spark local KV, Plasma CRDT Gossip KV (`:4649`), Halo gateway auth, Nebula static hosting, and Quasar object storage.
- **Documentation & OpenAPI 3.1**: Complete plain-English docs overhaul, `LICENSING.md`, machine-verified `docs/openapi.yaml`, synthetic UI screenshots, and custom architectural infographics.

### Fixed
- Auto-tier selection in `GET /api/v1/analytics` no longer forces 1-minute buckets on `24h`/`7d` ranges when `tier` is omitted.
- Wildcard TLS SNI preservation with bounded LRU cache and unified wildcard middleware fallback.
- Cache singleflight deadlock prevention on canceled leader requests.
- RFC 1034/1035/2308/4592/7871 DNS parity (TXT chunking, CNAME chasing, wildcards, apex NS, NXDOMAIN SOA, single-DC DYNA + ECS).
- Full security hardening pass across TLS, CSP, header scrubbing, SSRF guards, CSRF, and RBAC.

## [1.1.4] - 2026-04-05

### Fixed
- Edge nodes now reliably self-register in Raft after `flaron join` and `flaron serve`.

### Added
- `FLARON_PUBLIC_IP`, `FLARON_PUBLIC_IPV6`, `FLARON_LOCATION`, `FLARON_CONTINENT`, and `FLARON_COUNTRY` bootstrap variables for edge-node registration.
