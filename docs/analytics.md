# Traffic & Analytics Reports

Flaron collects high-signal, fleet-wide traffic, cache, latency, geo, and error analytics inside the same binary—persisted locally to gzip-compressed `bbolt` (`analytics.db`) and merged on demand across all edge PoPs over mTLS `:4648`.

![Flaron Traffic & Analytics Dashboard](images/ui-analytics.png)

## 1. Key Capabilities

- **4-Tier Automatic Rollups:** `1-minute` (24h retention), `5-minute` (7d), `1-hour` (90d), and `1-day` (1y) ring buffers flushed periodically to `analytics.db` with gzip compression (~75–85% disk reduction) and backwards-compatible loading.
- **5-Card Overview & 4-Mode Traffic Chart (`/analytics`):** Inspect **Total Requests**, **Unique Visitors**, **Bandwidth & Origin Offload %**, **Combined Cache Hit Ratio (RAM + Comet)**, and **Latency (p50 / p95) & Error Rate**—and switch the primary time-series chart between `Requests & Status`, `Bandwidth & Saved`, `Latency (p50/p95/p99)`, and `Security Threats`.
- **Edge Node Utilisation (Zero Extra RPCs):** During the existing `:4648` cluster fan-out (`node=all`), Flaron builds a per-PoP `NodeSummary` (`requests`, `share_pct`, `unique_visitors`, `bytes_out`, `bytes_saved`, `cache_hits`, `comet_hits`, `err_4xx`/`err_5xx`, `latency_p50_ms`/`p95_ms`) displayed as a clickable **Donut Chart** and sortable table.
- **Top Sites (Vhosts) Breakdown:** Bounded top-50 per-domain stats (`requests`, `unique_visitors`, `bytes_out`, `bytes_saved`, `cache_hit_pct`, `error_rate_pct`, `p95_ms`) with 1-click site filtering.
- **RAM + Comet Bandwidth Saved:** Reads both `X-Cache-Status` (RAM LRU) and `X-Comet-Status` (`HIT`, `PEER-HIT`, `NEG-HIT`, `MISS`) to compute true origin offload bytes and hit ratios.
- **Mergeable Latency Histograms:** Each bucket stores a fixed 24-bin logarithmic histogram (`96 bytes`) that merges cleanly across all 10+ PoPs via integer addition for accurate fleet-wide `p50`, `p95`, and `p99`.
- **Geo, ASN, Protocol & TLS Breakdowns:** Visitor countries, auto-derived continents, top ASNs (with 1-click jump to Security Center mitigation), top paths, HTTP/3 / HTTP/2 / HTTP/1.1 split, and TLS 1.3 / TLS 1.2 split.
- **Exact Error & Status Drill-Down:** Separates real `4xx`/`5xx` errors from Shield `418` challenges and pinpoints exact `(domain, path, status_code, nodes[])` error sources.

## 2. Privacy-Preserving Unique Visitors (Zero Raw IP PII)

Flaron measures deduplicated unique visitors **without ever writing raw visitor IP addresses to disk**:

1. Every UTC day (`YYYY-MM-DD`), every edge node derives the exact same ephemeral salt in memory: `HMAC-SHA256(cluster_secret, "flaron-analytics-hll-v1:" + utcDay)` (derived from `FLARON_SHIELD_SECRET` → `FLARON_NODE_SECRET`, never stored on disk).
2. Visitor IPs are hashed with the daily salt into a compact, sparse-first **HyperLogLog (`HLL`)** sketch (`p=10`, ±3.25% standard error for fleet/PoP buckets; `p=8` for per-domain stats).
3. Across all PoPs (`node=all`), Flaron merges peer HLL registers via register-wise `max()`, mathematically deduplicating visitors who hit multiple PoPs within the same day.
4. Internal HLL byte blobs travel only over internal mTLS `:4648` and are stripped before external Admin API responses—returning plain integer `unique_visitors` counts.
5. Because salts rotate daily at `00:00 UTC` (preventing cross-day tracking), multi-day ranges (`7d`, `30d`, `1y`) sum each UTC day's deduplicated HLL cardinality (*Daily Unique Visitors*).

## 3. Report & Export Endpoints

- **Structured Report API:** `GET /api/v1/analytics/report?from=24h&to=now&node=all[&domain=app.example.com][&tier=1]`
  - Returns `{ summary, buckets, nodes, domains, countries, continents, asns, paths, protocols, tls_versions, latency_histogram, error_sources, peer_errors }`.
  - Omitting `tier` automatically picks the optimal rollup tier (`≤6h → 1m`, `≤48h → 5m`, `≤30d → 1h`, `>30d → 1d`).
- **CSV & JSON Export:** `GET /api/v1/analytics/export?format=csv|json&section=summary|domains|nodes|countries|paths|errors&from=24h&to=now&node=all`
  - Streams downloadable `text/csv` or `application/json` attachments (strictly enforcing `allowed_domains` RBAC for non-admin operators).
- **Legacy Compatibility:** `GET /api/v1/analytics` continues returning raw `[]Bucket` arrays for existing scripts.
