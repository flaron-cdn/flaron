# Edge Features Handbook

Beyond reverse proxying and DNS, Flaron includes integrated media caching, bot defense, gateway auth, edge rules, WebAssembly functions, static hosting, and object storage—all configured live via Raft.

![Flaron Sites & Domains Workspace](images/ui-domains.png)

---

## 1. Media Disk Cache (Comet)

**Comet** is a 3-tier, disk-backed pull-through media cache built for large images, videos, audio, and object-storage buckets (S3, Backblaze B2, IDrive e2, WebDAV, or HTTP origins).

![Comet 3-Tier Pull-Through & Peer-Shield Architecture](images/infographic-comet-tiers.png)

![Flaron Comet Media Cache Dashboard](images/ui-comet.png)

### How Comet Works
1. **Tier 1 — Local Sharded SSD (`X-Comet-Status: HIT`):** Stores blobs in sharded `<dataDir>/comet/` directories indexed by bbolt (zero slow directory scans), serves native HTTP `Range` (`206 Partial Content`) for video scrubbing and `304 Not Modified`, and evicts cleanly by weighted age/size/idle score.
2. **Tier 2 — mTLS Peer-Shield (`X-Comet-Status: PEER-HIT`):** When `peer_shield_enabled` is on, low-disk PoPs use deterministic Rendezvous (HRW) hashing to pull cached blobs from storage-rich shield peers over mTLS `:4648`—keeping paid cloud-storage egress near zero.
3. **Tier 3 — Ordered Origin / Quasar S3 Pool (`X-Comet-Status: MISS`):** Tries upstreams in order, streams the first byte immediately to the visitor via `io.TeeReader` while writing atomically to disk, and short-caches healthy `404`s (`X-Comet-Status: NEG-HIT`, default 120s) to stop missing-file storms without returning `500`s.

**Key Controls (`/comet` & `/nodes`):**
- Reusable **Comet Profiles** bound per domain (with optional `path_prefixes[]`, query stripping, immutable client `Cache-Control`, native CORS, and optional `X-Comet-Origin-Secret` header—never leaked across hosts or HTTPS→HTTP downgrades).
- Per-node disk budget (`comet_cache_max_bytes`, default `1 GiB`; set `0` on tiny PoPs to act as pure peer-shield consumers) editable live in **Edge Nodes (`/nodes`) → Configure Node**.
- Respects **Edge Sovereignty**: excluded PoPs never cache, serve, or pull restricted Comet objects.

---

## 2. RAM Edge Cache

For dynamic HTML/JSON and small hot static assets (`/static/*`, JS, CSS, fonts), Flaron's auth-aware in-memory LRU cache (`X-Cache-Status: HIT | STALE | MISS | BYPASS`) provides sub-millisecond hits:
- **Safe by default:** Never caches responses with `Set-Cookie`, `Cache-Control: private/no-store`, or authenticated Shield sessions.
- **Per-site Cache Policy (`/domains/[domain]?tab=cache`):** Configure unauthenticated HTML/JSON caching, stale-while-revalidate, path TTL rules, bypass prefixes, and 1-click cluster-wide cache purge (`POST /api/v1/domains/{domain}/cache/purge`).
- **Per-node RAM budget:** Tune `cache_max_bytes` (default `128 MiB`) and `cache_max_entry_bytes` (default `10 MiB`) live per PoP in `/nodes`.

---

## 3. Bot Protection (Shield) & Gateway Auth (Halo)

- **Shield (`/domains/[domain]?tab=shield` & `/security`):**
  - **Modes:** `monitor` (log only) or `enforce`.
  - **Bot & AI Scraper Rules:** 1-click AI scraper blocking, custom UA drops/allows, and safe exemptions for static assets, `/.well-known/`, and APIs.
  - **JS Proof-of-Work & Headless Scoring:** Configurable SHA-256 difficulty (`418` challenge), cookie binding (`ip`, `subnet`, `asn`), and headless/spoof-mismatch escalation.
  - **Declarative Logged-In Auth Bypass:** Inspects incoming cookies/Bearer tokens and verifies them against your origin (with positive/negative cache) so real signed-in users bypass PoW and rate limits transparently.
  - **Cluster-Synced Rate Limits & Under Attack Mode:** Global + per-IP/subnet/ASN/JA4 tiered rate limits synced across PoPs every 1.5s, plus 1-click **Under Attack Mode** (`POST /api/v1/domains/{domain}/shield/under-attack`).
  - **Custom Branding:** Per-domain challenge & 429 titles, logos, custom CSS, and HTML templates.
- **Halo (`/domains/[domain]?tab=halo`):** Lightweight per-domain login gateway (bcrypt users, HttpOnly signed cookie, path exclusions) for protecting admin panels or staging apps.

---

## 4. Edge Rules (Aurora) & Edge Functions (Flares)

- **Aurora (`/auroras`):** Ordered per-domain rule engine with conditions (path, host, header, query, method, client country/continent) and actions (header set/delete, redirects, lookup-table maps, and route directives: `origin://<name>`, `flare://<name>`, `nebula://<path>`).
- **Flares / Corona (`/flares`):** Sandboxed WebAssembly (`wazero`) HTTP & WebSocket edge functions with strict CPU fuel, memory, duration, and fetch-request limits, domain secrets, Snowflake ID generation, and two built-in KV stores:
  - **Spark:** Local per-node persistent bbolt KV.
  - **Plasma:** Cluster-wide CRDT KV replicated over encrypted `:4649` gossip (LWW registers, PN-counters, OR-sets).

---

## 5. Static Hosting (Nebula) & Object Storage (Quasar)

- **Nebula (`/nebula`):** Immutable, content-addressed static site deployments (ZIP/tar upload via `deploy_sites` scoped API keys, instant atomic promote/rollback, SPA fallback path, overlay mode alongside an origin, custom error pages, and automatic blob pull + retention GC).
- **Quasar (`/quasar`):** Raft-managed object storage buckets supporting `quasar_internal` (edge-replicated blobs), `s3_compat` (AWS S3, R2, B2, e2, MinIO), and `webdav` backends with AES-256-GCM encrypted credentials, cluster defaults (`default_replication_level`, `max_upload_bytes`, `gc_interval_seconds`), and seamless integration as Comet upstream backends.
