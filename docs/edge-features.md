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

## 3. Bot Protection (Shield v2) & Identity / Access (Halo AAA)

All edge-served helper, challenge, widget, and identity endpoints live under a single flat **`/.edge/`** namespace (plus standard `/.well-known/` discovery paths):

| Path | Owner | Purpose |
| :--- | :--- | :--- |
| `/.edge/challenge`, `/.edge/verify-challenge`, `/.edge/verify-session`, `/.edge/assets/*` | Shield | PoW challenge API, clearance verification, and custom theme assets |
| `/.edge/passive.js` | Shield | Background PoW solver injected when `challenge_mode: "passive"` |
| `/.edge/gate.js`, `/.edge/gate-challenge`, `/.edge/gate-verify`, `/.edge/siteverify` | Shield | Embeddable Shadow-DOM Form-Gate widget and server-side token verification |
| `/.edge/pp-issue`, `/.well-known/private-token-issuer-directory` | Shield | RFC 9576 / 9578 / 9474 Privacy Pass self-hosted Blind RSA issuer |
| `/.edge/login`, `/.edge/logout`, `/.edge/register`, `/.edge/forgot`, `/.edge/reset`, `/.edge/verify`, `/.edge/magic`, `/.edge/mfa`, `/.edge/account` | Halo | Self-service sign-in, onboarding, MFA, recovery, and account management |
| `/.edge/webauthn/{login,register}/{begin,finish}` | Halo | Stateless WebAuthn passkey ceremonies |
| `/.edge/jwks.json`, `/.well-known/jwks.json`, `/.edge/halo-assets/*` | Halo | Public ES256/EdDSA JWKS discovery and realm theme assets |
| `/.edge/onion-shim.js` | Tor | Optional `.onion` loopback HTTP shim |

### Shield v2 (`/domains/[domain]?tab=shield` & `/security`)
- **Enforcement & Delivery Modes:** Choose `enforce` or `monitor`, paired with **`challenge_mode`**:
  - `interstitial` *(default)*: Full-page Browser Check (`418`) before the site loads.
  - `passive`: Injects `/.edge/passive.js` cleanly into HTML responses so browsers solve PoW silently in the background (escalating to an interstitial only on high risk or Under Attack Mode).
  - `off`: Disables PoW challenges while keeping bot rules, rate limits, and Form Gate active.
- **Privacy Pass (RFC 9576 / 9578 / 9474, Type `0x0002`):** Pure-Go Blind RSA self-hosted Issuer (`/.well-known/private-token-issuer-directory` + `/.edge/pp-issue`, gated on valid Shield clearance or Halo session) and Origin redeemer (`Authorization: PrivateToken`), with single-use nonce replay protection and opt-in SSRF-guarded external issuer URLs.
- **Behavioural & Form Signals:** Privacy-preserving interaction summary (quantized timing/event counts only—zero raw keystrokes or coordinates), HMAC-signed dynamic honeypots, and minimum form dwell checks. **Accessibility, Autofill & Tor Safe Mode (`tor_safe_mode`)** is ON by default so keyboard-only users, password managers, and Tor Browser RFP are never penalized.
- **Embeddable Form-Gate Widget (`/.edge/gate.js`):** Zero-dependency Shadow-DOM widget supporting `invisible`, `managed`, and `interactive` modes, edge-enforced `protected_post_paths`, and `POST /.edge/siteverify` verification for origins.
- **Bot Rules, Auth Bypass, Tor & Rate Limits:** 1-click AI scraper blocking, declarative logged-in origin auth bypass, Tor exit-node policy & RFP tolerance, cluster-synced rate limits (1.5s mTLS sync), and 1-click Under Attack Mode.

### Halo AAA (`/halo` & `/domains/[domain]?tab=halo`)
- **Multi-Domain Realms & Modes:** Connect one or more sites to a shared **Halo Realm** (with optional cross-subdomain SSO via `cookie_domain`) in either **`gate`** mode (require sign-in except excluded prefixes) or **`passthrough`** mode (public site enriched with signed identity headers, enforcing ordered `protected_rules` by path prefix, HTTP method, `required_roles`, and `require_mfa`). Legacy per-domain inline users remain supported.
- **Modern Sign-In & MFA:** Password (bcrypt cost 12, min 12 chars, optional top-100K breached-password check), **Passkeys (WebAuthn)** (discoverable passwordless login where UV satisfies MFA in one step, plus sign-count clone detection), **TOTP** (RFC 6238 with pure-Go SVG QR codes, step replay protection, and 8 single-use salted recovery codes), and **Magic Links** (non-enumerating, scanner-safe confirmation, MFA step-up aware).
- **HTTP-Only Transactional Email:** Built-in zero-SMTP senders for **AWS SES v2** (pure-Go SigV4), **Mailgun**, **Resend**, and **Custom HTTPS API** (strict SSRF-guarded JSON templates) powering invites, verification, password resets, email changes, magic links, and security alerts.
- **Identity Headers & JWKS:** Stamps short-lived `ES256` or `EdDSA` **`X-Halo-JWT`** (verifiable via `/.well-known/jwks.json` with graceful key rotation) plus `X-Halo-User`, `X-Halo-User-ID`, `X-Halo-Email`, `X-Halo-Roles`, `X-Halo-Groups`, and `X-Halo-Realm`.
- **Profile Policies, Templates & Tor `.onion`:** Configure per-field OIDC + custom attributes (`hidden` / `optional` / `required`, `user_editable`, `include_in_jwt`), customize page/email templates with live sandboxed preview, expose optional root route aliases (`/login`, `/logout`, `/register`, `/account`), and automatically relax session cookies on Tor `.onion` HTTP when `allow_onion_http` is enabled.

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
