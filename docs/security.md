# Security

Flaron is hardened fail-closed by default across cluster networking, upstream TLS, edge web defense, DNS abuse protection, and administrative access.

![Flaron Security Center](images/ui-security.png)

## 1. Cluster mTLS & 0-Byte Silent-Drop Peer Allowlist

- **Mandatory mTLS:** Raft (`:4647`) and internal RPC (`:4648`) require valid `FLARON_TLS_CERT`, `FLARON_TLS_KEY`, and `FLARON_CA_CERT` (refusing to start on partial or missing config unless `FLARON_CLUSTER_INSECURE=true` is explicitly set for local dev). Non-loopback `:4648` binds always refuse plaintext.
- **Peer CN Identity Binding:** Every internal RPC endpoint (`/internal/*`, `/certs/{domain}`) validates the client TLS certificate's Common Name (`<node_id>.flaron.internal`) against registered cluster nodes, preventing peer spoofing.
- **0-Byte Silent-Drop `PeerFilter`:** Enabled by default (`FLARON_PEER_ALLOWLIST_ENABLED=true`) on **all three cluster ports (`:4647`, `:4648`, `:4649`)**. Packets/connections from any IP not in the Raft-replicated `AllowedPeer` allowlist (or static self/peer seeds) are dropped at the raw socket layer with **0 bytes returned** before TLS or Raft handshakes execute.
- **Encrypted Plasma Gossip:** `:4649` memberlist traffic is encrypted with AES-256 derived from `FLARON_GOSSIP_SECRET` (falling back to `FLARON_ADMIN_SECRET` → `FLARON_NODE_SECRET`, never from public certs).

## 2. Per-Origin TLS Verification & Trusted Private Origin CAs

Every HTTPS `OriginServer` enforces strict X.509 certificate + SNI hostname verification by default—no host-wide insecure flags required:

- **Per-Origin `tls_verify_mode`:** Configure `strict` (recommended default), `permissive_warn` (verifies and logs/captures untrusted issuers passively without dropping traffic—ideal during migrations), or `insecure` (dev/legacy only) individually on each origin in **Backend Origins (`/origins/[name]`)**.
- **Trusted Private Origin CAs (`/certs/origin-cas`):** Edge nodes passively record observed untrusted private CAs (such as internal Caddy or corporate PKI roots) in a bounded LRU. Admins can inspect the PEM/fingerprint and trust an issuer cluster-wide with one click—or pin specific `trusted_ca_ids[]` (`PINNED_ONLY` / `SYSTEM_ONLY` / `SYSTEM_AND_CLUSTER`) per origin so one backend's private CA cannot sign for unrelated origins.
- **Unified Across All Dialers:** The same per-origin TLS policy and CA pool apply consistently across the HTTP/WebSocket reverse proxy, Shield origin auth verifier, Comet upstream fetcher, and active origin health checker.

## 3. Edge Web Defense: Shield, WAF & Halo

- **Ingress Header Scrubbing:** Outermost middleware strips client-forged `X-Forwarded-*`, `X-Real-Ip`, `X-Geo-*`, `X-Flaron-*`, `X-Halo-User`, and hop-by-hop `Connection` header-stripping tricks before any downstream stage runs.
- **Coraza v3 WAF (`/waf` & per-site WAF tab):** Embedded OWASP CRS engine compiled with `coraza.disabled_operators.inspectFile` (blocking host file reads). Custom SecLang rules are validated against a strict directive allowlist (forbidding `exec`, file operators, and `ctl:ruleEngine`). Supports cluster defaults, per-site paranoia levels (`1–4`), detection-only mode, rule exclusions, per-site body inspection caps, and per-site custom rules.
- **Shield Bot Protection (`/security` & per-site Shield tab):**
  - **Dynamic Mitigations:** Cluster-wide or per-domain rules matching `asn`, `ja4`, `subnet`, `ip`, `country`, or `ua_class` with `drop`, `ratelimit`, `challenge`, or `bump_pow` actions and optional auto-expiry.
  - **JS Proof-of-Work & Headless Detection:** Adaptive SHA-256 PoW challenges (`418` by default) with cookie binding (`ip`, `subnet`, `asn`), JA4 + UA spoof detection, and headless browser scoring.
  - **Declarative Logged-In Auth Bypass:** Verifies real user sessions against your origin with positive/negative caching so authenticated users never see challenges.
  - **Cluster-Synced Rate Limiting & Under Attack Mode:** Cross-edge rate-limit deltas sync over mTLS `:4648` every 1.5s; 1-click Under Attack Mode raises PoW difficulty and tightens RPS globally on a site.
- **Gateway Auth (Halo):** Per-domain bcrypt-hashed login wall with HttpOnly signed cookies and path exclusions for private internal tools.
- **Hardened Response Headers:** Edge responses stamp HSTS, `X-Content-Type-Options: nosniff`, `X-Frame-Options`, and `Referrer-Policy` (overridable per site via `DomainConfig.security_headers`), and strip upstream `Server` and `X-Flaron-*` headers.

## 4. DNS & Sovereignty Protections

- **DNSSEC & DNS RRL:** Online ECDSA/Ed25519 zone signing with Compact NSEC3 and configurable per-IP UDP Response Rate Limiting (`RRL`) to mitigate DNS amplification. See [Authoritative DNS](dns.md).
- **Edge Sovereignty & Strict TLS Key Residency:** Restrict domains or entire DNS zones by country, continent, or node ID so excluded PoPs reject traffic (`451`), hold zero cached blobs, and **never receive TLS private keys**. See [Edge Sovereignty](sovereignty.md).

## 5. Admin Authentication, CSRF, CSP & RBAC

- **Session Cookies & Key Rotation:** HttpOnly, Secure, SameSite=Strict HMAC-signed cookies with configurable lifetime (`session_ttl_hours`), brute-force lockout (`auth_lockout_threshold` / `auth_lockout_minutes`), and 1-click cluster-wide signing key rotation (`POST /api/v1/settings/rotate-session-key`).
- **CSRF Protection:** All mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) require the `X-Flaron-Admin: 1` header (automatically sent by the SvelteKit SPA `api` client).
- **Hardened CSP:** Admin UI serves a strict Content Security Policy with exact inline-script SHA-256 hash, `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'none'`, and zero `'unsafe-eval'`.
- **RBAC & Scoped API Keys:** `ADMIN` (full cluster) vs. `OPERATOR` (restricted to `allowed_domains[]`) roles; API keys support `read`, `write`, `admin`, and `deploy_sites` scopes, optional `allowed_sites[]`, and fetch-proxy host/size caps. Every login, join, and mutation is recorded in the persistent local audit log (`/audit`).
