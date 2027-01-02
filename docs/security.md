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

## 3. Edge Web Defense: Shield v2, WAF & Halo AAA

- **Ingress Header Scrubbing:** Outermost middleware strips client-forged `X-Forwarded-*`, `X-Real-Ip`, `X-Geo-*`, `X-Flaron-*`, **all `X-Halo-*` headers** (`X-Halo-JWT`, `X-Halo-User`, `X-Halo-User-ID`, `X-Halo-Email`, `X-Halo-Roles`, `X-Halo-Groups`, `X-Halo-Realm`), and hop-by-hop `Connection` header-stripping tricks before any downstream stage runs.
- **Flat `/.edge/` Consolidation:** All Shield, Halo, and Tor edge helper paths are consolidated under flat `/.edge/*` (plus RFC `/.well-known/jwks.json` and `/.well-known/private-token-issuer-directory`) with zero legacy aliases.
- **Coraza v3 WAF (`/waf` & per-site WAF tab):** Embedded OWASP CRS engine compiled with `coraza.disabled_operators.inspectFile` (blocking host file reads). Custom SecLang rules are validated against a strict directive allowlist (forbidding `exec`, file operators, and `ctl:ruleEngine`). Supports cluster defaults, per-site paranoia levels (`1–4`), detection-only mode, rule exclusions, per-site body inspection caps, per-site custom rules, path-traversal-safe `waf_body_bypass_prefixes` (skipping body buffering while keeping Phase 1 header/URI rules active), `waf_body_limit_action` (`reject` `413` or `skip` to stream oversized uploads directly to origin), and CORS headers (`Access-Control-Allow-Origin: *`, `Vary: Origin`) on edge-generated `413`/`403` errors when an `Origin` header is present.
- **Shield v2 Bot Protection (`/security` & per-site Shield tab):**
  - **Delivery Modes & Privacy Pass:** Supports `interstitial`, `passive` (`/.edge/passive.js`), and `off` challenge modes, plus pure-Go RFC 9576 / 9578 / 9474 Blind RSA Privacy Pass (CRT blinding + fault check, bounded single-use nonce replay cache, auth-gated `/.edge/pp-issue`, and SSRF-guarded external issuer fetches).
  - **Behavioural & Form Gate:** Ephemeral quantized interaction summaries (zero raw keystrokes/coordinates), HMAC-signed rotating honeypots, dwell timing, a11y/autofill/Tor safe mode, and single-use Form-Gate tokens (`/.edge/gate.js` + `/.edge/siteverify`).
  - **Dynamic Mitigations, Auth Bypass & Rate Limits:** Cluster-wide or per-domain rules (`asn`, `ja4`, `subnet`, `ip`, `country`, `ua_class`), declarative origin auth bypass, Tor exit policies, 1.5s mTLS-synced rate limits, and 1-click Under Attack Mode.
- **Halo AAA Identity & Access (`/halo` & per-site Halo tab):**
  - **Cryptographic Sessions & Tokens:** HMAC-SHA256 `v2` cookies (`__Host-` + `Secure` on HTTPS; automatic HTTP relaxation strictly scoped to loopback `.onion` when `allow_onion_http` is enabled), instant cluster-wide revocation via `session_epoch`, short-lived `ES256`/`EdDSA` JWTs (`X-Halo-JWT`) with zero-downtime key rotation, and single-use SHA-256 hashed reset/verify/invite/magic tokens.
  - **Passkeys, TOTP & Account Guards:** Stateless signed WebAuthn challenge cookies, monotonic `sign_count` clone detection, RFC 6238 TOTP `last_used_step` replay blocking, constant-time salted recovery codes, re-auth gated email changes, lockout guards preventing removal of a user's last active factor, scanner-safe magic link confirmation, and non-enumerating forgot/magic flows.
  - **CSP Nonces & SSRF-Safe Email Delivery:** Every Halo HTML response emits a fresh 16-byte CSP `script-src 'nonce-...'` with zero inline event handlers and sanitized custom CSS/templates; HTTP email providers (`ses`, `mailgun`, `resend`, `custom`) enforce CRLF header-injection blocking, non-following redirects, `64 KiB` response caps, and connect-time `net.Dialer.Control` SSRF/DNS-rebinding blocks.
  - **Leader Mutations:** Follower edge nodes forward Halo state writes to the Raft leader over cluster mTLS `POST /internal/halo/mutate` (`RequireClusterPeerCN`).
- **Hardened Response Headers:** Edge responses stamp HSTS, `X-Content-Type-Options: nosniff`, `X-Frame-Options`, and `Referrer-Policy` (overridable per site via `DomainConfig.security_headers`), and strip upstream `Server` and `X-Flaron-*` headers.

## 4. DNS & Sovereignty Protections

- **DNSSEC & DNS RRL:** Online ECDSA/Ed25519 zone signing with Compact NSEC3 and configurable per-IP UDP Response Rate Limiting (`RRL`) to mitigate DNS amplification. See [Authoritative DNS](dns.md).
- **Edge Sovereignty & Strict TLS Key Residency:** Restrict domains or entire DNS zones by country, continent, or node ID so excluded PoPs reject traffic (`451`), hold zero cached blobs, and **never receive TLS private keys**. See [Edge Sovereignty](sovereignty.md).

## 5. Admin Authentication, MFA, CSRF, CSP & RBAC

- **Native Passkeys & TOTP MFA (`/account` & `/login`):** Flaron Admin enforces strong authentication natively without depending on Halo or an external IdP:
  - **WebAuthn Passkeys:** Passwordless discoverable sign-in requires User Verification (`uv`), strict `AdminHost` RPID/Origin binding (ignoring untrusted forwarded host headers), monotonic `sign_count` clone detection, and single-use challenge replay guards.
  - **TOTP & Recovery Codes:** RFC 6238 TOTP (`±1` step) with Raft-persisted `totp_last_step` and atomic replay consumption, plus 8 salted constant-time single-use recovery codes.
  - **Forced Enrollment Policy (`admin_require_mfa`):** When enabled in **Settings (`/settings`)**, `ADMIN` accounts without a Passkey or TOTP device receive a strictly scoped 5-minute `__Host-mfa-pending` (`mfa_enroll`) cookie limited to enrollment endpoints only and bound to `session_epoch` and `password_fingerprint`. Deleting the last MFA factor is blocked while policy is active.
  - **Sensitive Re-Auth & Password Quality:** Changing/disabling MFA or regenerating recovery codes requires `current_password` (with lockout accounting) or a recent (`≤ 15 min`) `webauthn` + `uv` session. User passwords are checked via `pwstrength` (min 12 chars, strength `≥ 2`, offline breach list, rejecting user context).
  - **Break-Glass Recovery:** Admins can reset another user's MFA or revoke sessions in `/users`, or via CLI: `flaron user reset-mfa --username <user>`.
- **Session Cookies, Epoch Revocation & Key Rotation:** HttpOnly, Secure, SameSite=Strict HMAC-signed `__Host-session` cookies with configurable lifetime (`session_ttl_hours`), brute-force lockout (`auth_lockout_threshold` / `auth_lockout_minutes`), instant per-user revocation via `session_epoch` (`/account` → **Sign out other sessions** or `/users` → **Revoke Sessions**), and 1-click cluster-wide signing key rotation (`POST /api/v1/settings/rotate-session-key`).
- **CSRF Protection:** All mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) carrying `__Host-session` or `__Host-mfa-pending` require the `X-Flaron-Admin: 1` header (automatically sent by the SvelteKit SPA `api` client).
- **Hardened CSP:** Admin UI serves a strict Content Security Policy with exact inline-script SHA-256 hash, `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'none'`, and zero `'unsafe-eval'`.
- **RBAC & Scoped API Keys:** `ADMIN` (full cluster) vs. `OPERATOR` (restricted to `allowed_domains[]`) roles; API keys support `read`, `write`, `manage`, `admin`, `deploy_sites`, `halo_read`, and `halo_write` scopes, optional `allowed_sites[]`, and fetch-proxy host/size caps. Every login, join, and mutation is recorded in the persistent local audit log (`/audit`).
