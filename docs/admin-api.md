# Admin REST API

Flaron exposes a unified HTTP/JSON control-plane API for managing sites, backend origins, private origin CAs, authoritative DNS, 3-layer Edge Sovereignty, Comet media cache, Coraza WAF, Shield bot protection, Aurora edge rules, WASM Flares, Nebula static sites, Quasar object storage, Analytics reports, and cluster nodes.

> **Complete Machine-Readable Specification:** All **214 `/api/v1/` operations** (plus `/login`, `/logout`, and `/sse/cluster`) and 78 request/response schemas are formally documented in [openapi.yaml](openapi.yaml) (OpenAPI 3.1.0). Route parity against `internal/admin/handler.go` is enforced automatically in CI by `TestOpenAPIParity` in [internal/admin/openapi_parity_test.go](../internal/admin/openapi_parity_test.go).

---

## Base URLs

| Interface | Example Base URL | Transport & Access |
|---|---|---|
| Host-routed Admin HTTPS (`FLARON_ADMIN_HOST`) | `https://admin.example.com` | Public port `:443` with automatic TLS. Recommended for day-to-day CLI, CI/CD, and browser access. |
| Internal mTLS Admin & Peer port | `https://192.0.2.1:4648` | Cluster peer port `:4648`, gated by cluster peer IP allowlist (`cluster/allowed-peers`) and cluster mTLS where required. |

---

## Authentication

Flaron supports three authentication mechanisms depending on the endpoint:

| Mechanism | Header / Cookie | Intended Use |
|---|---|---|
| **Session Cookie** | `Cookie: __Host-session=<hmac-token>` | Interactive Admin UI and short-lived CLI sessions via `POST /login` (form fields `username` & `password`). |
| **API Key** | `X-API-Key: <key_id>.<secret>` | Automation, Terraform/CI pipelines, and scoped site deployments. Created via `POST /api/v1/keys` (plaintext secret returned once). |
| **Scoped DNS Token** | `Authorization: Bearer flaron_dns_...` (or `?token=...`) | Public DDNS (`GET/POST /api/v1/ddns/update`) and ACME DNS-01 (`POST /api/v1/ddns/acme/present`, `/cleanup`). Scoped to one zone, allowed hostnames, and allowed RR types. |

### Roles & Access Control (RBAC)

- **`admin`**: Full read/write access to all cluster resources, users, API keys, DNS, sovereignty, security, and settings.
- **`operator` / `user`**: Scoped to assigned `allowed_domains` (can manage sites, Shield, Cache Policy, Aurora, Secrets, KV, and Nebula within their domain list).
- **`deploy_sites` scope**: API keys with the `deploy_sites` scope can upload Nebula static site deployments without full admin privileges.

---

## Mandatory CSRF Header (`X-Flaron-Admin: 1`)

Every mutating Admin API request (`POST`, `PUT`, `PATCH`, `DELETE`) — **except** `POST /login` and the public token-authenticated `/api/v1/ddns/*` endpoints — **must** include:

```http
X-Flaron-Admin: 1
```

Requests missing this header are rejected with `403 Forbidden` to prevent cross-site request forgery regardless of whether you authenticate with a session cookie or an API key.

---

## Raft Leader Redirects (`307 Temporary Redirect`)

Flaron runs embedded Raft consensus across cluster voters.

- **Read requests (`GET`)** are served locally on any edge node.
- **Write requests (`POST`, `PUT`, `PATCH`, `DELETE`)** must commit on the Raft leader. If sent to a follower, Flaron responds with `307 Temporary Redirect` and a `Location` header pointing to the current leader.
- In `curl`, pass `-L --post307` (or target the leader directly) so the method, headers, and JSON body are preserved across the redirect.

---

## Rate Limits, Lockouts & Error Responses

- **Login brute-force lockouts**: Repeated failed logins trigger temporary per-account lockout (`429 Too Many Requests`). Admins can inspect or clear lockouts via `GET` / `DELETE /api/v1/users/{username}/lockout`.
- **DDNS & ACME token rate limits**: Public `/api/v1/ddns/*` endpoints enforce per-token and per-IP token-bucket limits (`429 Too Many Requests`).
- **Standard JSON error shape**:

```json
{
  "error": "human-readable error message"
}
```

| HTTP Status | Meaning |
|---|---|
| `200` / `201` | Request succeeded / resource created. |
| `307` | Follower redirected a write to the current Raft leader. |
| `400` | Invalid JSON payload, path parameter, or validation error. |
| `401` | Missing or invalid credentials / expired session. |
| `403` | Insufficient RBAC role/scope, or missing `X-Flaron-Admin: 1` header. |
| `404` | Target domain, zone, origin, pool, bucket, or node does not exist. |
| `409` | Conflict — resource already exists or cannot be deleted while referenced (for example, an origin, Comet profile, DNS pool, or sovereignty group still bound to a site/record). |
| `422` | Unprocessable Entity — Edge Sovereignty policy would leave zero compliant edge nodes (unless `force_empty_fleet: true` is explicitly set). |
| `429` | Rate limit exceeded or account temporarily locked out. |

---

## Quick `curl` Recipes

Export your base URL and API key once for the examples below:

```bash
export FLARON_URL="https://admin.example.com"
export FLARON_KEY="key_01abc.your-secret-token"
```

### 1. Verify Identity & Mint an API Key

```bash
# Check caller identity and RBAC role
curl -sS -H "X-API-Key: $FLARON_KEY" \
  "$FLARON_URL/api/v1/me"

# Create a scoped API key (plaintext key is returned once)
curl -sS -L --post307 -X POST \
  -H "X-API-Key: $FLARON_KEY" \
  -H "X-Flaron-Admin: 1" \
  -H "Content-Type: application/json" \
  -d '{"name":"ci-deploy","scopes":["deploy_sites"],"allowed_domains":["app.example.com"]}' \
  "$FLARON_URL/api/v1/keys"
```

### 2. Backend Origins & Private Origin CAs

```bash
# Create an HTTPS backend origin with strict TLS verification
curl -sS -L --post307 -X POST \
  -H "X-API-Key: $FLARON_KEY" \
  -H "X-Flaron-Admin: 1" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "app-primary",
    "address": "192.0.2.10:443",
    "scheme": "https",
    "sni": "origin.example.com",
    "tls_verify_mode": "strict",
    "ca_trust_policy": "system_and_cluster",
    "http_protocol": "auto"
  }' \
  "$FLARON_URL/api/v1/origins"

# List untrusted/rejected origin certificates observed across the fleet
curl -sS -H "X-API-Key: $FLARON_KEY" \
  "$FLARON_URL/api/v1/origin-cas/rejected"

# Promote an observed rejected CA to trusted and pin it to app-primary
curl -sS -L --post307 -X POST \
  -H "X-API-Key: $FLARON_KEY" \
  -H "X-Flaron-Admin: 1" \
  -H "Content-Type: application/json" \
  -d '{"name":"internal-root-ca","pin_origin_names":["app-primary"]}' \
  "$FLARON_URL/api/v1/origin-cas/rejected/<sha256-fingerprint>/trust"
```

### 3. Sites (Proxy Domains) & Bulk Updates

```bash
# Create a proxied site with WAF, caching, and Comet media cache enabled
curl -sS -L --post307 -X POST \
  -H "X-API-Key: $FLARON_KEY" \
  -H "X-Flaron-Admin: 1" \
  -H "Content-Type: application/json" \
  -d '{
    "domain": "app.example.com",
    "origin_name": "app-primary",
    "waf_enabled": true,
    "cache_enabled": true,
    "http3_enabled": "enabled",
    "compression_mode": "auto",
    "max_body_bytes": 104857600
  }' \
  "$FLARON_URL/api/v1/domains"

# Bulk-enable WAF across multiple sites
curl -sS -L --post307 -X POST \
  -H "X-API-Key: $FLARON_KEY" \
  -H "X-Flaron-Admin: 1" \
  -H "Content-Type: application/json" \
  -d '{"domains":["app.example.com","api.example.com"],"waf_enabled":true}' \
  "$FLARON_URL/api/v1/domains/bulk"
```

### 4. Authoritative DNS, DNSSEC, Failover Pools & DDNS / ACME

```bash
# Create a primary DNS zone with RRL enabled
curl -sS -L --post307 -X POST \
  -H "X-API-Key: $FLARON_KEY" \
  -H "X-Flaron-Admin: 1" \
  -H "Content-Type: application/json" \
  -d '{"zone":"example.com","role":"primary","rrl":{"enabled":true,"responses_per_second":20}}' \
  "$FLARON_URL/api/v1/dns/zones"

# Add an ALIAS (apex CNAME flattening) or standard A/AAAA/MX/TXT/SRV/CAA/HTTPS/TLSA record
curl -sS -L --post307 -X POST \
  -H "X-API-Key: $FLARON_KEY" \
  -H "X-Flaron-Admin: 1" \
  -H "Content-Type: application/json" \
  -d '{"name":"@","type":"ALIAS","ttl":300,"value":"lb.example.net"}' \
  "$FLARON_URL/api/v1/dns/zones/example.com/records"

# Enable online DNSSEC signing (ECDSAP256SHA256 + NSEC3) and retrieve DS records for your registrar
curl -sS -L --post307 -X PUT \
  -H "X-API-Key: $FLARON_KEY" \
  -H "X-Flaron-Admin: 1" \
  -H "Content-Type: application/json" \
  -d '{"enabled":true,"algorithm":"ECDSAP256SHA256","nsec3_enabled":true}' \
  "$FLARON_URL/api/v1/dns/zones/example.com/dnssec"

# Create a health-checked DNS failover pool
curl -sS -L --post307 -X POST \
  -H "X-API-Key: $FLARON_KEY" \
  -H "X-Flaron-Admin: 1" \
  -H "Content-Type: application/json" \
  -d '{
    "id": "web-failover",
    "mode": "failover",
    "probe_type": "https",
    "probe_path": "/healthz",
    "probe_interval_seconds": 15,
    "endpoints": [
      {"target":"192.0.2.10","priority":1,"weight":100,"enabled":true},
      {"target":"192.0.2.20","priority":2,"weight":100,"enabled":true}
    ]
  }' \
  "$FLARON_URL/api/v1/dns/pools"

# Public DDNS update using a scoped DNS token (no X-Flaron-Admin header required)
curl -sS -H "Authorization: Bearer flaron_dns_your-scoped-token" \
  "$FLARON_URL/api/v1/ddns/update?hostname=home.example.com&ip=auto&ttl=60"

# Public ACME DNS-01 TXT present (lego / Certbot / Caddy httpreq compatible)
curl -sS -X POST \
  -H "Authorization: Bearer flaron_dns_your-scoped-token" \
  -H "Content-Type: application/json" \
  -d '{"fqdn":"_acme-challenge.app.example.com.","value":"challenge-digest-token"}' \
  "$FLARON_URL/api/v1/ddns/acme/present"
```

### 5. 3-Layer Edge Sovereignty

```bash
# Preview compliant vs excluded edge PoPs before applying a jurisdiction policy
curl -sS -X POST \
  -H "X-API-Key: $FLARON_KEY" \
  -H "X-Flaron-Admin: 1" \
  -H "Content-Type: application/json" \
  -d '{
    "policy": {
      "mode": "allow_countries",
      "countries": ["AU", "NZ"],
      "strict_cert_residency": true,
      "strict_cache_residency": true,
      "blocked_http_status": 451
    }
  }' \
  "$FLARON_URL/api/v1/sovereignty/preview"

# Save a reusable sovereignty policy group
curl -sS -L --post307 -X POST \
  -H "X-API-Key: $FLARON_KEY" \
  -H "X-Flaron-Admin: 1" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "anz-only",
    "description": "Restrict GeoDNS, TLS private keys, and proxy execution to AU/NZ PoPs",
    "policy": {
      "mode": "allow_countries",
      "countries": ["AU", "NZ"],
      "strict_cert_residency": true,
      "strict_cache_residency": true
    }
  }' \
  "$FLARON_URL/api/v1/sovereignty/groups"
```

### 6. Comet Pull-Through Media Cache

```bash
# Create a Comet media cache profile
curl -sS -L --post307 -X POST \
  -H "X-API-Key: $FLARON_KEY" \
  -H "X-Flaron-Admin: 1" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "media-assets",
    "enabled": true,
    "path_prefixes": ["/media/", "/uploads/"],
    "default_ttl_seconds": 604800,
    "max_object_bytes": 52428800,
    "peer_shield": true,
    "ignore_query_string": true
  }' \
  "$FLARON_URL/api/v1/comet/profiles"

# Inspect fleet-wide Comet hit rate and egress savings
curl -sS -H "X-API-Key: $FLARON_KEY" \
  "$FLARON_URL/api/v1/comet/stats?node=all"

# Purge a domain's cached media across the entire cluster
curl -sS -L --post307 -X POST \
  -H "X-API-Key: $FLARON_KEY" \
  -H "X-Flaron-Admin: 1" \
  -H "Content-Type: application/json" \
  -d '{"domain":"app.example.com","prefix":"/media/"}' \
  "$FLARON_URL/api/v1/comet/purge"
```

### 7. Analytics Reports & CSV/JSON Export

```bash
# Fetch a structured 24-hour Analytics Report across all edge nodes
curl -sS -H "X-API-Key: $FLARON_KEY" \
  "$FLARON_URL/api/v1/analytics/report?from=24h&to=now&node=all"

# Download Top Sites breakdown as RFC 4180 CSV
curl -sS -H "X-API-Key: $FLARON_KEY" \
  "$FLARON_URL/api/v1/analytics/export?from=7d&to=now&node=all&format=csv&section=domains" \
  -o flaron-domains-7d.csv
```

### 8. Cluster Nodes, Persisted Drain & Global Settings

```bash
# Check Raft cluster leadership and voter status
curl -sS -H "X-API-Key: $FLARON_KEY" \
  "$FLARON_URL/api/v1/cluster/status"

# Persistently drain an edge node before maintenance
curl -sS -L --post307 -X POST \
  -H "X-API-Key: $FLARON_KEY" \
  -H "X-Flaron-Admin: 1" \
  -H "Content-Type: application/json" \
  -d '{"draining":true}' \
  "$FLARON_URL/api/v1/nodes/edge-syd-1/drain"
```

---

## API Subsystem Index (Full Spec in `openapi.yaml`)

| Tag in `openapi.yaml` | Scope |
|---|---|
| **Auth & Profile** | `/login`, `/login/passkey/*`, `/login/mfa/*`, `/logout`, `/api/v1/me`, `/api/v1/me/password`, `/api/v1/me/security`, `/api/v1/me/totp/*`, `/api/v1/me/passkeys/*`, `/api/v1/me/recovery-codes/regenerate`, `/api/v1/me/revoke-sessions`, `/api/v1/users*` (incl. `/reset-mfa`, `/revoke-sessions`), `/api/v1/keys*`, `/api/v1/audit` |
| **Sites & Domains** | `/api/v1/domains*` (Proxy config, Bulk toggle, Shield, Cache Policy, Cache Purge, Halo, Aurora rules & maps, Secrets, Spark/Plasma KV) |
| **Origins & Private CAs** | `/api/v1/origins*`, `/api/v1/origin-cas*` (trusted CAs, fleet rejected CAs, promote-and-pin) |
| **Authoritative DNS** | `/api/v1/dns/zones*`, `/records*`, `/dnssec*`, `/sync`, `/api/v1/dns/pools*`, `/api/v1/dns/rrl/stats`, `/api/v1/nameservers*`, `/api/v1/georouting` |
| **DDNS & ACME Tokens** | `/api/v1/dns/zones/{zone}/tokens*`, `/api/v1/ddns/update`, `/api/v1/ddns/acme/present`, `/api/v1/ddns/acme/cleanup` |
| **Edge Sovereignty** | `/api/v1/sovereignty/preview`, `/api/v1/sovereignty/groups*` |
| **TLS Certificates** | `/api/v1/certs*` (list, upload PEM, renew, bulk-renew, renewal locks, key residency summary) |
| **Comet Media Cache** | `/api/v1/comet/profiles*`, `/api/v1/comet/stats`, `/api/v1/comet/purge` |
| **Analytics & Reports** | `/api/v1/analytics`, `/api/v1/analytics/report`, `/api/v1/analytics/export` |
| **Security & WAF** | `/api/v1/waf*`, `/api/v1/shield/privacypass*`, `/api/v1/security/summary`, `/api/v1/security/events`, `/api/v1/security/mitigations*` |
| **Halo Identity & Access** | `/api/v1/halo/realms*` (CRUD, `/keys/rotate`, `/jwks`, `/templates/preview`, `/users*`, `/revoke`, `/reset-mfa`, `/tokens*`), `/api/v1/halo/email-providers*` (CRUD, `/test`), `/api/v1/halo/audit` |
| **Tor & Onion Services** | `/api/v1/tor/services*`, `/api/v1/tor/status` |
| **Flares (WASM)** | `/api/v1/flares*` (deploy, update, enable, disable, delete) |
| **Nebula Static Sites** | `/api/v1/nebula/*`, `/api/v1/sites/{domain}/*` (tarball deploy, status, hits, overlay config, purge, retention GC) |
| **Quasar Object Storage** | `/api/v1/quasar/buckets*`, `/objects*`, `/api/v1/quasar/settings` (registered when Quasar is enabled) |
| **Cluster, Nodes & Settings** | `/sse/cluster`, `/api/v1/cluster/*`, `/api/v1/edges*`, `/api/v1/nodes/{id}/drain`, `/api/v1/node/drain`, `/api/v1/settings*` |

---

## Appendix: Internal mTLS `:4648` Peer & Utility Endpoints

In addition to hosting `/api/v1/*`, each Flaron node exposes internal peer-to-peer, health, and telemetry endpoints on the internal admin/peer listener (`:4648` by default, defined in `cmd/flaron/main.go`). Peer-only endpoints are protected by cluster mTLS and/or the peer IP allowlist and are **not** intended for external API clients.

### Cluster & Fan-Out Peer Endpoints

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/internal/join` | Join a new edge node into the Raft cluster (authenticated with cluster join secret). |
| `POST` | `/internal/cluster/register` | Register or refresh edge node metadata (region, coordinates, public IPs, status) on the leader. |
| `POST` | `/internal/cache/purge` | Receive a fan-out RAM cache purge instruction for a domain. |
| `GET`, `POST` | `/internal/node/drain` | Read or toggle local node drain state from a peer or local automation. |
| `GET` | `/internal/analytics` | Return this node's local analytics buckets for cluster-wide leader fan-out aggregation. |
| `GET` | `/internal/security/events` | Return this node's local Shield/WAF security events for fleet fan-out. |
| `GET` | `/internal/security/summary` | Return this node's local Shield/WAF summary counters for fleet fan-out. |
| `POST` | `/internal/ratelimit/deltas` | Receive gossiped Shield rate-limit counter deltas from cluster peers. |
| `GET` | `/internal/origin-cas/rejected` | Return untrusted origin certificates observed locally by this node. |
| `DELETE` | `/internal/origin-cas/rejected/{fingerprint}` | Clear a locally cached rejected origin certificate entry after promotion or dismissal. |
| `GET`, `HEAD` | `/internal/comet/blob` | Comet peer-shield fetch: serve a cached media blob to a sibling edge node before falling back to origin. |
| `GET` | `/internal/comet/stats` | Return local Comet disk-cache counters and disk usage for fleet fan-out. |
| `POST` | `/internal/comet/purge` | Purge local Comet disk-cache blobs by domain/prefix/key on fan-out. |
| `GET` | `/internal/dns/rrl-stats` | Return local authoritative DNS RRL counters for fleet fan-out. |
| `POST` | `/internal/certs/{domain}/issue` | **ACME Sovereignty**: leader delegates ACME certificate issuance to a compliant in-region edge node so private keys are generated inside the allowed jurisdiction. |
| `POST` | `/internal/acme/dns-challenge` | **ACME Sovereignty**: delegated edge node requests the Raft leader to publish/clean up the temporary `_acme-challenge` TXT record during DNS-01 issuance. |
| `POST` | `/internal/spark/migrate` | Migrate Spark local KV entries for a domain between nodes. |
| `POST` | `/internal/halo/mutate` | Forward Halo AAA Raft mutations (users, tokens, session epochs, passkey sign counts, TOTP steps) from follower edges to the Raft leader over cluster mTLS. |
| `GET`, `PUT`, `DELETE` | `/internal/tor/keys/{id}` | Sovereignty-enforced encrypted v3 `.onion` private-key distribution between compliant cluster peers. |
| `GET` | `/internal/tor/status` | Return local Tor ControlPort status and exit-list stats for fleet fan-out. |

### Certificate Distribution Endpoints

| Method | Path | Purpose |
|---|---|---|
| `PUT` | `/certs/{domain}` | Push an updated TLS certificate bundle from the issuing node to compliant peers (respects `strict_cert_residency`). |
| `GET` | `/certs/{domain}` | Pull a TLS certificate bundle from a peer node (enforces Edge Sovereignty residency rules). |
| `GET` | `/certs/{domain}/fingerprint` | Compare SHA-256 certificate fingerprints to skip redundant syncs. |

### Health, Metrics & Edge Utility Endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | Node liveness/readiness check (returns `503` when node is draining). |
| `GET` | `/metrics` | Prometheus-format node metrics (`flaron_*`, Go runtime, Raft, DNS, proxy, cache, Comet). |
| `GET`, `POST` | `/speed/*` | Built-in edge speed-test endpoints (when enabled). |
| `POST`, `OPTIONS` | `/probe/report` | RUM latency probe beacon ingestion for GeoDNS routing quality. |
| `GET`, `POST` | `/webrtc/probe`, `/webrtc/health` | WebRTC latency probe signaling and health check. |
| `POST` | `/fetch` | Internal peer fetch helper used by WASM Flares / edge tooling when permitted. |
