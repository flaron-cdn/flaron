---
title: "Admin API Reference"
description: "Complete API reference for Flaron's admin interface: all endpoints, authentication, request/response examples."
difficulty: "intermediate"
tags:
  - "api"
  - "admin"
  - "reference"
---

# Admin API Reference

Flaron's admin API runs on port 4648 (the internal HTTP server). It provides endpoints for managing domains, DNS zones, certificates, cluster operations, and analytics.

## Authentication

All API endpoints (except login and health) require authentication via one of two methods.

### Session Cookie

Log in via the `/login` endpoint to receive a signed session cookie:

```bash
curl -X POST http://localhost:4648/login \
  -d "username=admin&password=your-password" \
  -c cookies.txt
```

The server sets a `__Host-session` cookie (HMAC-SHA256 signed, 4-hour TTL). Include it on subsequent requests:

```bash
curl http://localhost:4648/api/v1/domains -b cookies.txt
```

### API Key

Send an API key in the `X-API-Key` header in `key_id.secret` format:

```bash
curl http://localhost:4648/api/v1/domains \
  -H "X-API-Key: k_abc123.your-secret-here"
```

API keys inherit the owning user's domain permissions and are scoped to `read`, `write`, or `admin` access.

### CSRF Protection

All mutating requests (POST, PUT, DELETE) **must** include the custom header:

```
X-Flaron-Admin: 1
```

This applies to both session cookie auth and API key auth. Requests without this header receive `403 Forbidden` with the message "CSRF header required".

This header cannot be set by cross-origin HTML forms, preventing CSRF attacks. GET, HEAD, and OPTIONS requests are exempt.

> [!IMPORTANT]
> If you're using API keys programmatically, include `-H "X-Flaron-Admin: 1"` on every POST, PUT, and DELETE request. This is easy to miss; the 403 response does not mention authentication, only the missing CSRF header.

### Rate Limiting

- **API rate limit:** 20 requests per minute per user (sliding window). Exceeding returns `429 Too Many Requests` with a `Retry-After: 60` header.
- **Auth lockout:** 10 consecutive login failures lock the account for 15 minutes.

## Endpoints

### Auth

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/login` | None | Login page (HTML) |
| POST | `/login` | None | Authenticate and set session cookie |
| POST | `/logout` | Session | Clear session cookie |

#### POST /login

Authenticate with username and password.

**Request:**

```bash
curl -X POST http://localhost:4648/login \
  -d "username=admin&password=your-password" \
  -c cookies.txt
```

**Success:** Sets `__Host-session` cookie and redirects to `/dashboard` (or returns JSON for API clients).

**Failure:** Returns `401 Unauthorized` with a generic error message. No user enumeration: invalid usernames receive the same response timing as invalid passwords.

---

### Domains

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| GET | `/api/v1/domains` | read | List proxy domains |
| POST | `/api/v1/domains` | write | Create or update a domain |
| DELETE | `/api/v1/domains/{domain}` | write | Delete a domain |

#### GET /api/v1/domains

List all proxy domains the authenticated user has access to.

```bash
curl http://localhost:4648/api/v1/domains \
  -H "X-API-Key: k_abc123.secret"
```

**Response:**

```json
[
  {
    "domain": "app.example.com",
    "origin": "203.0.113.10",
    "websocket": false,
    "waf_enabled": true,
    "cache_enabled": true,
    "probe_inject": true,
    "max_body_size": "10MB"
  }
]
```

Results are filtered by the authenticated user's `allowed_domains`. Admin users see all domains.

#### POST /api/v1/domains

Create or update a proxy domain. This is a write operation that proposes a `CONFIG_UPDATE` entry to the Raft log.

```bash
curl -X POST http://localhost:4648/api/v1/domains \
  -H "Content-Type: application/json" \
  -H "X-Flaron-Admin: 1" \
  -H "X-API-Key: k_abc123.secret" \
  -d '{
    "domain": "blog.example.com",
    "origin": "203.0.113.10",
    "websocket": false,
    "waf_enabled": true,
    "cache_enabled": true,
    "probe_inject": true,
    "max_body_size": "10MB"
  }'
```

**Success:** `200 OK`. Domain config replicated to all nodes via Raft.

**Non-leader:** `307 Temporary Redirect` to the current leader's admin address. The client should follow the redirect.

When a new domain is created, Flaron automatically:
- Creates GeoDNS A/AAAA records for the domain
- Issues a self-signed TLS certificate (HTTPS works immediately)
- Begins ACME DNS-01 issuance for a Let's Encrypt certificate

#### DELETE /api/v1/domains/{domain}

Remove a domain from the config store.

```bash
curl -X DELETE http://localhost:4648/api/v1/domains/blog.example.com \
  -H "X-Flaron-Admin: 1" \
  -H "X-API-Key: k_abc123.secret"
```

**Success:** `200 OK`. Domain removed via Raft `DOMAIN_DELETE` entry.

---

### DNS Zones

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| GET | `/api/v1/dns/zones` | read | List DNS zones |
| POST | `/api/v1/dns/zones` | write | Create or update a zone |
| DELETE | `/api/v1/dns/zones/{zone}` | admin | Delete a zone and all its records |
| GET | `/api/v1/dns/zones/{zone}/records` | read | List records for a zone |
| POST | `/api/v1/dns/zones/{zone}/records` | write | Create or update a record |
| DELETE | `/api/v1/dns/zones/{zone}/records/{name}/{type}` | write | Delete a record |

#### GET /api/v1/dns/zones

List all DNS zones the authenticated user has access to.

```bash
curl http://localhost:4648/api/v1/dns/zones \
  -H "X-API-Key: k_abc123.secret"
```

**Response:**

```json
[
  {
    "zone": "example.com",
    "soa": {
      "primary_ns": "ns1.example.com",
      "admin_email": "admin.example.com",
      "serial": 2026040401,
      "refresh": 3600,
      "retry": 900,
      "expire": 604800,
      "minimum": 300
    }
  }
]
```

#### POST /api/v1/dns/zones

Create or update a DNS zone via Raft `DNS_ZONE_CHANGE` entry.

```bash
curl -X POST http://localhost:4648/api/v1/dns/zones \
  -H "Content-Type: application/json" \
  -H "X-Flaron-Admin: 1" \
  -H "X-API-Key: k_abc123.secret" \
  -d '{
    "zone": "example.com",
    "primary_ns": "ns1.example.com",
    "admin_email": "admin@example.com",
    "ttl": 300
  }'
```

#### DELETE /api/v1/dns/zones/{zone}

Delete a DNS zone and all its records. Admin role required.

```bash
curl -X DELETE http://localhost:4648/api/v1/dns/zones/example.com \
  -H "X-Flaron-Admin: 1" \
  -H "X-API-Key: k_abc123.secret"
```

**Success:** `200 OK`. Zone and all associated records removed from the config store.

Returns `404` if the zone does not exist.

> [!WARNING]
> This deletes the zone **and all its DNS records**. This cannot be undone. Ensure you have a backup or export of the zone data before deleting.

#### GET /api/v1/dns/zones/{zone}/records

List all records for a specific zone.

```bash
curl http://localhost:4648/api/v1/dns/zones/example.com/records \
  -H "X-API-Key: k_abc123.secret"
```

**Response:**

```json
[
  {
    "name": "@",
    "type": "A",
    "ttl": 300,
    "value": "198.51.100.1"
  },
  {
    "name": "@",
    "type": "MX",
    "ttl": 300,
    "priority": 10,
    "exchange": "mail.example.com."
  },
  {
    "name": "www",
    "type": "CNAME",
    "ttl": 300,
    "value": "example.com."
  }
]
```

For MX records, use `priority` and `exchange` fields. For SRV records, use `priority`, `weight`, `port`, and `target`. For all other record types (A, AAAA, CNAME, TXT, NS), use the `value` field.

#### POST /api/v1/dns/zones/{zone}/records

Create or update a DNS record via Raft `DNS_RECORD_CHANGE` entry.

```bash
curl -X POST http://localhost:4648/api/v1/dns/zones/example.com/records \
  -H "Content-Type: application/json" \
  -H "X-Flaron-Admin: 1" \
  -H "X-API-Key: k_abc123.secret" \
  -d '{
    "name": "mail",
    "type": "A",
    "ttl": 300,
    "value": "203.0.113.20"
  }'
```

#### DELETE /api/v1/dns/zones/{zone}/records/{name}/{type}

Delete a DNS record. Internally, this sends a `DNS_RECORD_CHANGE` with empty value/rdata fields, which the FSM interprets as a deletion.

```bash
curl -X DELETE http://localhost:4648/api/v1/dns/zones/example.com/records/old-host/A \
  -H "X-Flaron-Admin: 1" \
  -H "X-API-Key: k_abc123.secret"
```

---

### Cluster Management

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| POST | `/api/v1/cluster/transfer-leadership` | admin | Transfer Raft leadership to another node |
| POST | `/api/v1/cluster/remove-voter` | admin | Remove a node from the Raft voter list |

#### POST /api/v1/cluster/transfer-leadership

Trigger a Raft leadership transfer. The current leader hands off to another voter.

```bash
curl -X POST http://localhost:4648/api/v1/cluster/transfer-leadership \
  -H "X-Flaron-Admin: 1" \
  -H "X-API-Key: k_abc123.secret"
```

**Success:** `200 OK`. Leadership transferred. The new leader is elected within seconds.

Use this before planned shutdowns or to rebalance the leader to a preferred geographic location.

#### POST /api/v1/cluster/remove-voter

Remove a node from the Raft voter list. Use this when permanently decommissioning a node.

```bash
curl -X POST 'http://localhost:4648/api/v1/cluster/remove-voter?id=edge-3' \
  -H "X-Flaron-Admin: 1" \
  -H "X-API-Key: k_abc123.secret"
```

The `id` query parameter is the node ID to remove.

> [!WARNING]
> Removing a voter reduces the cluster's fault tolerance. Verify quorum math before removing: `(remaining voters) / 2 + 1` must still be achievable with your running nodes.

---

### Users (admin only)

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| GET | `/api/v1/users` | admin | List all users |
| POST | `/api/v1/users` | admin | Create a user |
| PUT | `/api/v1/users/{username}` | admin | Update a user (password, role, allowed_domains) |
| DELETE | `/api/v1/users/{username}` | admin | Delete a user and revoke all their API keys |

#### POST /api/v1/users

Create a new user account.

```bash
curl -X POST http://localhost:4648/api/v1/users \
  -H "Content-Type: application/json" \
  -H "X-Flaron-Admin: 1" \
  -H "X-API-Key: k_abc123.secret" \
  -d '{
    "username": "operator1",
    "password": "secure-12-char-pw",
    "role": "OPERATOR",
    "allowed_domains": ["app.example.com", "blog.example.com"]
  }'
```

Passwords are checked against a breached password list (embedded top-100K) at creation time. Minimum 12 characters.

The `role` field must be uppercase: `"ADMIN"` (full access, user management) or `"OPERATOR"` (domain-scoped access only). Note: the YAML import config accepts lowercase (`admin`/`operator`) but the API requires uppercase.

#### PUT /api/v1/users/{username}

Update an existing user. All fields are optional; omit any field to leave it unchanged.

```bash
curl -X PUT http://localhost:4648/api/v1/users/operator1 \
  -H "Content-Type: application/json" \
  -H "X-Flaron-Admin: 1" \
  -H "X-API-Key: k_abc123.secret" \
  -d '{"allowed_domains": ["*.example.com"]}'
```

Password changes are also checked against the breached password list.

---

### API Keys

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| GET | `/api/v1/keys` | read | List API keys (own keys; admin sees all) |
| POST | `/api/v1/keys` | write | Create an API key (scoped to own user) |
| DELETE | `/api/v1/keys/{id}` | write | Revoke an API key (own keys; admin can revoke any) |

#### POST /api/v1/keys

Create a new API key. The plaintext secret is returned once and never stored.

```bash
curl -X POST http://localhost:4648/api/v1/keys \
  -H "Content-Type: application/json" \
  -H "X-Flaron-Admin: 1" \
  -H "X-API-Key: k_abc123.secret" \
  -d '{"description": "CI deploy key", "scope": "write"}'
```

**Response:**

```json
{
  "key_id": "k_xyz789",
  "secret": "generated-secret-shown-once",
  "description": "CI deploy key",
  "scope": "write"
}
```

> [!WARNING]
> Copy the `secret` immediately. It is never shown again and cannot be retrieved.

---

### Certificates

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| GET | `/api/v1/certs` | read | List certificates and expiry (filtered by user's allowed_domains) |
| POST | `/api/v1/certs/{domain}/renew` | admin | Force immediate certificate renewal for a domain |

#### GET /api/v1/certs

```bash
curl http://localhost:4648/api/v1/certs \
  -H "X-API-Key: k_abc123.secret"
```

---

### Edges

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| GET | `/api/v1/edges` | read | List edge nodes with status, location, and role |

---

### WAF

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| POST | `/api/v1/waf/reload` | admin | Hot-reload WAF rules without binary restart |

---

### Settings (admin only)

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| GET | `/api/v1/settings` | admin | Get global settings |
| PUT | `/api/v1/settings` | admin | Update global settings |

#### GET /api/v1/settings

Returns the current global configuration.

```bash
curl http://localhost:4648/api/v1/settings \
  -H "X-API-Key: k_abc123.secret"
```

**Response:**

```json
{
  "admin_email": "admin@example.com",
  "default_ttl": 300,
  "default_max_body_bytes": 10485760,
  "proxy_timeout_seconds": 30,
  "session_ttl_hours": 4,
  "admin_rate_limit": 20,
  "auth_lockout_threshold": 10,
  "auth_lockout_minutes": 15,
  "speed_probe_interval_seconds": 300,
  "health_check_interval_seconds": 30,
  "metrics_rollup_interval_seconds": 60,
  "webrtc_session_timeout_seconds": 30,
  "fetch_proxy_max_response_bytes": 52428800,
  "acme_staging": false
}
```

#### PUT /api/v1/settings

Update global settings via Raft `GLOBAL_SETTINGS_UPDATE` entry. All fields are required; the entire settings object is replaced.

```bash
curl -X PUT http://localhost:4648/api/v1/settings \
  -H "Content-Type: application/json" \
  -H "X-Flaron-Admin: 1" \
  -H "X-API-Key: k_abc123.secret" \
  -d '{
    "admin_email": "admin@example.com",
    "default_ttl": 300,
    "proxy_timeout_seconds": 30,
    "session_ttl_hours": 4,
    "admin_rate_limit": 20,
    "acme_staging": false
  }'
```

> [!NOTE]
> The session signing key is preserved automatically and cannot be overwritten through this endpoint. To rotate session signing keys, use the Raft config store directly.

---

### Analytics

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| GET | `/api/v1/analytics` | read | Query analytics buckets |
| GET | `/api/v1/cluster/status` | read | Cluster health, Raft state, leader, peers |

#### GET /api/v1/analytics

Query pre-aggregated analytics data.

```bash
curl 'http://localhost:4648/api/v1/analytics?from=2026-04-03T00:00:00Z&to=2026-04-04T00:00:00Z&tier=2' \
  -H "X-API-Key: k_abc123.secret"
```

**Query parameters:**

| Parameter | Format | Description |
|-----------|--------|-------------|
| `from` | RFC 3339 | Start of time range |
| `to` | RFC 3339 | End of time range |
| `tier` | Integer (0-3) | Granularity tier: 0 = 1 min, 1 = 5 min, 2 = 1 hour, 3 = 1 day |

**Response:**

```json
[
  {
    "timestamp": "2026-04-03T12:00:00Z",
    "requests": [1200, 50, 30, 5],
    "bytes_in": 5242880,
    "bytes_out": 104857600,
    "cache_hits": 800,
    "cache_misses": 350,
    "cache_bypasses": 50,
    "waf_blocks": 5,
    "domains": {
      "app.example.com": 900,
      "blog.example.com": 300
    },
    "countries": {
      "AU": 500,
      "US": 400,
      "DE": 300
    }
  }
]
```

The `requests` array contains counts by HTTP status group: `[2xx, 3xx, 4xx, 5xx]`.

---

### Operational Endpoints

These endpoints do not require authentication.

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Cluster and node health |
| GET | `/metrics` | Prometheus metrics |

#### GET /health

Returns node health, Raft state, and subsystem status.

```bash
curl -s localhost:4648/health | jq .
```

```json
{
  "status": "healthy",
  "raft": {
    "state": "Leader",
    "voters": 5,
    "leader": "edge-1",
    "term": 42,
    "last_index": 1337
  }
}
```

The `status` field is:
- `healthy`: node is a Leader or Follower with a known leader
- `degraded`: node is in Candidate state (election in progress) or Shutdown state

#### GET /metrics

Prometheus-format metrics for all subsystems.

```bash(no-numbers)
curl -s localhost:4648/metrics
```

Returns standard Prometheus exposition format with metrics for DNS queries, proxy requests, cache hit rates, WAF blocks, Raft state, certificate expiry, and more.

---

### Internal Endpoints

These endpoints are used for inter-node communication and are not intended for direct use.

| Method | Path | Description |
|--------|------|-------------|
| POST | `/internal/join` | Cluster join handler (used by `flaron join`) |
| POST | `/internal/cluster/register` | Edge-node self-registration (mTLS authenticated, followers 307-redirect to leader) |
| GET | `/certs/{domain}` | Certificate pull endpoint (mTLS authenticated) |

#### POST /internal/cluster/register

Called by each node at startup to register itself in the cluster's edge-node registry. Every node serves this endpoint: the leader applies the registration via Raft, followers return a 307 redirect to the current leader's internal address. Requires a valid cluster-CA-signed peer certificate (mTLS). The peer certificate's CN (with `.flaron.internal` suffix stripped) must match the `node_id` in the request body, so a certificate issued to `edge-syd.flaron.internal` may only register `node_id=edge-syd`.

Operators do not invoke this endpoint directly. Each node's startup loop calls it automatically. Documented here for debugging and observability.

**Request body:**

```json
{
  "node_id": "edge-syd",
  "location": "sydney",
  "public_ip": "203.0.113.10",
  "public_ipv6": "2001:db8::10",
  "continent": "OC",
  "country": "AU",
  "raft_address": "203.0.113.10:4647"
}
```

**Required fields:** `node_id`, `public_ip`. Other fields are optional.

**Validation:**
- All string fields are trimmed of surrounding whitespace before validation
- `node_id` ≤ 64 chars, must match peer cert CN after suffix strip
- `public_ip` must be a valid IP literal
- `public_ipv6` (if present) must be a valid IPv6 address (not IPv4)
- IP fields (`public_ip`, `public_ipv6`) ≤ 45 chars (IPv4-mapped IPv6 length)
- Text fields (`location`, `continent`, `country`, `raft_address`) ≤ 128 chars
- Body size limit: 4 KiB

**Responses:**
- `200`: registered (leader applied `NODE_JOIN` entry via Raft)
- `307`: follower redirects to leader's internal HTTP address
- `400`: invalid JSON or validation failure (`invalid_public_ip`, `node_id_too_long`, etc.)
- `403`: `client_certificate_required` or `cn_node_id_mismatch`
- `409`: `node_id_cn_conflict`. An existing registration for this `node_id` was made by a different cert CN. Legacy entries with an empty `cert_cn` (pre-v1.1.4 data) accept any re-registration and become locked to that CN thereafter.
- `500`: `apply_failed`. Raft apply error on the leader (details logged, not returned on the wire)
- `503`: `no_leader`. Follower has no known leader to redirect to

---

## Error Responses

| Status | Meaning |
|--------|---------|
| `307` | Not the Raft leader, follow redirect to leader |
| `400` | Bad request (malformed JSON, missing fields, body too large) |
| `401` | Authentication required or invalid credentials |
| `404` | Resource not found or user lacks domain access (no existence leak) |
| `429` | Rate limit exceeded, check `Retry-After` header |
| `503` | Cluster not ready (initializing, no quorum) |

> [!NOTE]
> Domain access failures return `404 Not Found` rather than `403 Forbidden` to prevent leaking the existence of domains the user doesn't have access to.

## Write Operations and Leader Forwarding

All mutating API calls (POST, PUT, DELETE on config data) must be processed by the Raft leader. If you send a write request to a follower, it returns `307 Temporary Redirect` pointing to the leader's admin address. Most HTTP clients follow redirects automatically.

If the cluster has no leader (quorum lost), write operations return `503 Service Unavailable`.
