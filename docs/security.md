---
title: "Security"
description: "Flaron's security model: mTLS cluster communication, certificate management, WAF, admin authentication, and encrypted storage."
difficulty: "intermediate"
tags:
  - "security"
  - "mtls"
  - "waf"
  - "certificates"
  - "authentication"
---

# Security

Flaron handles TLS termination, proxies traffic, and manages private keys for dozens of domains. Security is built into every layer: inter-node communication, certificate storage, admin access, and request filtering.

## Cluster CA and mTLS

All inter-node communication is authenticated with mutual TLS using a private cluster CA.

### How It Works

1. You generate a self-signed cluster CA (once, at cluster creation)
2. Each node gets a unique certificate signed by that CA
3. Every connection between nodes requires both sides to present a valid cluster-CA-signed certificate
4. Connections from anything without a valid cert are rejected at the TLS handshake

### Setting Up the Cluster CA

Generate the CA key and certificate:

```bash
openssl genrsa -out ca.key 4096
openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 \
  -out ca.crt -subj "/CN=Flaron Cluster CA"
```

Generate a certificate for each node:

```bash
openssl genrsa -out edge-1.key 4096

openssl req -new -key edge-1.key -out edge-1.csr \
  -subj "/CN=edge-1.flaron.internal"

openssl x509 -req -in edge-1.csr \
  -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out edge-1.crt -days 365 -sha256

rm edge-1.csr
```

Deploy to each node:

| File | Path | Purpose |
|------|------|---------|
| `ca.crt` | `/etc/flaron/ca.crt` | Cluster CA certificate (all nodes get the same one) |
| `edge-1.crt` | `/etc/flaron/node.crt` | This node's certificate |
| `edge-1.key` | `/etc/flaron/node.key` | This node's private key |

> [!IMPORTANT]
> Keep the CA private key (`ca.key`) secure and offline. It is only needed when issuing certificates for new nodes. It should never be deployed to any cluster node.

### Raft Transport Security

The Raft transport on port 4647 enforces:

- TLS 1.3 only
- Cipher suites: `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`
- Client authentication: `RequireAndVerifyClientCert`
- Trust anchor: cluster CA certificate

No node can join the cluster or participate in Raft consensus without a valid cluster-CA-signed certificate.

### Adding a New Node

Adding a node is a deliberate admin action. There is no automatic or dynamic discovery:

1. Generate and sign a node certificate with the cluster CA. The certificate CN must be `<node-id>.flaron.internal` (e.g., `edge-syd.flaron.internal`).
2. Deploy the cert, key, and CA cert to the new node
3. Start the node with `FLARON_PEERS` pointing to existing peers

This prevents unauthorized nodes from joining the cluster even if they have network access to port 4647.

### Edge-Node Self-Registration

At startup, each node registers itself in the cluster's edge-node registry via `POST /internal/cluster/register`. This endpoint enforces:

- **mTLS required**: requests without a valid cluster-CA-signed peer certificate receive `403 client_certificate_required`
- **CN must match node_id**: the peer cert CN (after stripping `.flaron.internal` suffix) must equal the `node_id` in the request body. Otherwise `403 cn_node_id_mismatch`.
- **CN conflict protection**: if an existing registry entry has a different `cert_cn`, the registration is rejected with `409 node_id_cn_conflict`. A legacy entry with empty `cert_cn` or a matching `cert_cn` may be re-registered.
- **Input validation**: `public_ip` must parse as an IP literal; `public_ipv6` (if set) must be a valid IPv6 address. Field length caps prevent log injection and FSM bloat. Body size limit: 4 KiB.

The `cert_cn` field on `EdgeNode` records the registering node's cert CN. This provides a durable identity binding that survives restarts. A different cert cannot steal an existing `node_id` without admin intervention (cluster CA re-signing).

## Certificate Management

Flaron manages TLS certificates for all proxied domains: issuance, renewal, distribution, and encrypted storage.

### ACME DNS-01 Flow

Certificate issuance uses DNS-01 challenges. Since Flaron **is** the authoritative DNS server, no external DNS API is needed:

1. The Raft leader detects a domain needs a certificate (new domain, or cert expiring within 30 days)
2. The leader proposes a `CertRenewalLock` via Raft, so other nodes see the lock and skip this domain
3. The leader runs the ACME DNS-01 challenge:
   - Requests a challenge token from Let's Encrypt
   - Writes a `_acme-challenge` TXT record via Raft (all nodes serve it immediately)
   - Tells Let's Encrypt to verify (Let's Encrypt queries Flaron's DNS directly)
   - Receives the signed certificate
4. The leader publishes cert metadata (domain, expiry, SANs, SHA-256 fingerprint) via Raft
5. The leader pushes the cert + private key to each peer via the mTLS channel
6. Each peer verifies the SHA-256 fingerprint against the Raft metadata
7. Each peer encrypts and stores the cert locally
8. The leader releases the renewal lock and cleans up the challenge TXT record

### Why Private Keys Are NOT in the Raft Log

Raft logs are designed to be copied, snapshotted, and replicated, which is exactly what you don't want for key material. A single Raft snapshot would contain every domain's private key.

Instead:
- **Metadata** (domain, expiry, fingerprint) goes through Raft, so all nodes know what certs exist
- **Key material** is distributed out-of-band via the authenticated mTLS channel
- The SHA-256 fingerprint in Raft lets any node verify that what it received is authentic

### Encrypted Storage

Domain private keys are encrypted at rest on each node using NaCl secretbox (XSalsa20-Poly1305). The encryption key is derived from `FLARON_NODE_SECRET` via SHA-256.

Each node has its own secret. Compromising one node's secret doesn't decrypt another node's cert store.

The Raft snapshot file contains NO key material. It is safe to copy, back up, or inspect.

### Cert Pull on Startup

When a node starts and finds it's missing certificates that Raft metadata says should exist, it requests them from a peer via the mTLS channel. Same fingerprint verification. This handles:

- Cold starts after data loss
- New nodes joining the cluster

### Renewal Timing

Flaron renews certificates 30 days before expiry. This provides a 30-day window to resolve any issues (network partitions, ACME outages, rate limits) before the certificate actually expires.

If ACME issuance fails, the leader retries with exponential backoff: 1 hour, 2 hours, 4 hours, up to 24 hours.

### Self-Signed Fallback

When a domain is first created, Flaron immediately generates a self-signed certificate so HTTPS works right away. The ACME subsystem replaces it with a Let's Encrypt certificate on the next renewal cycle (typically within minutes).

## WAF (Web Application Firewall)

Flaron embeds Coraza v3, a Go implementation of the ModSecurity engine, with OWASP Core Rule Set (CRS) v4.

### Configuration

WAF is configured per domain:

| Setting | Description |
|---------|-------------|
| `waf_enabled` | Enable or disable WAF for this domain |
| `waf_paranoia_level` | CRS paranoia level (1-4). Higher = stricter, more false positives. |
| `waf_detection_only` | Log matches but don't block requests |

### Request Inspection

The WAF runs first in the middleware chain, before cache and proxy:

1. Look up the domain's WAF config
2. If WAF disabled or domain unknown, pass through
3. If WebSocket upgrade, bypass (Coraza doesn't support WebSocket inspection)
4. Inspect: connection info, URI, query params, headers, request body
5. If a rule matches and not in detection-only mode, block with the rule's interruption status
6. If detection-only, log the match but allow the request through

### Fault Isolation

A panic in WAF processing is caught by `recover()` in the HTTP handler. The request returns a 500, but the binary keeps running. DNS, other HTTP requests, and all other subsystems are unaffected.

### Hot Reload

WAF rules can be reloaded without restarting the binary. The `Reload()` method rebuilds the Coraza engine and swaps it under a write lock. Existing in-flight requests complete with the old engine.

### Audit Logging

WAF matches are logged as structured JSON:

| Field | Description |
|-------|-------------|
| `timestamp` | When the match occurred |
| `domain` | Which domain was targeted |
| `client_ip` | Source IP of the request |
| `rule_id` | CRS rule that matched |
| `severity` | Rule severity level |
| `action` | `deny` or `log` (detection-only mode) |
| `uri` | Request URI |
| `matched_data` | What triggered the rule |

## Admin Authentication

### Password Authentication

- Passwords are hashed with bcrypt (cost 12+)
- Minimum password length: 12 characters
- **Breached password check:** Passwords are checked against an embedded list of the top 100,000 breached passwords at creation time (via `internal/breachedpw`). Both user creation (`POST /api/v1/users`) and password updates (`PUT /api/v1/users/{username}`) reject known-breached passwords with `400 Bad Request`.
- Unknown usernames receive the same response timing as invalid passwords (bcrypt against a dummy hash) to prevent user enumeration

### Session Cookies

Successful login sets a `__Host-session` cookie:

| Attribute | Value | Purpose |
|-----------|-------|---------|
| `__Host-` prefix | Required | Binds cookie to secure origin, prevents domain scoping |
| `Secure` | Yes | HTTPS only |
| `HttpOnly` | Yes | Not accessible from JavaScript |
| `SameSite` | Strict | No cross-site requests |
| `Path` | `/` | Available on all paths |

Sessions are stateless. The cookie contains an HMAC-SHA256 signed payload with username, role, allowed domains, and expiry. Any node can verify the signature without cluster coordination. Session TTL is 4 hours with no refresh, so re-login is required after expiry.

> [!NOTE]
> Stateless sessions mean individual session revocation requires user deletion or signing key rotation (which invalidates all sessions). This is an acceptable tradeoff for a small admin team.

### API Keys

API keys use the format `key_id.secret`:

- `key_id`: unique identifier (visible in logs and UI)
- `secret`: random value, bcrypt-hashed at rest, shown once at creation

Keys inherit the owning user's domain permissions. Deleting a user revokes all their keys.

### Domain-Scoped Access

Every user has an `allowed_domains` list:

- `["*"]`: admin access to everything
- `["app.example.com", "*.example.org"]`: scoped to specific domains

All API queries filter results by the authenticated user's access. Requesting a domain you don't have access to returns `404 Not Found` (not `403`) to avoid leaking domain existence.

### CSRF Protection

All mutating admin requests (POST, PUT, DELETE) require the `X-Flaron-Admin: 1` custom header. This header cannot be set by cross-origin HTML forms, preventing CSRF attacks. The admin UI's HTMX templates set this header globally via `hx-headers='{"X-Flaron-Admin":"1"}'` on the `<body>` element. GET, HEAD, and OPTIONS requests are exempt.

### Rate Limiting and Lockout

| Protection | Threshold | Duration |
|-----------|-----------|----------|
| API rate limit | 20 requests/minute per user | Sliding window, `429` response |
| Auth lockout | 10 consecutive failures | 15-minute lockout |

### Security Headers

All admin responses include:

```
Cache-Control: no-store
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
```

## Secret Classification

| Secret | Storage | Replication | Who Accesses It |
|--------|---------|-------------|-----------------|
| Domain private keys + certs | Local encrypted store per node | Distributed via mTLS (out-of-band) | All nodes (TLS termination) |
| Cluster CA key | Offline / operator machine | Never replicated | Admin only (cert signing for new nodes) |
| Node TLS key | Filesystem (`/etc/flaron/node.key`) | Per-node, never replicated | Local node only |
| Node encryption key | Environment variable (`FLARON_NODE_SECRET`) | Per-node, never replicated | Local node only |
| User passwords | Raft log (bcrypt-hashed) | All nodes via Raft | All nodes (auth) |
| API keys | Raft log (bcrypt-hashed) | All nodes via Raft | All nodes (auth) |
| Session signing key | Raft GlobalSettings | All nodes via Raft | All nodes (cookie verification) |

## Network Security

### Firewall Recommendations

| Port | Expose To | Purpose |
|------|-----------|---------|
| 53 | Public | DNS (required for domain resolution) |
| 80 | Public | HTTP → HTTPS redirect |
| 443 | Public | HTTPS proxy |
| 4647 | Peer nodes only | Raft transport (mTLS) |
| 4648 | Localhost / peers only | Admin API, health, metrics |
| 10000 | Public (optional) | WebRTC probes |

> [!CAUTION]
> Never expose port 4648 to the public internet. The admin API provides full control over your cluster. Access it via SSH tunnel, VPN, or firewall rules limited to trusted IPs.

### Distributed Tracing

Flaron propagates an `X-Trace-ID` header on all proxied requests. If the incoming request already has an `X-Trace-ID`, it is preserved; otherwise, a new unique ID is generated. This trace ID appears in structured logs for request correlation across the edge network.

### Proxy Security Headers

Flaron adds these headers to all proxied responses:

- `Strict-Transport-Security` (HSTS)
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options` (configurable per domain)
- `Referrer-Policy`

### GeoIP Headers

Flaron enriches proxied requests with geographic information for origin servers:

| Header | Content |
|--------|---------|
| `X-Real-IP` | Client's IP address |
| `X-Edge-Location` | Edge node's location identifier |
| `X-Geo-Country` | Client's country code |
| `X-Geo-City` | Client's city |
| `X-Geo-Lat` | Client's approximate latitude |
| `X-Geo-Lon` | Client's approximate longitude |

### Request Body Limits

- Default max body size: 10 MB (configurable per domain)
- Admin API max body: 1 MB
- Fetch proxy max response: 50 MB
