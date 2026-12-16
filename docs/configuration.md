---
title: "Configuration Reference"
description: "All environment variables, feature flags, configurable limits, and the YAML import schema for Flaron."
difficulty: "intermediate"
tags:
  - "configuration"
  - "environment"
  - "feature-flags"
  - "yaml"
---

# Configuration Reference

Flaron is configured through environment variables, loaded from an environment file at startup. Runtime configuration (domains, DNS zones, WAF rules) is managed through the admin API and replicated via Raft.

## Environment Variables

Set these in the environment file (default: `/etc/flaron/flaron.env`). The systemd unit reads this file via `EnvironmentFile=`.

### Required

| Variable | Description | Example |
|----------|-------------|---------|
| `FLARON_NODE_ID` | Unique identifier for this node | `edge-1` |
| `FLARON_NODE_SECRET` | 32-byte hex string for encrypting TLS private keys at rest (NaCl secretbox). Generate with `openssl rand -hex 32`. | `a1b2c3...` |

### Networking

| Variable | Default | Description |
|----------|---------|-------------|
| `FLARON_RAFT_BIND` | `0.0.0.0:4647` | Raft transport bind address |
| `FLARON_RAFT_ADVERTISE` | (none) | Advertised Raft address (public IP:4647). Required for multi-node clusters where the bind address differs from the reachable address. |
| `FLARON_HTTPS_ADDR` | `0.0.0.0:443` | HTTPS proxy bind address |
| `FLARON_HTTP_ADDR` | `0.0.0.0:80` | HTTP redirect bind address |
| `FLARON_DNS_ADDR` | `0.0.0.0:53` | DNS server bind address (UDP + TCP) |
| `FLARON_INTERNAL_ADDR` | `0.0.0.0:4648` | Internal API / admin UI bind address |
| `FLARON_PEERS` | (none) | Comma-separated peer Raft addresses for joining an existing cluster. Only used with `flaron join`. Example: `10.0.0.2:4647,10.0.0.3:4647` |

### Paths

| Variable | Default | Description |
|----------|---------|-------------|
| `FLARON_DATA_DIR` | `/var/lib/flaron` | Base directory for bbolt databases, encrypted certs, and local state |
| `FLARON_CONFIG` | (none) | Path to YAML config file. Only used with `flaron init` for bootstrap. |
| `FLARON_GEOIP_PATH` | `/var/lib/flaron/geoip/GeoLite2-City.mmdb` | Path to MaxMind GeoIP2 database |
| `FLARON_CRS_PATH` | `/var/lib/flaron/crs/` | Path to OWASP CRS v4 rules directory |
| `FLARON_TLS_CERT` | `/etc/flaron/node.crt` | Path to this node's TLS certificate (signed by cluster CA) |
| `FLARON_TLS_KEY` | `/etc/flaron/node.key` | Path to this node's TLS private key |
| `FLARON_CA_CERT` | `/etc/flaron/ca.crt` | Path to the cluster CA certificate |

### Logging

| Variable | Default | Description |
|----------|---------|-------------|
| `FLARON_LOG_LEVEL` | `info` | Log level: `debug`, `info`, `warn`, `error` |
| `FLARON_LOG_FORMAT` | `json` | Log output format: `json` or `text` |

### Node Identity

| Variable | Default | Description |
|----------|---------|-------------|
| `FLARON_PUBLIC_IP` | (none) | **Required for edge nodes.** Public IPv4 address for this edge node. Used for self-registration in the cluster edge registry (feeds GeoDNS A records) and WebRTC ICE candidates. If unset, the node will not appear in DNS. |
| `FLARON_PUBLIC_IPV6` | (none) | Public IPv6 address for this edge node. Used for GeoDNS AAAA record registration. Must be a valid IPv6 literal. |
| `FLARON_LOCATION` | (none) | Edge node location name (e.g., `sydney`, `toronto`). Used for admin UI display and geographic identification. |
| `FLARON_CONTINENT` | (none) | Two-letter continent code (e.g., `OC`, `NA`, `EU`). Used for GeoDNS routing decisions. |
| `FLARON_COUNTRY` | (none) | Two-letter country code (e.g., `AU`, `US`, `DE`). Used for GeoDNS routing decisions. |

> [!NOTE]
> At startup, each node self-registers via `POST /internal/cluster/register` (mTLS-authenticated). The leader applies a `NODE_JOIN` Raft entry with the node's identity + public IPs + location + cert CN. Followers 307-redirect to the leader. Registration retries with exponential backoff (±10% jitter) until it succeeds or the process exits.

### Admin

| Variable | Default | Description |
|----------|---------|-------------|
| `FLARON_ADMIN_SECRET` | Falls back to `FLARON_NODE_SECRET` | Signing key for admin session cookies (HMAC-SHA256). Set a separate value if you want session invalidation independent of the node secret. |
| `FLARON_ADMIN_HOST` | (none) | Hostname for admin UI routing on port 443 (e.g., `admin.example.com`). When set, the admin UI is accessible via the main HTTPS listener in addition to port 4648. |
| `FLARON_ADMIN_USER` | (none) | Bootstrap admin username. Only used during `flaron init`. |
| `FLARON_ADMIN_PASS` | (none) | Bootstrap admin password. Only used during `flaron init`. |

### DNS and Probes

| Variable | Default | Description |
|----------|---------|-------------|
| `FLARON_NS_DOMAIN` | (none) | Default NS domain for auto-populated zones (e.g., `example.com` → creates `ns1.example.com` through `ns4.example.com` NS records). |
| `FLARON_PROBE_HOST` | (none) | Hostname for speed probe script injection (e.g., `speed.example.com`). Sets the `src` attribute of the injected `<script>` tag. |
| `FLARON_ACME_EMAIL` | (none) | Email address for ACME (Let's Encrypt) account registration. Required for production certificate issuance. |
| `FLARON_ACME_STAGING` | `false` | Use Let's Encrypt staging environment. Set to `true` for testing. |
| `FLARON_WEBRTC_UDP_PORT` | `10000` | UDP port for WebRTC ICE mux. Only relevant when `ENABLE_WEBRTC_PROBES=true`. |

### Certificate Import

| Variable | Default | Description |
|----------|---------|-------------|
| `FLARON_IMPORT_CERTS_DIR` | (none) | Directory containing PEM cert/key files to import on startup (used with `flaron serve`). |
| `FLARON_CERT_IMPORT_DIR` | (none) | Alias for `FLARON_IMPORT_CERTS_DIR` (used with `flaron import-certs`). |

### Fetch Proxy

| Variable | Default | Description |
|----------|---------|-------------|
| `FLARON_FETCH_PROXY_ALLOWED_HOSTS` | `*` | Comma-separated host allowlist for the fetch proxy. Supports exact hostnames, subdomain matching (e.g., `example.com` also allows `sub.example.com`), and `*` for all hosts. |

## Feature Flags

Feature flags are set as environment variables. All default to enabled except `FLARON_ACME_STAGING` (see Admin section above).

| Flag | Default | Description |
|------|---------|-------------|
| `ENABLE_GEODNS_HEALTH_CHECK` | Enabled | Health-checked DNS responses. When enabled, unhealthy edge nodes are deprioritized in GeoDNS answers. Disable to serve all nodes regardless of health. |
| `ENABLE_PROXY_CACHE` | Enabled | Response caching for safe static assets. Per-domain control is available in the domain config. |
| `ENABLE_WAF` | Enabled | Global WAF enable. Per-domain WAF control (enable/disable, paranoia level, detection-only mode) is configured via the admin API. |
| `ENABLE_PROBE_INJECT` | Enabled | Probe.js injection into HTML responses. Per-domain toggle available in config. |
| `ENABLE_SPEED_PROBES` | Enabled | Speed probe runner that measures TCP latency to 130+ world capitals. |
| `ENABLE_RUM_COLLECTION` | Enabled | Real User Metrics beacon collection endpoint. |
| `ENABLE_WEBRTC_PROBES` | Enabled | WebRTC signaling endpoint for network quality probes. |
| `ENABLE_FETCH_PROXY` | Enabled | Authenticated HTTP fetch proxy for making requests from the edge node's geographic perspective. |

Set a flag to `true` to enable or `false` to disable:

```bash
ENABLE_WAF=false
FLARON_ACME_STAGING=true
```

## Configurable Limits

These are set at compile time or via the Raft config store (admin API). They are not environment variables.

| Limit | Default | Description |
|-------|---------|-------------|
| Raft heartbeat timeout | 1500 ms | Cross-continent latency tolerance |
| Raft election timeout | 3000 ms | Time before triggering new election |
| ACME renewal window | 30 days | Days before expiry to trigger renewal |
| Cache max entry size | 100 MB | Maximum size of a single cached response |
| Cache total size | 512 MB | Maximum total cache size (LRU eviction) |
| Request body max size | 10 MB | Default max request body. Overridable per domain (e.g., 16 GB for container registries). |
| Proxy timeout | 30 s | Origin connection + response timeout |
| Admin session TTL | 4 hours | Session cookie lifetime |
| Admin rate limit | 20 req/min | Per-user rate limit on admin API |
| Auth lockout threshold | 10 failures | Consecutive failures before lockout |
| Auth lockout duration | 15 min | How long a locked-out user must wait |
| Speed probe interval | 5 min | Time between connectivity probes |
| Health check interval | 30 s | Time between origin health checks |
| Health check timeout | 10 s | Timeout for individual health check probe |
| Health check failures | 3 | Consecutive failures before marking origin unhealthy |
| Analytics flush interval | 1 min | How often analytics accumulator flushes to tier 0 |
| Analytics persistence | 5 min | How often analytics are persisted to bbolt |
| WebRTC session timeout | 30 s | Max duration of a WebRTC probe session |
| Fetch proxy max response | 50 MB | Max response body for fetch proxy |
| Fetch proxy timeout | 30 s | Timeout for fetch proxy requests |

## YAML Import Schema

The import config file is used with `flaron init` to bootstrap the first node. After bootstrap, all changes are made via the admin API.

### Top-Level Fields

```yaml
admin_email: admin@example.com        # Required. Used for ACME account registration.
prefer_ipv6_origins: true              # Prefer IPv6 when connecting to origins.

users:                                 # Initial admin users.
  - username: admin
    password: secure-password
    role: admin                        # "admin" (full access) or "operator" (domain-scoped)
    allowed_domains: "*"               # "*" for all domains, or comma-separated list

origin_servers:                        # Named origin servers.
  web:
    v4: 203.0.113.10
    v6: 2001:db8::10

extra_cert_domains:                    # Additional domains to issue certs for (not proxied).
  - proxy.example.com

edge_ips:                              # Edge node IPv4 addresses for GeoDNS (keyed by location).
  sydney: 198.51.100.1
  toronto: 198.51.100.2
edge_ips_v6:                           # Edge node IPv6 addresses.
  sydney: 2001:db8:1::1
  toronto: 2001:db8:2::1

use_central_nameservers: true          # Use shared NS records (ns1-4.<central_ns_domain>).
central_ns_domain: example.com         # Domain for central nameserver records.
dns_ttl: 300                           # Default DNS TTL in seconds.
```

### Proxy Domains

Domains are grouped by origin server name:

```yaml
proxy_domains:
  web:                                 # Origin group name (matches origin_servers key)
    - domain: app.example.com          # Required. Hostname to proxy.
      origin: 203.0.113.10             # Required. Origin IP or hostname.
      websocket: false                 # Enable WebSocket passthrough.
      waf: true                        # Enable WAF for this domain. Omit to use global default.
      cache: true                      # Enable response cache. Omit to use global default.
      probe_inject: true               # Enable probe.js injection. Omit to use global default.
      max_body_size: 10MB              # Max request body size. Supports MB/GB suffixes.
      redirect_to: ""                  # If set, redirects all requests to this URL (301).
      extra_ports:                     # Additional ports to proxy (e.g., Matrix federation).
        - 8448
      allowed_edges:                   # Restrict which edges serve this domain. Empty = all.
        - sydney
```

### DNS Zones

```yaml
dns_zones:
  example.com:
    proxied: true                      # Auto-create GeoDNS A/AAAA records for proxied domains.
    ns_domain: example.com             # Zone-specific nameserver domain (overrides central).
    subdomains:                        # Additional subdomains to create GeoDNS records for.
      - www
    extra_records:                     # Raw extra records in "name type value" format.
      - "@ MX 10 mail.example.com."
    root_a:                            # Static A records for zone apex.
      - 203.0.113.10
    root_aaaa:                         # Static AAAA records for zone apex.
      - 2001:db8::10
    a_records:                         # Static A records for subdomains.
      mail:
        - 203.0.113.20
    aaaa_records:                      # Static AAAA records for subdomains.
      mail:
        - 2001:db8::20
    cname_records:                     # CNAME records.
      www: example.com
```

### Example Minimal Config

```yaml
admin_email: admin@example.com

users:
  - username: admin
    password: change-me-immediately
    role: admin
    allowed_domains: "*"

origin_servers:
  web:
    v4: 203.0.113.10

edge_ips:
  primary: 198.51.100.1

dns_ttl: 300

proxy_domains:
  web:
    - domain: app.example.com
      origin: 203.0.113.10
      websocket: false

dns_zones:
  example.com:
    proxied: true
```

## Systemd Unit

The default systemd unit runs Flaron with security hardening:

```ini
[Unit]
Description=Flaron Edge Node
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
ExecStart=/usr/local/bin/flaron serve
EnvironmentFile=/etc/flaron/flaron.env
Restart=on-failure
RestartSec=5s
LimitNOFILE=65536

# Run as dedicated user with only the capabilities needed
User=flaron
Group=flaron
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true

# Filesystem hardening
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/flaron
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

Notable settings:

- `Type=notify`: Flaron uses sd_notify to signal readiness after all listeners are up
- `User=flaron` / `Group=flaron`: runs as a dedicated system user, never as root
- `AmbientCapabilities=CAP_NET_BIND_SERVICE`: allows binding to ports below 1024 (53, 80, 443) without running as root
- `ProtectSystem=strict`: mounts the filesystem read-only except for explicitly allowed paths
- `ReadWritePaths=/var/lib/flaron`: the only writable directory
- `Restart=on-failure` with `RestartSec=5s`: automatic restart on crash
- `LimitNOFILE=65536`: sufficient file descriptors for a proxy handling many connections

## Firewall Ports

| Port | Protocol | Direction | Purpose |
|------|----------|-----------|---------|
| 22 | TCP | Inbound | SSH (management) |
| 53 | UDP+TCP | Inbound | DNS |
| 80 | TCP | Inbound | HTTP redirect to HTTPS |
| 443 | TCP | Inbound | HTTPS proxy |
| 4647 | TCP | Peer nodes | Raft transport (mTLS) |
| 4648 | TCP | Localhost / peers | Admin API, health, metrics |
| 10000 | UDP | Inbound | WebRTC probes (optional) |

> [!WARNING]
> Port 4648 serves the admin API. Do not expose it to the public internet. Access it via SSH tunnel, VPN, or restrict to peer node IPs and localhost.
