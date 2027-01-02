# Configuration Reference

Flaron separates **immutable host bootstrap settings** (`flaron.env` — identity, secrets, bind ports, mTLS cert paths, local file paths) from **live Raft-replicated settings** (sites, origins, nodes, zones, pools, Comet, Shield, WAF, sovereignty, cluster defaults).

You almost never need to SSH into edge nodes after initial setup: operational changes made in the Admin UI or REST API propagate across every PoP in milliseconds with **zero restarts**.

![6-Tier Configuration Granularity & Live Inheritance](images/infographic-config-inheritance.png)

## 1. Live 6-Tier Configuration Inheritance

Every behavioral setting resolves from narrowest scope to widest (`0`, `""`, or `unspecified` means **"Inherit from parent tier"**):

```text
Site / Zone / Bucket / Flare Override (Tier 5 / Tier 6)
  → Backend Origin Override (Tier 4) or Edge Node Override (Tier 2)
    → Cluster Default in Raft (Tier 3: GlobalSettings / WAFConfig / GeoRouting / Quasar)
      → Host flaron.env Fallback (backwards compatibility)
        → Safe Compiled Default (fail-closed for security controls)
```

### Where Each Tier Lives in the Admin UI

| Tier | Scope | Admin UI Location | Examples |
| :--- | :--- | :--- | :--- |
| **Tier 1** | Host Bootstrap (`flaron.env`) | Server filesystem | `FLARON_NODE_ID`, `FLARON_*_SECRET`, bind addrs, mTLS cert paths, `FLARON_DATA_DIR`, `GOMEMLIMIT` |
| **Tier 2** | Per-Edge-Node (`EdgeNode`) | **Edge Nodes (`/nodes`) → Configure Node** | Region (`location`/`continent`/`country`), persisted `draining`, `ipv6_egress_capable`, live `log_level`, RAM cache quota & toggle, Comet SSD quota & toggle, speed/WebRTC/RUM/fetch-proxy toggles |
| **Tier 3** | Cluster Defaults (`GlobalSettings`, `WAFConfig`, `GeoRoutingConfig`, `QuasarClusterConfig`) | **Settings & Access (`/settings`)**, **Global WAF (`/waf`)**, **Geo-Routing (`/georouting`)**, **Quasar (`/quasar`)** | Default origin TLS verify mode, admin/ACME email, ACME staging default, admin host, `admin_require_mfa`, default NS domain, probe host, default DNS TTL, `geodns_dyna_ttl`, `geodns_max_ips_per_family`, proxy timeout, max body size, DNS RRL, fetch proxy allowlist, session/lockout security, default sovereignty |
| **Tier 4** | Per-Origin (`OriginServer`) | **Backend Origins (`/origins/[name]`)** | `tls_verify_mode` (`strict`/`permissive_warn`/`insecure`), `ca_trust_policy` & `trusted_ca_ids[]`, `http_protocol` (`auto`/`http1_1`/`http2`), dial/TLS/response-header/idle timeouts, `max_idle_conns_per_host`, `ipv6_preferred`, `max_body_bytes`, origin health check |
| **Tier 5** | Per-Site (`DomainConfig`) | **Sites & Domains (`/domains/[domain]`)** | Proxy timeout, max body bytes, ACME staging override, WAF enabled/paranoia/detection-only/max-body/custom-rules, Security Headers override, Cache Policy, Shield v2 (`challenge_mode`, Privacy Pass, Behavioural, Form Gate), Halo (`realm_id`, `gate`/`passthrough`, `protected_rules`, `allow_onion_http`), Nebula, Comet binding, Edge Sovereignty |
| **Tier 6** | Subsystem Scoped | **Identity (`/halo`)**, **DNS Zones**, **Quasar Buckets**, **Flares**, **API Keys** | `HaloRealm` (auth policy, profile fields, theme, JWT keys) & `HaloEmailProvider`, `ZoneConfig.{default_ttl, default_datacenter, geo_routing_override, rrl_override, dnssec, sovereignty}`, `BucketConfig.{replication, max_object_bytes}`, `APIKey` & `FlareResourceLimits` fetch allowlists/caps |

---

## 2. Host Bootstrap Environment Variables (Tier 1 — Keep in `flaron.env`)

### Identity & Secrets

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `FLARON_NODE_ID` | Yes | — | Unique node identifier (must match mTLS peer cert CN prefix). |
| `FLARON_NODE_SECRET` | Yes | — | Node-local symmetric key encrypting `certstore` & `secrets` at rest. Never replicated. |
| `FLARON_ADMIN_SECRET` | No | `FLARON_NODE_SECRET` | Initial HMAC fallback for admin sessions (until rotated in Raft) and gossip secret fallback. |
| `FLARON_SHIELD_SECRET` | No | `FLARON_NODE_SECRET` | Shared cluster HMAC secret for cross-edge Shield cookies and daily-salted HLL analytics. |
| `FLARON_GOSSIP_SECRET` | No | `ADMIN` → `NODE_SECRET` | AES-256 encryption key for Plasma memberlist gossip (`:4649`). |
| `FLARON_JOIN_TOKEN` | No | `""` | Pre-shared bearer token required by `/internal/join` when joining new nodes. |
| `FLARON_ADMIN_USER` | `init` only | `""` | Initial admin username created during `flaron init`. |
| `FLARON_ADMIN_PASS` | `init` only | `""` | Initial admin password (bcrypt-hashed into Raft) during `flaron init`. |

### Cluster mTLS & Pre-Raft Network Gate

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `FLARON_TLS_CERT` | Yes* | — | Path to this node's mTLS certificate PEM (CN = `<node_id>.flaron.internal`). |
| `FLARON_TLS_KEY` | Yes* | — | Path to this node's mTLS private key PEM. |
| `FLARON_CA_CERT` | Yes* | — | Path to the cluster internal CA certificate PEM. |
| `FLARON_CLUSTER_INSECURE` | No | `false` | Opt-out of mTLS for local single-node dev only (fails closed if unset and certs missing). |
| `FLARON_PEER_ALLOWLIST_ENABLED` | No | `true` | Enforce 0-byte silent-drop IP allowlist on `:4647`, `:4648`, and `:4649` before TLS/Raft. |

### Network Bind, Advertise & Public IPs

| Variable | Default | Description |
| :--- | :--- | :--- |
| `FLARON_PUBLIC_IP` | `""` | Public IPv4 for edge self-registration, GeoDNS, PeerFilter, and WebRTC NAT 1:1. |
| `FLARON_PUBLIC_IPV6` | `""` | Public IPv6 for edge self-registration, GeoDNS, PeerFilter, and IPv6 egress detection. |
| `FLARON_RAFT_BIND` | `0.0.0.0:4647` | Raft TCP bind address. |
| `FLARON_RAFT_ADVERTISE` | derived | Public/NAT Raft address advertised to peers. |
| `FLARON_PEERS` | `""` | Comma-separated bootstrap peer Raft addresses (`host:4647`) for `flaron join` & PeerFilter seed. |
| `FLARON_INTERNAL_ADDR` | `127.0.0.1:4648` | Internal mTLS HTTP RPC listener (non-loopback bind refuses to start without mTLS). |
| `FLARON_GOSSIP_BIND` | `0.0.0.0:4649` | Plasma memberlist gossip TCP+UDP bind address. |
| `FLARON_GOSSIP_ADVERTISE` | derived | Public/NAT gossip address advertised to peers. |
| `FLARON_HTTPS_ADDR` | `0.0.0.0:443` | Edge HTTPS proxy listener address. |
| `FLARON_HTTP_ADDR` | `0.0.0.0:80` | Edge HTTP redirect & `health.edge.internal` listener address. |
| `FLARON_DNS_ADDR` | `0.0.0.0:53` | Authoritative UDP+TCP DNS listener address. |
| `FLARON_WEBRTC_UDP_PORT` | `10000` | Host UDP port for WebRTC ICE probe mux. |

### Local Filesystem, Logging Format & Runtime

| Variable | Default | Description |
| :--- | :--- | :--- |
| `FLARON_DATA_DIR` | `/var/lib/flaron` | Local disk directory for Raft BoltDB, certs, analytics, audit, Spark, Comet, Nebula, Quasar. |
| `FLARON_GEOIP_PATH` | `""` | Path to `GeoLite2-City.mmdb` (hot-watched automatically on file updates). |
| `FLARON_GEOIP_ASN_DB` | sibling of `GEOIP_PATH` | Path to `GeoLite2-ASN.mmdb` for ASN attribution and Shield mitigations. |
| `FLARON_CRS_PATH` | `""` | Directory of OWASP Coraza CRS `.conf` rules. |
| `FLARON_ACME_ACCOUNT_KEY_PATH` | `<dataDir>/acme-account.key` | Local PEM file persisting the Let's Encrypt account ECDSA key. |
| `FLARON_LOG_FORMAT` | `json` | Log format: `json` or `text`. |
| `FLARON_CONFIG` | `""` | One-shot YAML import file applied during `flaron init`. |
| `FLARON_IMPORT_CERTS_DIR` | `""` | One-shot PEM certificate directory imported on `flaron serve` startup. |
| `FLARON_CERT_IMPORT_DIR` | `""` | Env alias for `flaron import-certs --dir=...` (also accepts `--force`). |
| `NOTIFY_SOCKET` | *(systemd)* | Systemd `Type=notify` readiness socket (managed automatically by systemd). |
| `FLARON_DRAIN_TIMEOUT` | `30s` | Graceful HTTP/2 `GOAWAY` + HTTP/1.x drain timeout on `SIGTERM` and `SIGUSR2` reload. |
| `FLARON_HANDOFF_PREWARM_TIMEOUT` | `30s` | Maximum wait for child pre-warm and lock release during `SIGUSR2` handoff. |
| `FLARON_HANDOFF_CUTOVER_TIMEOUT` | `30s` | Maximum wait for child `CUTOVER_COMPLETE` signal during `SIGUSR2` handoff. |
| `FLARON_HANDOFF_DB_GRACE` | `5s` | Grace window letting parent HTTP requests finish before closing BoltDB stores on `SIGUSR2`. |
| `GOMEMLIMIT` / `GOGC` | Go runtime | Standard Go GC memory soft-limit (e.g., `GOMEMLIMIT=700MiB` on 1 GiB PoPs). |

---

## 3. Env-as-Fallback Variables (Prefer Live Raft Config in Admin UI)

All 25 operational env vars below remain **100% backwards-compatible** as bootstrap fallbacks when the corresponding Raft setting is unset (`0` / `""` / `unspecified`), but should be managed live in the Admin UI rather than per-host env files:

| Legacy Env Var | Live Raft Replacement | Admin UI Location |
| :--- | :--- | :--- |
| `FLARON_ORIGIN_TLS_INSECURE` | `OriginServer.tls_verify_mode` ← `GlobalSettings.default_origin_tls_verify_mode` | `/origins/[name]` & `/settings` |
| `FLARON_ADMIN_HOST` | `GlobalSettings.admin_host` | `/settings` → *Admin Security* |
| `FLARON_NS_DOMAIN` | `GlobalSettings.ns_domain` | `/settings` & `/nameservers` |
| `FLARON_PROBE_HOST` | `GlobalSettings.probe_host` | `/settings` → *Advanced* |
| `FLARON_ACME_EMAIL` | `GlobalSettings.admin_email` | `/settings` → *Core Cluster Defaults* |
| `FLARON_ACME_STAGING` | `DomainConfig.acme_staging` ← `GlobalSettings.acme_staging` | `/domains/[domain]` & `/settings` |
| `FLARON_WAF_MAX_BODY_BYTES` | `DomainConfig.waf_max_body_bytes` ← `WAFConfig.default_max_body_bytes` | `/domains/[domain]?tab=waf` & `/waf` |
| `FLARON_FETCH_PROXY_ALLOWED_HOSTS` | `GlobalSettings.fetch_proxy_allowed_hosts[]` | `/settings` → *Advanced* |
| `FLARON_DRAIN_ON_START` | `EdgeNode.draining` (persisted in Raft) | `/nodes` → *Drain / Resume* |
| `FLARON_LOCATION` / `FLARON_CONTINENT` / `FLARON_COUNTRY` | `EdgeNode.{location, continent, country}` (GeoIP auto-detected) | `/nodes` → *Configure Node* |
| `FLARON_LOG_LEVEL` | `EdgeNode.log_level` (live `slog.LevelVar`) | `/nodes` → *Configure Node* |
| `FLARON_CACHE_MAX_BYTES` / `FLARON_CACHE_MAX_ENTRY_BYTES` | `EdgeNode.cache_max_bytes` / `cache_max_entry_bytes` | `/nodes` → *Configure Node* |
| `FLARON_COMET_CACHE_MAX_BYTES` | `EdgeNode.comet_cache_max_bytes` | `/nodes` → *Configure Node* |
| `ENABLE_WAF` | `WAFConfig.global_enabled` + `DomainConfig.waf_enabled` | `/waf` & `/domains/[domain]?tab=waf` |
| `ENABLE_PROXY_CACHE` | `EdgeNode.cache_enabled` ← `GlobalSettings.proxy_cache_enabled` | `/nodes` & `/settings` |
| `ENABLE_COMET` | `EdgeNode.comet_enabled` | `/nodes` → *Configure Node* |
| `ENABLE_PROBE_INJECT` | `GlobalSettings.probe_inject_enabled` + `DomainConfig.probe_inject` | `/settings` & `/domains/[domain]` |
| `ENABLE_GEODNS_HEALTH_CHECK` | `GlobalSettings.geodns_health_check_enabled` | `/settings` & `/georouting` |
| `ENABLE_SPEED_PROBES` / `ENABLE_WEBRTC_PROBES` / `ENABLE_RUM_COLLECTION` / `ENABLE_FETCH_PROXY` | `EdgeNode.{speed_probes, webrtc_probes, rum_collection, fetch_proxy}_enabled` | `/nodes` → *Configure Node* |
