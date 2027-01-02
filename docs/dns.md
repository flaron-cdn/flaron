# Authoritative DNS & Geo-Routing

Flaron embeds a full RFC-compliant authoritative UDP+TCP DNS server (`:53`) backed by Raft—eliminating external DNS providers, enabling zero-API ACME DNS-01 TLS issuance, and integrating live health checks, failover pools, DNSSEC, and Edge Sovereignty.

![Authoritative DNS Engine: Security, Failover & Dynamic Updates](images/infographic-advanced-dns.png)

![Flaron Authoritative DNS Zone Workspace](images/ui-dns-zone.png)

## 1. All 16 Supported Record Types

| Group | Types | Notes |
| :--- | :--- | :--- |
| **Web & Routing** | `A`, `AAAA`, `CNAME`, `ALIAS` | `ALIAS` performs live **Apex CNAME Flattening** (resolves target hostname to `A`/`AAAA` at query time so root `@` domains can point to external load balancers cleanly). |
| **Smart & Failover** | `DYNA`, `POOL` | `DYNA` steers visitors via GeoIP + ECS + Edge Sovereignty; `POOL` routes via active health-checked Failover / Weighted / Geo-Proximity pools. |
| **Modern HTTPS & Security** | `CAA`, `HTTPS`, `SVCB`, `TLSA`, `SSHFP` | Structured editors in `/dns/[zone]` for CA restrictions, HTTP/3 ALPN/ECH hints, DANE TLS pinning, and SSH host-key fingerprints. |
| **Mail, Service & Core** | `MX`, `TXT`, `SRV`, `NS`, `PTR` | Automatic RFC 1035 255-byte TXT chunking, subzone `NS` delegations with glue, and RFC 2308 NXDOMAIN SOA answers. |

## 2. GeoDNS (`DYNA`) & Geo-Routing Policy

- **Zero-Config Auto-Edge Steering:** A `DYNA` record with empty static targets automatically uses all registered healthy `EdgeNode`s (`public_ip` / `public_ipv6` + country/continent metadata), automatically excluding nodes marked `draining` or absent from Plasma gossip (failing open only if every node is draining so answers never go empty).
- **EDNS0 Client Subnet (ECS) & Multi-IP Metro Failover:** Supports RFC 7871 ECS for accurate PoP selection behind public resolvers. When multiple healthy PoPs share the same country (e.g., two nodes in one metro), `DYNA` returns up to `geodns_max_ips_per_family` healthy IPs per family (default `2`, range `1–4`) for seamless Happy Eyeballs failover; single-PoP countries still return only that 1 PoP.
- **Fast Failover TTL:** `DYNA` answers cap record TTL at `geodns_dyna_ttl` (default `60s`, configurable `10–3600s` in **Settings (`/settings`)**) so drained nodes clear resolver caches quickly during rollouts.
- **Per-Zone Overrides:** Set cluster defaults in **DNS & Routing → Geo-Routing Policy (`/georouting`)**, or override `default_ttl`, `default_datacenter`, `geo_routing_override`, and **Edge Sovereignty** per zone in `/dns/[zone]`.

## 3. Health-Checked Failover Pools (`POOL`)

Manage reusable origin/IP pools in **DNS & Routing → Failover Pools (`/dns/pools`)** and bind them to any record as type `POOL`:

- **Strategies:** `failover` (ordered priority tiers), `weighted` (proportional traffic split), and `geo_proximity` (nearest healthy endpoint by country/continent).
- **Active Probes:** Configurable `HTTP`, `HTTPS`, or `TCP` health checks with path, expected status code, interval, timeout, and failure threshold—plus automatic fallback IPs if every endpoint goes unhealthy.

## 4. Online DNSSEC (ECDSA / Ed25519 + Compact NSEC3)

Enable per zone under **`/dns/[zone]` → DNSSEC**:

1. Pick an algorithm (`ECDSAP256SHA256` recommended, or `ED25519`) and toggle **Enable DNSSEC** (keys are generated and stored encrypted per-node; **private signing keys are never exposed in the API or UI**).
2. Flaron signs responses on the fly with **Compact NSEC3** denial-of-existence.
3. Copy the generated **DS Record** (key tag, algorithm, SHA-256 digest) into your domain registrar.
4. Rotate keys cleanly anytime with **ZSK / KSK Rollover** (`POST /api/v1/dns/zones/{zone}/dnssec/rollover`).

## 5. Secondary Sync, Outbound AXFR & Subzone Forwarding

Configure under **`/dns/[zone]` → Forwarding & Transfers**:

- **Inbound Secondary Sync (AXFR/IXFR + NOTIFY):** Mirror an external primary DNS server into Flaron (optional TSIG key, automatic NOTIFY refresh, plus manual **Sync Now** via `POST /api/v1/dns/zones/{zone}/sync`).
- **Outbound Zone Transfers (AXFR):** Allow authorized secondary IPs/CIDRs (with optional write-only TSIG secret) to pull zones from Flaron.
- **Subzone Forwarding:** Forward specific child subzones (e.g., `corp.example.com`) to upstream resolvers cleanly.

## 6. DNS Response Rate Limiting (RRL)

Protect UDP `:53` from amplification abuse without breaking legitimate resolvers:

- Configure cluster-wide defaults under **`/dns` → Cluster DNS RRL** (responses/sec per client prefix, slip ratio, window, enabled toggle) or set per-zone `rrl_override` in `/dns/[zone]`.
- Inspect live per-node `dropped` and `slipped` counters via `GET /api/v1/dns/rrl/stats`.

## 7. Scoped DDNS & ACME DNS-01 Tokens

Create least-privilege, zone- and label-scoped tokens in **`/dns/[zone]` → DDNS & ACME Tokens** (supports HTTP Bearer/Basic and optional RFC 2136 TSIG for `nsupdate`):

```sh
# Dynamic DNS update (auto-detects caller IP if ip= is omitted)
curl -X POST "https://admin.example.com/api/v1/ddns/update?hostname=home.example.com&ip=203.0.113.42" \
  -H "Authorization: Bearer <your-ddns-token>"

# External ACME DNS-01 (compatible with lego / Caddy httpreq provider)
curl -X POST "https://admin.example.com/api/v1/ddns/acme/present" \
  -H "Authorization: Bearer <your-acme-token>" \
  -H "Content-Type: application/json" \
  -d '{"fqdn":"_acme-challenge.app.example.com.","value":"<txt-token>"}'
```
