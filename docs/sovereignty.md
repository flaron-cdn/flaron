# Edge Sovereignty & Jurisdiction Policies

Edge Sovereignty lets you control **exactly which countries, continents, or edge PoPs** are permitted to serve a site, cache its content, or hold its TLS private keys—dynamically adapting as new nodes join your cluster.

![3-Layer Edge Sovereignty & Strict Key Residency](images/infographic-edge-sovereignty.png)

![Flaron Edge Sovereignty Policy & Blast-Radius Preview](images/ui-sovereignty.png)

## 1. Declarative Policies & Inheritance

Instead of repeating manual node lists on every subdomain, attach an **`EdgeSovereigntyPolicy`** at the right level—or reuse named **`SovereigntyPolicyGroup`** templates (e.g., *"Exclude US"*, *"EU-Only GDPR"*):

### Policy Fields
- **`mode`**: `allow` (only matching PoPs permitted), `deny` (all PoPs *except* matching ones permitted), `unrestricted` (explicit opt-out overriding an inherited zone/cluster rule), or `""` (inherit).
- **Selectors**: `countries[]` (ISO-3166 alpha-2, e.g. `["US"]` or `["DE", "NL", "FR"]`), `continents[]` (`AF`, `AN`, `AS`, `EU`, `NA`, `OC`, `SA`), and/or explicit `node_ids[]`.
- **`strict_cert_residency`**: When `true`, TLS private keys are **never** distributed to excluded PoPs and any previously stored keys are scrubbed immediately.
- **`strict_cache_residency`**: When `true`, RAM cache, Comet disk cache, and Nebula blobs are never stored on or pulled to excluded PoPs (and existing caches are purged on activation).
- **`blocked_http_status`**: HTTP status returned if an excluded PoP receives direct traffic (default `451 Unavailable For Legal Reasons`).
- **`fail_closed_unknown_geo`**: When `true` (default), PoPs with unset country/continent metadata are treated as excluded for country/continent policies.

### Resolution Order (Narrowest Wins)
```text
1. DomainConfig.sovereignty (explicit inline policy)
2. DomainConfig.sovereignty_group_id → SovereigntyPolicyGroup
3. Legacy DomainConfig.allowed_edges[] (auto-mapped to mode: allow)
4. Longest-suffix matching ZoneConfig.sovereignty
5. Longest-suffix matching ZoneConfig.sovereignty_group_id → SovereigntyPolicyGroup
6. GlobalSettings.default_sovereignty
7. Unrestricted (all PoPs permitted)
```

> **One-click zone protection:** Setting `mode: deny, countries: ["US"]` once on `example.org` automatically protects `example.org`, `*.example.org`, and every subdomain in that zone.

## 2. How All 3 Enforcement Layers Work

### Layer 1 — GeoDNS & `DYNA` Steering
- Evaluates every candidate PoP (both auto-edge targets and static `GeoTarget` IPs resolved against the `EdgeNode` registry) and removes excluded PoPs before ranking.
- Sanitizes `fallback_ips` and `default_datacenter` so excluded PoPs are never leaked in fallback answers.
- Visitors located inside an excluded region are seamlessly steered to the **nearest compliant healthy PoP**.
- **Pre-save safety guardrail:** `POST /api/v1/sovereignty/preview` returns exact `compliant_nodes[]` and `excluded_nodes[]`. Saving a policy that excludes *every* registered node is blocked (`422`) unless `force_empty_fleet: true` is explicitly confirmed.

### Layer 2 — Data Plane & Cache Isolation
- **TLS & HTTP Guard:** Excluded PoPs reject TLS handshakes with `unrecognized_name` (under `strict_cert_residency`) and short-circuit any direct HTTP/HTTPS/WebSocket hit with **`451 Unavailable For Legal Reasons`** (`X-Flaron-Sovereignty: excluded-edge`) before cache, Comet, WAF, or origin proxying.
- **Comet & RAM Isolation:** Comet excludes non-compliant nodes from route matching, peer-shield selection, and internal `:4648` blob pulls (`403 Forbidden` enforced via caller mTLS CN). Activating a policy immediately purges existing RAM, Comet, and Nebula entries on excluded PoPs.

### Layer 3 — Strict TLS Private Key Residency
- **Compliant-Peer Delegated ACME Issuance:** Even if the current **Raft leader** sits in an excluded jurisdiction, it **never** generates or touches the restricted domain's private key. The leader delegates issuance over mTLS `:4648` (`POST /internal/certs/{domain}/issue`) to a healthy compliant peer, which generates the keypair locally, requests the leader to publish only the public `_acme-challenge` DNS-01 TXT record, pushes the encrypted bundle **only to compliant peers**, and returns only public `CertMetadata` for Raft.
- **mTLS-CN Push/Pull Guard:** `GET /certs/{domain}` and `PUT /certs/{domain}` on `:4648` verify the caller's mTLS certificate CN against the domain's effective policy and return `403 Forbidden` to excluded peers.
- **Active Key Scrub:** On any sovereignty or node-region change, excluded PoPs immediately zero key bytes in memory, overwrite `.key.enc` before unlinking, and log a `sovereignty_cert_purged` audit event.
- **Wildcard Note:** If a single `*.example.com` wildcard cert is shared with an unrestricted sibling subdomain, apply the policy to the zone/wildcard or issue a dedicated leaf cert for the restricted subdomain so the wildcard key isn't held on excluded nodes.

## 3. Honest Threat Model: What Excluded Raft Voters Still See

We believe sovereignty guarantees should be 100% transparent:

| Data Class | Present on Excluded PoP (Raft Voter)? |
| :--- | :--- |
| **Visitor HTTP/HTTPS traffic & payloads** | **Never** (steered away by DNS; rejected at TLS / HTTP `451`) |
| **TLS private keys (`.key.enc` & RAM)** | **Never** when `strict_cert_residency: true` |
| **Cached media & responses (RAM, Comet, Nebula)** | **Never** when `strict_cache_residency: true` |
| **Control-plane metadata (`raft.db`)** | **Yes** — Raft voters replicate domain names, DNS records, origin IPs, routing rules, public `CertMetadata`, and `DomainSecret` ciphertext to maintain consensus quorum. |

- If you also want `DomainSecret` ciphertext unreadable on excluded nodes, use distinct `FLARON_NODE_SECRET` keys across jurisdictions.
- If local law prohibits even DNS/routing metadata from existing on disk in a region, run those nodes in a separate Flaron cluster.
