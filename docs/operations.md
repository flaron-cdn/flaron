# Operations Runbook

Day-2 procedures for rolling upgrades, origin CA onboarding, Comet cache ops, DNSSEC rollovers, analytics triage, backups, and monitoring.

## 1. Zero-Downtime Rolling Upgrades

Always upgrade **followers first**, one node at a time, and the **Raft leader last**:

1. **Drain** the target follower in **Edge Nodes (`/nodes`)** (or `POST /api/v1/nodes/{id}/drain` with `{"draining":true}`). Wait 10–15s for health probes to drain traffic.
2. Back up `/usr/local/bin/flaron` (e.g., `cp /usr/local/bin/flaron /usr/local/bin/flaron.bak`), replace the binary, and run `systemctl restart flaron`.
3. Verify:
   - `systemctl is-active flaron` → `active`
   - `curl -sS -H "Host: health.edge.internal" http://127.0.0.1/` (returns `503 draining` while still drained)
   - `dig @127.0.0.1 example.com A +short` (UDP & TCP `:53`)
   - `GET /api/v1/cluster/status` shows healthy Raft state and matching voter count
4. **Resume** the node in `/nodes` (`draining: false`) and confirm `health.edge.internal` returns `200 OK`.
5. After all followers are upgraded, click **Transfer Leadership** in `/nodes`, wait for leadership to move to an upgraded node, then upgrade the former leader using steps 1–4.

## 2. Onboarding Private Origin CAs (Zero Downtime)

If a backend origin uses a private internal CA (e.g., Caddy Local Authority or corporate PKI):

1. Open **Backend Origins (`/origins/[name]`)** for that specific origin and temporarily set **TLS Certificate Verification** to **`Permissive (Log & Capture CAs)`**—other origins remain strictly verified!
2. Send a few requests through the site so edges passively capture the issuer.
3. Open **TLS Certificates → Trusted Origin CAs (`/certs/origin-cas`)**, inspect the captured issuer PEM/fingerprint (prefer trusting the long-lived Root CA rather than a short-lived intermediate), and click **Trust Issuer** (optionally pinning it to specific origins).
4. Switch the origin back to **`Strict (Recommended)`**—transports flush immediately fleet-wide with zero restarts.

## 3. Common Operational Workflows

- **DNSSEC Key Rollover:** Open `/dns/[zone]` → **DNSSEC** → **Rollover Keys** (`POST /api/v1/dns/zones/{zone}/dnssec/rollover`). Publish the new DS record at your registrar before retiring the previous KSK.
- **Secondary Zone Sync Troubleshooting:** Open `/dns/[zone]` → **Forwarding & Transfers** and click **Sync Now** (`POST /api/v1/dns/zones/{zone}/sync`) to inspect last-sync timestamp, serial, and any AXFR/TSIG error.
- **Comet Media Cache Triage:** Open **Comet (`/comet`)** to inspect per-node SSD usage, hit/peer-hit ratios, and negative cache hits. Trigger a cluster-wide purge for a profile or specific key via **Purge** (`POST /api/v1/comet/profiles/{name}/purge`), or adjust a single PoP's disk quota live in `/nodes → Configure Node`.
- **Error Rate Investigation:** Open **Traffic & Analytics (`/analytics`)** → **Errors & Status Codes** (Shield `418` challenges are excluded from error rates by default) to pinpoint the exact `(domain, path, status_code, nodes[])` tuple, or click **Export CSV/JSON** for incident reports.
- **Emergency Debug Logging on One PoP:** Open `/nodes` → **Configure Node** → set **Log Level** to `debug` (takes effect immediately via `slog.LevelVar`; switch back to `info` when done).

## 4. Backup & Restore

### What to Back Up
1. `/etc/flaron/flaron.env` (contains `FLARON_NODE_SECRET` and mTLS paths — **encrypt off-node backups!**)
2. `/etc/flaron/{node.crt,node.key,ca.crt}`
3. `/var/lib/flaron/raft/` (authoritative Raft BoltDB log + snapshots — backing up from the current leader captures the entire cluster configuration!)
4. `/var/lib/flaron/certs/` (encrypted domain TLS bundles) and `/var/lib/flaron/acme-account.key`
5. Optional: `/var/lib/flaron/{analytics.db,audit.db,spark.db,quasar/}`

*(Comet disk cache under `/var/lib/flaron/comet/` and Nebula blobs are ephemeral/re-pullable and do not need backups.)*

### Quick Cold Backup
```sh
systemctl stop flaron
tar -czf flaron-backup-$(date -u +%Y%m%d).tar.gz \
  /etc/flaron /var/lib/flaron/raft /var/lib/flaron/certs /var/lib/flaron/acme-account.key
systemctl start flaron
```

## 5. Health Checks & Prometheus Monitoring

- **Public Drain Probe (`:80`):** `curl -H "Host: health.edge.internal" http://127.0.0.1/` (`200 OK` when active, `503 draining` when drained).
- **Internal Health (`:4648` mTLS):** `GET /health` returns Raft role, leader status, expiring certificate warnings (≤14 days), and upstream origin health.
- **Prometheus Metrics (`:4648` mTLS):** `GET /metrics` exposes HTTP request/status/latency histograms, Shield decisions & PoW counters, RAM & Comet cache hit/eviction counters, DNS QPS & RRL dropped/slipped counters, Raft state, and Go runtime memory stats.

### Recommended Alerts
- Any edge node unreachable on `/health` or Raft quorum lost
- Any domain certificate with `days_until_expiry < 14`
- Sustained `5xx` error rate `> 1%` (especially `502`/`504` indicating origin failures)
- Process RSS approaching `GOMEMLIMIT` on 1 GiB edge nodes
- Unexpected spike in DNS RRL `dropped` or Shield `drop`/`ratelimit` counters
