---
title: "Operations"
description: "Day-to-day operations for Flaron: adding and removing nodes, backup and restore, monitoring, upgrading, and troubleshooting."
difficulty: "intermediate"
tags:
  - "operations"
  - "monitoring"
  - "backup"
  - "upgrade"
  - "troubleshooting"
---

# Operations

This guide covers day-to-day operations: adding and removing nodes, backup and restore, monitoring, upgrading, and troubleshooting common issues.

## Adding a Node

### 1. Provision the Server

Minimum requirements:

- **OS:** Debian 12 (Bookworm) or later
- **RAM:** 2 GB minimum, 4 GB recommended (GeoIP ~70 MB, WAF ~50 MB, plus cache)
- **Disk:** 20 GB minimum
- **Network:** Public IPv4 + IPv6, ports 22/53/80/443/4647/4648/10000 available

### 2. Generate a Node Certificate

Sign a certificate with your cluster CA:

```bash
cd /path/to/cluster-certs/

openssl genrsa -out edge-new.key 4096

openssl req -new -key edge-new.key -out edge-new.csr \
  -subj "/CN=edge-new.flaron.internal"

openssl x509 -req -in edge-new.csr \
  -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out edge-new.crt -days 365 -sha256

rm edge-new.csr
```

Verify the certificate:

```bash(no-numbers)
openssl x509 -in edge-new.crt -noout -subject -issuer -enddate
```

### 3. Deploy and Configure

Install the `.deb` package on the new node and create the environment file at `/etc/flaron/flaron.env`:

```bash
FLARON_NODE_ID=edge-new
FLARON_NODE_SECRET=<openssl rand -hex 32>
FLARON_DATA_DIR=/var/lib/flaron
FLARON_RAFT_BIND=0.0.0.0:4647
FLARON_PEERS=198.51.100.1:4647,198.51.100.2:4647
FLARON_PUBLIC_IP=203.0.113.42
FLARON_PUBLIC_IPV6=2001:db8::42
FLARON_LOCATION=amsterdam
FLARON_CONTINENT=EU
FLARON_COUNTRY=NL
FLARON_LOG_LEVEL=info
FLARON_LOG_FORMAT=json
FLARON_TLS_CERT=/etc/flaron/node.crt
FLARON_TLS_KEY=/etc/flaron/node.key
FLARON_CA_CERT=/etc/flaron/ca.crt
FLARON_GEOIP_PATH=/var/lib/flaron/geoip/GeoLite2-City.mmdb
FLARON_CRS_PATH=/var/lib/flaron/crs/
```

> [!IMPORTANT]
> `FLARON_PUBLIC_IP` is required for the node to self-register into the edge-node registry. Without it, the node will start and serve traffic normally, but it will never appear in the `/nodes` page or GeoDNS responses. `FLARON_PUBLIC_IPV6` is optional but recommended if the node has a public IPv6 address.

Deploy the node certificate, key, CA cert, GeoIP database, and CRS rules to the node.

### 4. Start the Service

```bash
systemctl enable flaron
systemctl start flaron
```

### 5. Verify the Join

Watch the startup logs:

```bash(no-numbers)
journalctl -u flaron --no-pager -f
```

You should see within 60 seconds:

```text
"joining cluster"
"joined cluster successfully"
"received Raft snapshot"
"subsystems started"
"listening on :53"
"listening on :443"
```

Verify from any existing node:

```bash(no-numbers)
ssh root@198.51.100.1 "curl -s localhost:4648/health" | jq '.raft'
```

The voter count should have increased by 1.

### 6. Verify Traffic Serving

```bash
NODE_IP=<new node IP>

# DNS
dig @$NODE_IP app.example.com A +short

# HTTPS proxy
curl -sk --resolve "app.example.com:443:$NODE_IP" \
  -o /dev/null -w "%{http_code}" \
  "https://app.example.com/"

# TLS certificates (may take a few minutes to distribute)
echo | openssl s_client -connect $NODE_IP:443 \
  -servername app.example.com 2>/dev/null | \
  openssl x509 -noout -subject -enddate
```

> [!TIP]
> If certificates show as self-signed on a new node, wait 5-10 minutes. The ACME manager pulls missing certs from peers automatically after joining.

### Post-Join Checklist

| Check | Command | Expected |
|-------|---------|----------|
| Version correct | `flaron version` | Expected version string |
| Health endpoint | `curl -s localhost:4648/health` | `"status": "healthy"` |
| Raft state | `curl -s localhost:4648/health \| jq .raft.state` | `"Follower"` (or `"Leader"`) |
| Voter count increased | Check from existing node | +1 from before |
| Edge-node self-registered | `curl -s localhost:4648/api/v1/edges \| jq '.[] \| select(.id == "edge-new")'` | Returns the new node with matching `public_ip` |
| Registration log line | `journalctl -u flaron \| grep "registered edge node"` | `"registered edge node"` within a few seconds of startup |
| DNS responds | `dig @NODE_IP example.com A +short` | Returns expected records |
| HTTPS proxy works | curl with `--resolve` | Returns 2xx |
| TLS certs present | openssl s_client check | Valid certs for key domains |

## Removing a Node

### Graceful Removal

1. If this node is the leader, transfer leadership first:

   ```bash(no-numbers)
   curl -X POST localhost:4648/api/v1/cluster/transfer-leadership
   ```

2. Stop the service:

   ```bash
   systemctl stop flaron
   systemctl disable flaron
   ```

3. Remove from the Raft voter list (from any other running node):

   ```bash(no-numbers)
   curl -X POST 'localhost:4648/api/v1/cluster/remove-voter?id=edge-old'
   ```

### Emergency Removal (Failed Node)

If a node has permanently failed, remove it from the voter list from any surviving node:

```bash(no-numbers)
curl -X POST 'localhost:4648/api/v1/cluster/remove-voter?id=edge-failed'
```

> [!WARNING]
> Before removing a voter, verify quorum math. If you have 5 voters and remove 1, you'll have 4 voters needing quorum of 3. If you already have a failed node, removing another voter could leave you without quorum.

## Backup and Restore

### What to Back Up

| Data | Location | How |
|------|----------|-----|
| Raft config database | `/var/lib/flaron/config.db` | Copy while service is running (bbolt supports concurrent reads) |
| Analytics database | `/var/lib/flaron/analytics.db` | Copy while service is running |
| Encrypted cert store | `/var/lib/flaron/certs/` | Copy directory |
| Environment file | `/etc/flaron/flaron.env` | Contains secrets, encrypt before storing |
| Node certificate + key | `/etc/flaron/node.{crt,key}` | Back up with env file |
| Cluster CA cert | `/etc/flaron/ca.crt` | Same on all nodes |

### Backing Up

```bash
BACKUP_DIR="/tmp/flaron-backup-$(date +%Y%m%d)"
mkdir -p "$BACKUP_DIR"

cp /var/lib/flaron/config.db "$BACKUP_DIR/"
cp /var/lib/flaron/analytics.db "$BACKUP_DIR/"
cp -r /var/lib/flaron/certs/ "$BACKUP_DIR/certs/"
cp /etc/flaron/flaron.env "$BACKUP_DIR/"
cp /etc/flaron/node.crt /etc/flaron/node.key /etc/flaron/ca.crt "$BACKUP_DIR/"

tar czf "flaron-backup-$(date +%Y%m%d).tar.gz" -C /tmp "flaron-backup-$(date +%Y%m%d)"
```

> [!IMPORTANT]
> The backup contains `FLARON_NODE_SECRET` (in the env file) and encrypted private keys. Encrypt the backup archive before storing it off-node.

### Restoring

To restore a node from backup:

1. Install Flaron (same version as the backup)
2. Stop the service: `systemctl stop flaron`
3. Restore the files to their original locations
4. Start the service: `systemctl start flaron`

The node will load persisted state from bbolt and begin serving immediately, then catch up via Raft if the cluster has advanced since the backup.

### Raft Snapshots

Flaron automatically snapshots the Raft state every 5 minutes (or after 512 log entries). Snapshots are stored in the data directory and used for:

- Fast new-node bootstrapping (snapshot transfer instead of full log replay)
- Log compaction (old entries can be discarded after snapshotting)
- Disaster recovery (a snapshot contains the full config state)

The snapshot contains NO private key material, only config, DNS zones, cert metadata, and user accounts.

## Monitoring

### Health Endpoint

The primary monitoring target is the health endpoint:

```bash(no-numbers)
curl -s localhost:4648/health | jq .
```

Poll this every 30-60 seconds from your monitoring system. Key signals:

| Field | Healthy | Unhealthy |
|-------|---------|-----------|
| `status` | `"healthy"` | `"degraded"` |
| `raft.state` | `"Leader"` or `"Follower"` | `"Candidate"` (election in progress) or `"Shutdown"` |
| `raft.voters` | Expected count | Lower than expected (node removed or failed) |

### Prometheus Metrics

Flaron exports Prometheus metrics at `/metrics` on port 4648:

```bash(no-numbers)
curl -s localhost:4648/metrics
```

Configure your Prometheus instance to scrape each node. Since port 4648 should not be public, use one of:

- SSH tunnel from the Prometheus host
- VPN between Prometheus and edge nodes
- Firewall rules allowing the Prometheus host

### Key Metrics to Alert On

| Metric | Threshold | Meaning |
|--------|-----------|---------|
| DNS query errors | > 10/min sustained | DNS resolution failures |
| Proxy 5xx rate | > 1% for 5 min | Origin or proxy errors |
| Raft leader elections | > 2 in 10 min | Cluster instability |
| Cert expiry | < 14 days | ACME renewal may be failing |
| Memory usage | > 80% of VPS RAM | OOM risk |
| Disk usage | > 80% | bbolt or cert store filling up |

### Log Monitoring

Flaron outputs structured JSON logs to stdout (captured by journald):

```bash(no-numbers)
journalctl -u flaron --no-pager -n 50
```

Filter for errors:

```bash(no-numbers)
journalctl -u flaron --no-pager | grep '"level":"error"'
```

## Upgrading

### Rolling Upgrade

Upgrade one node at a time to maintain cluster availability:

1. Build the new `.deb` package
2. For each node (starting with followers, leader last):

   ```bash
   # Deploy new package
   dpkg -i flaron_X.Y.Z_amd64.deb

   # Restart the service
   systemctl restart flaron

   # Verify health
   curl -s localhost:4648/health | jq .

   # Verify version
   flaron version
   ```

3. Wait for the node to rejoin the cluster and verify health before moving to the next

> [!IMPORTANT]
> Upgrade followers first, leader last. When you restart the leader, a new election occurs, so upgrading followers first ensures the new leader is already on the new version.

### Version Compatibility

All nodes in a cluster should run the same version. Flaron does not guarantee cross-version Raft compatibility for more than one minor version difference. Upgrade all nodes within the same maintenance window (hours, not days).

### Rollback

If an upgrade causes problems:

1. Stop the service: `systemctl stop flaron`
2. Install the previous version: `dpkg -i flaron_PREVIOUS_amd64.deb`
3. Start the service: `systemctl start flaron`

The node will rejoin the cluster with its persisted state. If the new version changed the Raft log format, you may need to restore from a pre-upgrade backup.

## Troubleshooting

### Node Won't Start

**Check the logs:**

```bash(no-numbers)
journalctl -u flaron --no-pager -n 50
```

| Error | Cause | Fix |
|-------|-------|-----|
| `"bind: address already in use"` | Another service is using port 53, 80, 443, or 4647 | Stop the conflicting service or change Flaron's bind address |
| `"failed to join any peer"` | Can't reach peers on port 4647 | Check firewall rules, verify `FLARON_PEERS` in env file |
| `"TLS handshake error"` | Node cert not signed by cluster CA, or CA cert missing | Verify cert chain: `openssl verify -CAfile ca.crt node.crt` |
| `"bbolt: invalid database"` | Corrupt database file | Restore from backup, or remove the database and rejoin (the node will receive a fresh snapshot) |

### Raft Quorum Lost

**Symptoms:** Admin API returns 503. Writes fail. Leader election cycling.

**Diagnose:**

```bash
# Check Raft state on each reachable node
for ip in 198.51.100.1 198.51.100.2 198.51.100.3; do
  echo "=== $ip ==="
  ssh root@$ip "curl -s localhost:4648/health" | jq '.raft'
done
```

**Fix:**

1. If a node is down: restart it (`systemctl restart flaron`)
2. If network partition: check firewall rules, check provider status page
3. If quorum permanently lost (majority destroyed): recover from a single surviving node by re-bootstrapping

### Certificate Issues

**Symptoms:** Browser cert warnings, TLS handshake failures.

**Diagnose:**

```bash
# Check cert status
echo | openssl s_client -connect NODE_IP:443 \
  -servername app.example.com 2>/dev/null | \
  openssl x509 -noout -issuer -enddate

# Check ACME logs
journalctl -u flaron | grep -i acme
```

**Fix:**

1. Force renewal via admin API: `curl -X POST localhost:4648/api/certs/renew?domain=app.example.com`
2. If rate limited by Let's Encrypt: wait (limits reset weekly). Self-signed fallback keeps HTTPS functional.
3. If DNS-01 failing: verify `_acme-challenge` TXT records are being served:

   ```bash(no-numbers)
   dig @localhost _acme-challenge.app.example.com TXT +short
   ```

### Edge Node Missing from `/nodes` Page or GeoDNS

**Symptoms:** The node is up and serving traffic, but it does not appear in the admin UI `/nodes` page, `/api/v1/edges` returns without it, or GeoDNS responses never include this edge's IP.

**Root cause:** The node's self-registration into the edge-node registry has not completed. Every node calls `POST /internal/cluster/register` on startup and retries forever with exponential backoff (1s → 30s, ±10% jitter) until the leader applies a `NODE_JOIN` Raft entry or the process exits. If registration never succeeds, the node will not appear.

**Diagnose:**

1. Check whether the node skipped registration entirely:

   ```bash(no-numbers)
   journalctl -u flaron | grep "FLARON_PUBLIC_IP not set"
   ```

   If present: `FLARON_PUBLIC_IP` is unset in `/etc/flaron/flaron.env`. The node logs `"FLARON_PUBLIC_IP not set, edge node will not appear in DNS"` and will not self-register until the env var is set and the service is restarted.

2. Check for an internal TLS warning:

   ```bash(no-numbers)
   journalctl -u flaron | grep -i "internal tls"
   ```

   If present: the node's internal listener has no TLS configured, so the registration endpoint returns `403 client_certificate_required` to every caller. Configure `FLARON_TLS_CERT` / `FLARON_TLS_KEY` / `FLARON_CA_CERT` and restart.

3. Check registration retry logs:

   ```bash(no-numbers)
   journalctl -u flaron | grep "edge node registration pending"
   ```

   Each line includes `attempt`, `backoff`, and `error` fields. Common errors:

   | Error fragment | Meaning | Fix |
   |---|---|---|
   | `cn_node_id_mismatch` | Peer cert CN (after stripping `.flaron.internal`) does not match `FLARON_NODE_ID` | Re-issue the node cert with CN matching the node ID, e.g. `edge-syd.flaron.internal` for `FLARON_NODE_ID=edge-syd` |
   | `node_id_cn_conflict` | Another cert previously registered this node ID | Verify `FLARON_NODE_ID` is unique; if reusing an ID, remove the existing entry first |
   | `invalid_public_ip` / `invalid_public_ipv6` | `FLARON_PUBLIC_IP` / `FLARON_PUBLIC_IPV6` did not parse as an IP literal | Check the env file for typos or stray whitespace |
   | `node_id_too_long` / `ip_field_too_long` / `text_field_too_long` | An env-derived field exceeded its length cap | Shorten the offending env var (node_id ≤ 64, IP ≤ 45, other text ≤ 128) |
   | `no_leader, no peers configured` | No known leader and no `FLARON_PEERS` set | Set `FLARON_PEERS` to reach at least one cluster member |
   | `post register: ... connection refused` | Leader's :4648 is unreachable from this node | Check firewall rules for port 4648 between nodes |

4. Check if the node has found a leader:

   ```bash(no-numbers)
   curl -s localhost:4648/health | jq '.raft.leader'
   ```

   If `null` or empty, the node cannot find a leader to register with. Fix the underlying Raft connectivity first.

**Fix:** After correcting the underlying issue, restart the service (`systemctl restart flaron`). The retry loop starts fresh and typically registers within a few seconds.

### Node Serving Stale Config

**Symptoms:** One node returns different DNS answers or doesn't proxy a recently added domain.

**Diagnose:**

```bash(no-numbers)
ssh root@NODE_IP "curl -s localhost:4648/health" | jq '.raft'
```

If the node shows `"state": "Follower"` with a valid leader, it should be caught up. If it's in `"Candidate"` state, it's trying to elect a leader and may be partitioned.

**Fix:**

1. Check network connectivity to peers: `nc -zv PEER_IP 4647`
2. Check firewall: ensure port 4647 is open between all nodes
3. Restart the node: `systemctl restart flaron` (it will rejoin and replay missed log entries)

### High Memory Usage

**Expected baseline:** 200-300 MB (GeoIP ~70 MB, WAF ~50 MB, certs, cache metadata).

If memory is significantly higher:

1. Check cache size. The LRU cache defaults to 512 MB total. Reduce if needed.
2. Check for connection leaks: `ss -s` for socket counts
3. Check goroutine count via `/metrics`. Thousands is normal, tens of thousands suggests a leak

### Slow DNS or Proxy Responses

1. Check origin health: `curl -sk -o /dev/null -w "%{time_total}" https://origin-ip/`
2. Check Raft commit latency via `/metrics` (should be < 500 ms for cross-continent)
3. Check GeoIP database load: if missing, DNS falls back to default ordering (slower for distant clients)
