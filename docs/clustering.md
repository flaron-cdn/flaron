# Clustering

Flaron uses **HashiCorp Raft** (`:4647` mTLS) for strong-consistency configuration replication, internal mTLS HTTP (`:4648`) for out-of-band certificate/blob sync and analytics fan-out, and **Plasma memberlist gossip** (`:4649` TCP+UDP AES-256) for cross-edge CRDT KV.

![Flaron Edge Nodes & Guided Onboarding](images/ui-nodes.png)

## 1. Guided 3-Step Node Onboarding (`/nodes`)

Because every cluster port (`:4647`, `:4648`, `:4649`) enforces a **0-byte silent-drop IP allowlist** (`PeerFilter`), adding a new PoP takes three clean steps:

### Step 1 — Authorize the Peer IP in the Admin UI
Open **Cluster & Admin → Edge Nodes (`/nodes`) → Onboard New Node** (or `POST /api/v1/cluster/allowed-peers`) and add the new node's public IPv4 (and optional IPv6) with its node label (e.g., `edge-pop-3`). This replicates immediately via Raft so every existing node opens `:4647/:4648/:4649` to that IP.

### Step 2 — Issue an mTLS Node Certificate & Minimal `flaron.env`
Sign a node certificate from your cluster CA with `CN=<node_id>.flaron.internal` (e.g., `edge-pop-3.flaron.internal`), copy `node.crt`, `node.key`, and `ca.crt` to `/etc/flaron/`, and create `/etc/flaron/flaron.env`:

```sh
FLARON_NODE_ID=edge-pop-3
FLARON_NODE_SECRET=<openssl rand -hex 32>
FLARON_PUBLIC_IP=198.51.100.30
FLARON_PUBLIC_IPV6=2001:db8::30
FLARON_PEERS=198.51.100.10:4647,198.51.100.20:4647
FLARON_DATA_DIR=/var/lib/flaron
FLARON_TLS_CERT=/etc/flaron/node.crt
FLARON_TLS_KEY=/etc/flaron/node.key
FLARON_CA_CERT=/etc/flaron/ca.crt
FLARON_GEOIP_PATH=/var/lib/flaron/GeoLite2-City.mmdb
GOMEMLIMIT=700MiB
```

### Step 3 — Join & Switch to `serve`
```sh
set -a && source /etc/flaron/flaron.env && set +a
flaron join
```
Once `joined cluster, starting services` appears, stop the foreground process and start via systemd (`systemctl enable --now flaron`, which runs `flaron serve`).

The new node automatically:
- Streams the latest Raft snapshot and joins the Plasma gossip mesh (`:4649`)
- Auto-detects its `location`, `continent`, and `country` via GeoIP against `FLARON_PUBLIC_IP` (editable anytime in `/nodes`)
- Pulls all permitted TLS certificates over mTLS `:4648` (respecting Edge Sovereignty policies)
- Appears in `/nodes` and enters GeoDNS rotation

## 2. Live Per-Node Configuration (`/nodes → Configure Node`)

Click **Configure** on any node in `/nodes` to tune hardware- or PoP-specific settings live via Raft without SSH or restarts:
- **Region & Geo:** Override `location`, `continent`, and `country` (persisted in Raft; overrides startup GeoIP auto-detection).
- **Drain Mode (Persisted):** Toggle **Drain** (`POST /api/v1/nodes/{id}/drain`). Drained nodes return `503` on `http://health.edge.internal` and **stay drained across crashes or reboots** until explicitly resumed.
- **IPv6 Egress Capability:** Mark whether a PoP can dial IPv6 origins cleanly.
- **Memory & Disk Budgets:** Tune RAM LRU cache (`cache_enabled`, `cache_max_bytes`, `cache_max_entry_bytes`) and Comet SSD disk cache (`comet_enabled`, `comet_cache_max_bytes`, `comet_shield_eligible`).
- **Diagnostics & Probes:** Hot-switch `log_level` (`debug`/`info`/`warn`/`error`) on a single PoP via `slog.LevelVar`, and toggle speed probes, WebRTC probes, RUM collection, or fetch proxy per PoP.

## 3. Cluster Sizing, Quorum & Failure Modes

| Voters | Quorum Needed | Tolerated Failures | Notes |
| :---: | :---: | :---: | :--- |
| **1** | 1 | 0 | Single-node dev/small deployment |
| **3** | 2 | 1 | Recommended minimum for HA |
| **5** | 3 | 2 | Multi-region HA |
| **7–11** | 4–6 | 3–5 | Global fleet (prefer odd voter counts) |

- **Partitioned / minority nodes keep serving traffic:** Reads hit local in-memory state (`config.Store`), local `certstore`, and local caches. Only config *writes* and ACME renewals pause until quorum returns.
- **Graceful leadership transfer:** Run **Transfer Leadership** in `/nodes` (or `POST /api/v1/cluster/transfer-leadership`) before upgrading the current leader. `SIGTERM` also transfers leadership automatically.
- **Removing a voter:** Drain the node first, then click **Remove Voter** in `/nodes` (or `POST /api/v1/cluster/remove-voter?id=<node_id>`). Removing a voter cleans up both Raft membership, `EdgeNode` DNS registration, and its `AllowedPeer` entry.
