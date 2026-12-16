---
title: "Clustering"
description: "Multi-node setup, joining, leaving, leadership transfer, failure modes, and split-brain behavior in Flaron."
difficulty: "intermediate"
tags:
  - "clustering"
  - "raft"
  - "multi-node"
  - "failover"
---

# Clustering

Flaron uses Raft consensus to keep configuration synchronized across all nodes. This guide covers setting up a multi-node cluster, managing membership, handling failures, and understanding how the cluster behaves during partitions.

## Cluster Basics

- Flaron clusters use an odd number of nodes for optimal fault tolerance
- **Quorum** = majority of voters: `ceil((voters + 1) / 2)`
- A 3-node cluster tolerates 1 failure (quorum = 2)
- A 5-node cluster tolerates 2 failures (quorum = 3)
- The leader handles all write operations (config changes, cert issuance)
- All nodes serve traffic identically from their local copy of the config

## Bootstrap the First Node

The first node starts as a single-node Raft cluster:

```bash(no-numbers)
FLARON_CONFIG=import.yaml flaron init
```

This creates a one-node cluster where the node is both leader and sole voter. See [Getting Started](getting-started.md) for the full bootstrap process.

## Join Additional Nodes

### Prerequisites

Before a node can join, it needs:

1. **A node certificate** signed by the cluster CA (see [Security](security.md#cluster-ca))
2. **The cluster CA certificate** for verifying peers
3. **A unique node ID** and node secret
4. **Network access** to at least one existing peer on port 4647

### Generate a Node Certificate

```bash
openssl genrsa -out edge-new.key 4096

openssl req -new -key edge-new.key -out edge-new.csr \
  -subj "/CN=edge-new.flaron.internal"

openssl x509 -req -in edge-new.csr \
  -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out edge-new.crt -days 365 -sha256

rm edge-new.csr
```

### Configure the New Node

Create the environment file at `/etc/flaron/flaron.env`:

```bash
FLARON_NODE_ID=edge-new
FLARON_NODE_SECRET=<openssl rand -hex 32>
FLARON_RAFT_BIND=0.0.0.0:4647
FLARON_PEERS=10.0.0.1:4647,10.0.0.2:4647
FLARON_PUBLIC_IP=198.51.100.3
FLARON_PUBLIC_IPV6=2001:db8:3::1
FLARON_LOCATION=amsterdam
FLARON_DATA_DIR=/var/lib/flaron
FLARON_LOG_LEVEL=info
FLARON_LOG_FORMAT=json
```

> [!IMPORTANT]
> `FLARON_PUBLIC_IP` is required for the node to register itself in the edge-node registry. Without it, the node starts normally but will not appear in the `/nodes` admin page or GeoDNS responses.

Deploy the node certificate, key, and CA cert to:

- `/etc/flaron/node.crt`
- `/etc/flaron/node.key`
- `/etc/flaron/ca.crt`

### Start the Node

```bash
systemctl enable flaron
systemctl start flaron
```

Or manually:

```bash(no-numbers)
flaron join
```

The node will:

1. Connect to peers via mTLS on port 4647
2. Request to join the Raft cluster
3. Receive a full snapshot of the current config state
4. Pull missing TLS certificates from peers
5. Self-register in the edge-node registry via `POST /internal/cluster/register` (mTLS-authenticated; cert CN must match the node ID)
6. Begin serving traffic

The self-registration step publishes the node's `public_ip`, `public_ipv6`, `location`, `continent`, `country`, and cert CN to the cluster registry (read from `FLARON_PUBLIC_IP`, `FLARON_LOCATION`, etc.). This makes the node visible to GeoDNS routing and the admin UI `/nodes` page. Registration retries with exponential backoff (±10% jitter, 1s → 30s max) until it succeeds or the process exits.

Watch the logs to confirm:

```bash(no-numbers)
journalctl -u flaron --no-pager -f
```

```text
"joining cluster"
"joined cluster successfully"
"received Raft snapshot"
"subsystems started"
"listening on :53"
"listening on :443"
```

> [!TIP]
> Cross-continent joins may take 10-30 seconds for the snapshot transfer. This is normal: the snapshot contains all domain configs, DNS zones, and cert metadata.

### Verify the Join

From any existing node:

```bash(no-numbers)
curl -s localhost:4648/health | jq '.raft'
```

```json
{
  "state": "Leader",
  "voters": 3,
  "leader": "edge-1"
}
```

The voter count should have increased by 1.

## Recommended Cluster Sizes

| Nodes | Quorum | Fault Tolerance | Notes |
|-------|--------|-----------------|-------|
| 1 | 1 | 0 | Development only. No redundancy. |
| 3 | 2 | 1 | Minimum production cluster. |
| 5 | 3 | 2 | Recommended for geographic distribution. |
| 7 | 4 | 3 | Rarely needed. Higher write latency due to larger quorum. |

> [!WARNING]
> Avoid 2-node and 4-node clusters. Even-numbered clusters have the same fault tolerance as the odd number below them (a 4-node cluster tolerates 1 failure, same as a 3-node cluster) but require more nodes for quorum.

## Growing the Cluster Safely

When growing from 1 to N nodes, be aware of the quorum implications at each step:

| State | Voters | Quorum | Fault Tolerance |
|-------|--------|--------|-----------------|
| 1 node | 1 | 1 | 0 (single point of failure) |
| 2 nodes | 2 | 2 | 0 (**worse than 1 node**: either node failing loses quorum) |
| 3 nodes | 3 | 2 | 1 (first fault-tolerant state) |
| 4 nodes | 4 | 3 | 1 |
| 5 nodes | 5 | 3 | 2 |

The 2-node state is the most dangerous: losing either node means losing quorum and all writes fail. Get through this phase quickly. Add the third node within hours, not days.

## Remove a Node

### Graceful Removal

If the node is the current leader, transfer leadership first:

```bash(no-numbers)
curl -X POST localhost:4648/api/v1/cluster/transfer-leadership
```

Wait a few seconds for the new leader to be elected, then stop the service:

```bash
systemctl stop flaron
systemctl disable flaron
```

Remove the node from the Raft voter list (from any other running node):

```bash(no-numbers)
curl -X POST 'localhost:4648/api/v1/cluster/remove-voter?id=edge-old'
```

### Removing a Failed Node

If a node has permanently failed (hardware loss, VPS terminated), remove it from the voter list from any surviving node:

```bash(no-numbers)
curl -X POST 'localhost:4648/api/v1/cluster/remove-voter?id=edge-failed'
```

The cluster will detect the node as failed eventually, but explicit removal is cleaner and restores optimal quorum math immediately.

## Leadership Transfer

Flaron supports graceful leadership transfer. This is used during:

- **Planned node shutdown**: the leader transfers before leaving
- **Manual rebalancing**: move the leader to a specific geographic location

Trigger a transfer via the admin API:

```bash(no-numbers)
curl -X POST localhost:4648/api/v1/cluster/transfer-leadership
```

The current leader will transfer to another voter in the cluster. Leadership typically transfers within a few seconds. During transfer, writes may briefly fail, so clients will retry.

On `SIGTERM` or `SIGINT`, the Flaron binary automatically attempts leadership transfer before shutting down.

## Failure Modes

### Single Node Isolated

**Scenario:** One node loses network connectivity to all peers.

- The remaining nodes still have quorum. The cluster operates normally.
- The isolated node continues serving traffic with its last-known config.
- The isolated node cannot process writes (no quorum from its perspective).
- On reconnection: the node replays the Raft log from where it left off and catches up automatically.

### Two Nodes Isolated

**Scenario:** Two nodes are unreachable.

- If 3+ nodes remain connected, the cluster has quorum and operates normally.
- Both isolated nodes serve stale config.
- If the leader was one of the isolated nodes, the connected group elects a new leader.

### True Split: 2 vs 3

**Scenario:** Network partition splits the cluster into a group of 2 and a group of 3.

- The 3-node side has quorum and becomes the authoritative cluster.
- The 2-node side has no quorum, so it serves stale config but cannot write.
- Raft prevents the 2-node side from electing a leader or committing writes.
- On partition heal: the 2-node side replays the log and converges.

### Total Isolation

**Scenario:** Every node is disconnected from every other node.

- Every node serves stale config independently.
- No writes are possible anywhere.
- No split-brain risk, since no node has quorum.
- On reconnection: Raft leader election, log reconciliation, convergence.

## Stale Config Behavior

When a node is partitioned and running with stale config:

| Subsystem | Behavior |
|-----------|----------|
| **DNS** | Serves last-known zone records. May route to an edge that's actually down, but clients retry with alternatives from the DNS response. |
| **Proxy** | Continues proxying to last-known origins. New domains added during partition won't be served. Removed domains will still be served. |
| **TLS** | Uses last-known certificates. If a cert expires during partition and the node can't reach Let's Encrypt, TLS fails for that domain. Mitigation: Flaron renews 30 days before expiry. |
| **WAF** | Uses last-known rules. Acceptable for short partitions. |

## Cold Start vs Partition

These are different scenarios:

**Cold start** (process restart): The node loads persisted state from bbolt and starts serving immediately. No cluster connectivity needed to begin serving.

**Partition** (network loss while running): The node keeps its in-memory state and continues serving. Writes are blocked until quorum is restored.

In both cases, the node converges to current cluster state once connectivity is restored.

## Monitoring Cluster Health

### Health Endpoint

```bash(no-numbers)
curl -s localhost:4648/health | jq '.raft'
```

```json
{
  "state": "Leader",
  "voters": 5,
  "leader": "edge-1",
  "term": 42,
  "last_index": 1337
}
```

Key fields:

- `state`: `Leader`, `Follower`, `Candidate` (during election), or `Shutdown`
- `voters`: total voter count
- `leader`: current leader's node ID

> [!IMPORTANT]
> A node reporting `Candidate` state for more than a few seconds usually indicates a connectivity problem. Check network connectivity to peers on port 4647.

### Signs of Trouble

| Symptom | Likely Cause |
|---------|-------------|
| Frequent leader elections (term number climbing fast) | Network instability between nodes. Check latency and packet loss. |
| Node stuck in `Candidate` state | Cannot reach quorum. Verify firewall rules and peer connectivity on port 4647. |
| Write operations returning 503 | Cluster doesn't have quorum. Check how many nodes are reachable. |
| One node has stale config | Node is partitioned. Check its Raft state; it should be `Follower` with a valid leader. |
