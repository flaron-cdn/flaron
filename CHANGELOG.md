# Changelog

All notable changes to Flaron are recorded in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.4] - 2026-04-05

### Fixed

- **Edge node self-registration now works on followers.** In v1.1.3, nodes attempted to register themselves by calling `raft.Apply(NODE_JOIN)` once at startup. That call returns `ErrNotLeader` on followers, was not retried, and left the edge node absent from the cluster registry and DNS. v1.1.4 replaces the single-shot Apply with a retry loop that tries the Raft leader fast-path first, falls back to an HTTPS POST to the leader's internal registration endpoint when this node is a follower, and retries forever with 1s → 30s exponential backoff plus ±10% jitter until the process exits or registration succeeds.

### Added

- **`POST /internal/cluster/register`** endpoint on every node, served over mTLS on the internal HTTP listener (port 4648). The leader validates the peer certificate, checks for node-ID/CN conflicts against the existing edge-node registry, and applies a `NODE_JOIN` entry via Raft. Followers reply with a 307 redirect to the current leader's internal address.
- **`EdgeNode.cert_cn`** protobuf field (field 9). Records the TLS peer CN (with `.flaron.internal` suffix stripped) that was used to register each edge node. A re-registration that presents a different cert CN for an existing node ID is rejected with HTTP 409 `node_id_cn_conflict`, preventing one node's certificate from seizing another node's identity.
- **mTLS CN binding on registration.** The leader strips the `.flaron.internal` suffix from the peer certificate CN and validates that it matches the `node_id` in the request body. A mismatch is rejected with HTTP 403 `cn_node_id_mismatch`.
- **`FLARON_PUBLIC_IP` is now required for edge-node self-registration.** If unset, the node starts and serves traffic normally, but logs `FLARON_PUBLIC_IP not set, edge node will not appear in DNS` and skips self-registration. `FLARON_PUBLIC_IPV6` remains optional.
- **Per-field size caps on the registration payload:** `node_id` ≤ 64 bytes, IP fields ≤ 45 bytes (IPv4-mapped IPv6 length), other text fields ≤ 128 bytes. The request body is capped at 4 KiB and the follower-side response read is capped at 64 KiB. All fields are `TrimSpace`'d and IP fields are validated with `net.ParseIP`.
- **Operator visibility.** Startup emits a WARN when internal TLS is absent, explaining why `/internal/cluster/register` will return 403 `client_certificate_required` to all callers. Each registration retry logs a WARN with `{attempt, backoff, error}` fields.

### Migration Notes

- **Every edge node must set `FLARON_PUBLIC_IP`.** Without it, the node will not register itself and will not appear in GeoDNS responses. Add it to `/etc/flaron/flaron.env` and restart the service.
- **No action required for the `cert_cn` field.** Existing EdgeNode entries with an empty `cert_cn` are treated as legacy and accept any re-registration; once re-registered, they are locked to the registering cert CN.
- **No schema migration.** The new protobuf field is additive; older snapshots load without modification.
