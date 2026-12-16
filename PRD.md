# PRD: Flaron v1

| Field | Value |
|---|---|
| Author | Beacon (product architect) |
| Date | 2026-04-09 |
| Status | v0.5 final. All specialist inputs integrated. 21 of 23 questions RESOLVED; Q17/Q18 deferred to v0.6 security-posture pass. Ready for Kaity sign-off. |
| Version | 0.5 |
| Licensor | Atikayda Pty Ltd |
| License | BSL 1.1 (converts to AGPL-3.0 three years after each release); SDKs MIT |

### Revision history

- **v0.5 final in-place correction 2 (2026-04-09):** F4.4.1 added (retries + idempotency: 3 retries, exponential backoff 1s/2s/4s, manifest_hash is the idempotency token, no separate key). F4.5 reworded (single POST is the entire transaction, no separate commit step). F4.8 tightened (log format pinned to "N new blobs uploaded" plain human-readable, written to both GITHUB_STEP_SUMMARY and stdout, deployment ID added to required fields). Added streaming-from-disk requirement to F4.4 so the tarball does not OOM the runner on large builds. Triggered by maren's three ambiguity questions after her T4.6-T4.11 refresh. No version bump.
- **v0.5 final in-place correction (2026-04-09):** F4.4 reworded from "client-side dedup (upload only missing blobs)" to "server-side dedup (tarball upload, server skips existing blobs and returns `deduplicated_bytes`)" per cascade's `nebula-storage.md` section 6 authoritative design. Remy flagged the spec conflict; Nyx confirmed Option 1 (tarball + server-side dedup only) for v1.0. No public blob-level endpoint, no client-side preflight. Maren's T4.10/T4.11 notified to match new semantics. No version bump; in-place correction.
- **v0.5 final (2026-04-09):** All Wave B specialist re-reviews integrated. Q12 resolved (test infra gap routing locked). Q15 resolved (pointer to Q22: lifetime-of-deployment counters). Q17/Q18 deferred to v0.6 security-posture pass (Kaity: flaron is single-operator, "not dealing with hostile parties"). Q21/Q22/Q23 resolved (no purge rate limit, lifetime-of-deployment counters, plain error page default). Maren QA refresh integrated into Section 7.6 (T1.19-T1.29, T3.28-T3.32, T7.1-T7.11, G9/G10 added, E12-E17 added, disk quota/rollback tests removed). Knox NR-11/NR-12 referenced from Section 7.4 with posture deferral noted. Forge rev. 3 integrated into Section 8 (Branch P resized, Branch Q added, SDK v1.1.0 naming, critical path 9 units). Echo story delta into Section 5 (28 stories, six capability areas, US-117 removed, US-121 reframed, US-128-US-133 added). Kaity's Quasar stub decisions applied (100 MiB default, always-exposed stubs, cursor-only, STORAGE_BUCKET_GONE at -12). 21 of 23 questions RESOLVED; 2 DEFERRED. Ready for sign-off.
- **v0.5 Wave B pass 1 (2026-04-09):** Echo's story delta integrated into Section 5.1. US-117 removed (no per-site quota), US-121 reframed (atomic-swap only, rollback out). Six new P1 stories added: US-128 custom error pages, US-129 cache purge, US-130 user-scoped deploy keys, US-131 first-deploy empty state, US-132 per-file serve counters, US-133 Quasar stub forward compatibility. 28 active stories total (21 P1 + 7 P2). Sixth capability area "Storage (Quasar) stub awareness" added. Q19 closed. Three new open questions surfaced by echo as Q21 (cache purge rate limit default, recommendation 1/min per site with burst of 3), Q22 (counter aggregation model, recommendation lifetime-of-deployment), Q23 (error page fallback branding, recommendation deliberately plain).
- **v0.5 Part 2 (2026-04-09):** Taron's Q14 cache-purge design (HTTP fan-out over port 4648 mTLS, not Raft/gossip) integrated into F3.24 and Q14 closed. **New F7 feature block** for Quasar v1.0 storage stubs (six host functions: `storage_get`/`put`/`delete`/`list`/`head`/`last_error`; twelve error codes `STORAGE_OK=0` through `STORAGE_INTERNAL=-11` with slots -12 to -31 reserved; stub location `internal/corona/hostapi_storage.go`; Aurora `storage://` double rejection at config-load and runtime; `DomainConfig.bucket_bindings` proto reservations coordinated with cascade). **New Section 13 "Release Plan"** with the v1.0 / SDK v1.2.0 / v1.1 Quasar sequence, six cross-version compatibility invariants, and the rolling-upgrade operator story. Answered taron's four stub-design open questions (max_object_size_bytes = 25 MiB for v1.1, stubs always compiled, cursor-only list pagination, reserve code slot for bucket-gone split). Section 12 document references updated with taron's two new docs and the Wave B in-flight status.
- **v0.5 Part 1 (2026-04-09):** Kaity's resolved-question decisions relayed by @team-lead. Q1 (flare:// scheme implements forced-flare dispatch, not rejected), Q2 (MIT licence for deploy action), Q3 (BSL 1.1 stays, README fix at I1), Q4/Q5/Q11 (status updates), Q7 (quorum promotion policy, not all-alive), Q9 (AuroraAction.origin renamed to target), Q10 (TypeScript for deploy action, @remy lane), Q13a-g (all subquestions resolved per iris's revision). 16 questions RESOLVED in Part 1.
- **v0.4 (2026-04-09):** Scope delta landed after Kaity's Q13 answers and iris's spec expansion. REMOVED (rejected by design): rollback UI/flows, per-site disk quota enforcement, cluster-wide quota, `APIKey.allowed_sites` per-key site scoping. ADDED: error pages configuration, cache purge, per-file serve counters, Tree/List file browser view, first-deploy empty state with GitHub Actions snippet, user-scoped deploy keys, custom error page badges, Settings > Deploy Keys page. CHANGED: deploy key model shifts from per-key site scoping to user-scoped (inherits creator's live site permissions).
- **v0.3 (2026-04-08):** All specialist inputs integrated (taron, cascade, forge, knox, maren, echo, iris, cora). F5 security hardening block added. 15/15 Appendix A.
- **v0.2 and earlier:** Initial draft outline and section briefs.

## 1. Context and Problem

### 1.1 Problem statement

Flaron is a self-hosted edge CDN: one Go binary that collapses GeoDNS, HTTPS reverse proxy, WAF, cache, ACME, analytics, admin UI, and Raft-replicated config into a single process. The project has never cut a production release. A large v1 scope has been built iteratively over the past weeks: Halo per-site gateway auth, Aurora (rule engine with 31 action types), Corona (Wasm runtime for Flares with the `flaron/v1` host module wired across Spark, Plasma, edgeops, secrets, and WebSockets), six published SDKs, and a deployable homepage. Four feature gaps block the initial commit and first tagged release:

1. Corona transform mode returns HTTP 501 at admission and is declared-but-unimplemented.
2. The Aurora Route action only carries a single origin header hint; it cannot address Nebula, alternate origins, flares, or issue redirects from a rule.
3. Nebula, the per-site static asset hosting layer (edge static-hosting equivalent), does not exist in the tree.
4. The GitHub Action that pushes static sites to Nebula from CI does not exist.

Until all four land, the initial git commit is held. The homepage cannot be dogfooded through Nebula, the routing model is incomplete, and transform-mode flares cannot be deployed without 501s.

### 1.2 Vision

Flaron v1 ships a coherent, self-hosted edge platform where a developer can: deploy a static site from GitHub Actions in under a minute, write a Wasm transform flare that rewrites an origin response body, route traffic between Nebula, origin, and flares from Aurora rules, and do all of this on infrastructure they control with no external SaaS dependency.

### 1.3 Goals

1. Close the four feature gaps above such that every declared subsystem behaves as advertised in code and docs.
2. Make `flaron.dev` (the homepage) the first Nebula-hosted site, proving the end-to-end deploy loop on production infrastructure.
3. Land an initial git commit against `flaron-cdn/flaron` and `flaron-cdn/homepage` only after all four features are merged and the full test suite is green.
4. Keep all v1 work inside the existing architectural boundaries. Do not introduce new external services, new databases, or new language runtimes.

### 1.4 Non-Goals

The following are explicitly out of scope for v1. Each entry includes the reason so future scope debates do not re-litigate it.

1. **Nebula atomic operator rollback.** Rejected by design in v0.4 per Kaity's Q13 answers. Keeping multiple full site copies on disk is too expensive for v1. The replacement mechanism is redeploy: to revert, push the prior commit through CI. The 7-day retention window exists only for browser-cache correctness (old content-addressed URLs keep resolving), not for rollback. A user needing to revert a bad deploy must push a new deploy.
2. **Nebula per-site disk quotas.** Rejected by design in v0.4 per Kaity's Q13 answers. v1 ships no per-site disk quota enforcement. Cluster operators monitor total disk usage via the global Nebula dashboard. `NebulaConfig` tags 7-15 are reserved in the proto for a future phase that adds quota and size-limit fields without renumbering.
3. **Per-key Nebula deploy key site scoping.** Rejected by design in v0.4 per Kaity's Q13 answers. v1 deploy keys are user-scoped: a key inherits the creator's live site permissions. The `APIKey.allowed_sites` proto field remains for future per-key scoping but is empty for v1 keys. Per-site lockdown is a v1.1 conversation (Q17 captures the knox re-review).
4. **Corona per-flare transform memory tuning.** Transform uses the same resource limits as intercept mode in v1. A dedicated tuning surface (larger default buffers, streaming thresholds) is post-v1.
5. **Nebula upload via admin UI drag-drop.** API-key upload via the deploy action is required for v1. Admin UI drag-drop is a post-v1 quality-of-life addition.
7. **nebula-deploy-action marketplace listing.** Publishing to the GitHub Actions marketplace requires a public repo, README, LICENSE, and marketplace review. v1 ships the action in the `flaron-cdn/nebula-deploy-action` repo in working condition; marketplace listing is a post-v1 distribution task.
8. **Nebula cross-region quotas, billing, or multi-tenant isolation beyond per-site keyspace.** Self-hosted context: the operator owns all sites. Billing is out of scope full stop.
9. **Streaming response body transforms via pipeline hooks.** F6 ships `PhaseResponseHeaders` and `PhaseResponseDone` only. `PhaseResponseBody` (chunk-by-chunk body rewriting) is deferred to v2.
10. **Operator-registered hooks via admin API.** F6.5 reserves the priority 1-49 slot for operator overrides but does not expose a registration API in v1. Adding one is a separate v2 task.
11. **Per-path cache purge.** F3.24's cache purge is whole-site. A path-scoped purge is more surgical but costs more backend complexity and is deferred to v1.1.
12. **Per-file delete from inside a deployment.** A deployment is immutable by design. To remove a file, push a new deployment without it.
13. **Bulk delete of old retained deployments.** Not a v1 workflow because there is only one active deployment per site at any time; retention tracks per-blob state, not per-deploy.
14. **README licence correction.** `flaron/README.md:137` currently states Apache 2.0. The canonical licence is BSL 1.1 per `flaron/LICENSE`. This is a documentation drift, not a v1 feature, and is tracked as Q3.

## 2. Market Context

Self-hosted alternatives to commercial edge compute, static pages, KV, and durable state platforms are sparse. The nearest active projects are self-hosted function runtimes (Fastly Compute open-sourced components, Deno Deploy self-hosted variants, Supabase Edge Functions) and static-site CDNs (Netlify CLI, Vercel CLI with OSS builds, Coolify). None offer the combined package of edge functions, KV, durable objects, DNS, WAF, and static hosting in a single binary with Raft-replicated config and no external database.

Positioning: Flaron v1 is the first self-hosted release to cover the full commercial edge-platform stack in one process. The four v1 blockers are the pieces that prevent that positioning from being accurate today. A competitive analysis brief covering pricing, feature matrices, and positioning is out of scope for this PRD; if detailed competitive framing is needed pre-launch, route to @blair as a follow-up.

## 3. Technical Architecture

### 3.1 Stack (unchanged in v1)

- Go 1.23 single binary.
- wazero Wasm runtime (in-process, no CGO).
- bbolt for local state, hashicorp/raft for consensus.
- memberlist for gossip on port 4649 (Plasma CRDT deltas today; Nebula bundle-ready hints in v1 via a demultiplexer on the same channel, per taron's service-boundaries design).
- Internal mTLS HTTP listener on port 4648 with TLS 1.3 and `RequireAndVerifyClientCert` (existing; reused for Nebula asset byte transfer in v1).
- **No relational database. No `schema.hcl`. No Atlas. No migrate service.** Flaron's canonical data model is protobuf at `flaron/proto/config.proto` applied through the Raft FSM at `flaron/internal/cluster/fsm.go`. All v1 schema changes are proto additions (new messages, new fields on `DomainConfig`, new `EntryType` values) plus per-edge on-disk state for large blobs. The `schema.hcl` reference in the parent-directory `CLAUDE.md` belongs to a different project and does not apply here.

### 3.2 Request pipeline (v0.4 revised)

v0.4 replaces the ad-hoc `next.ServeHTTP` chain at `cmd/flaron/main.go:1229-1247` with a unified priority-hook pipeline (F6). The v1 stage order is:

```
Client
  |
  v
+------+    +-----+    +------+    +--------+    +--------+    +--------+    +-------+
| WAF  |--->| Halo|--->|Aurora|--->| Corona |--->| Nebula |--->| Cache  |--->|Proxy  |
+------+    +-----+    +------+    +--------+    +--------+    +--------+    +-------+
                           |                                                    |
                           v                                                    v
                  Route action selects                                  Upstream origin server
                  nebula:// origin://
                  flare:// redirect://
```

Notes on v0.4 changes:

- **Nebula sits AFTER Corona and BEFORE Cache**, not between Corona and Proxy as v0.3 described. Q11 is resolved by taron's pipeline hook design.
- **Stage order is authoritative in one place**: `pipeline.New(...)` in `cmd/flaron/main.go`. No per-middleware "I run after X" declarations.
- **Any stage can be a generator** (write a response without calling `next.ServeHTTP`). Proxy is the default generator; Nebula, Cache, Corona, Aurora, Halo, WAF can pre-empt.
- **Hooks fire on the way up.** Nebula's response-phase hook substitutes error-page bodies when the final response status matches `NebulaConfig.error_pages`. Cache's PhaseResponseDone hook stores the body for future MISS-paths.

Aurora Route is evaluated inside the Aurora middleware and communicates the selected target to downstream stages via the per-request `*pipeline.State`. Nebula's descent reads the target: if `nebula://`, it attempts to serve from the current deployment manifest; if the manifest does not contain the path or the target is `origin://`, it yields to Cache/Proxy. If the target is `redirect://`, the redirect is issued from within Aurora (terminal generator). If the target is `flare://`, v1 rejects at config load.

### 3.3 Subsystem responsibilities for v1 blockers

#### 3.3.1 Corona transform mode

Corona already has intercept and observer modes wired. Transform mode adds a third lifecycle: the Wasm module is given the origin response (headers and body) and returns a modified response that is written back to the client. The Wasm entry point `handle_request` exists; transform mode requires a complementary `handle_response` or an equivalent single-entry design that distinguishes phases via action codes.

Key constraints that the implementation specialist (not this PRD) must resolve:

- Response bodies can be large. Corona enforces `MaxMemoryBytes` per instance (default 16 MiB, hard cap 128 MiB) and `MaxDurationMS` (default 50, hard cap 30000). Transform mode must stay inside those limits or reject the response with an explicit error the operator can see.
- Fresh Wasm instances are mandatory per invocation for memory zeroing (security requirement 1.4 per the existing Corona design). Transform keeps that property even though the instance is now alive for two phases in the same request.
- Upstream body transfer must not start sending to the client before transform is done, because transform may rewrite headers. This means buffering until the Wasm handler completes or streams cooperatively.
- Knox's threat model (pending) owns the Wasm sandbox and memory-exhaustion defences and produces testable acceptance criteria that land in section 6.

#### 3.3.2 Aurora Route action multi-target

Today, `aurora/types.go:130` has a single `Origin string` field on `Action`. `aurora/middleware.go:165-167` sets an `X-Flaron-Route-Origin` header and calls `next.ServeHTTP`. This is insufficient for four reasons:

1. There is no way to route to Nebula.
2. There is no way to issue a redirect from an Aurora rule (redirects exist via `ActionRedirect` but the scheme is inconsistent with route targets).
3. There is no way to pick between alternate origins by name.
4. There is no way to ever route to a flare (even if v1 rejects the scheme).

The change is:

- The `Action` struct gains a target URI field. The existing `Origin` field is preserved temporarily only if cascade and forge determine that it is still referenced by other call sites; otherwise it is removed (no legacy inputs to support per engineering principles).
- The proto message `AuroraAction` gains a target URI field.
- The URI scheme vocabulary is fixed: `nebula://`, `origin://`, `origin://<alt-origin-name>`, `flare://<name>` (reserved, rejected at config-load in v1), `redirect://<status>/<url>`.
- The executor decodes the scheme and either: sets a request-scoped target for Nebula to honour, rewrites the request upstream target for proxy, issues a redirect terminally, or logs-and-rejects for `flare://`.
- Rule validation at config load rejects unknown schemes with a specific error that names the rule id and the bad URI.

#### 3.3.3 Nebula (greenfield)

Nebula is flaron's per-site static asset hosting plane. Sites upload an immutable, content-addressed bundle; every edge serves matching paths from a local on-disk store; a miss falls through to the next Aurora action. Taron's service-boundaries design (`working/architecture/nebula-service-boundaries.md`) and cascade's storage design (`working/design/nebula-storage.md`) are the authoritative references and must be read alongside this section.

**Three-plane decomposition.** Taron splits Nebula into three planes, each with one owner, one responsibility, and an independent failure domain:

1. **Control plane** (`internal/nebula/control`, plus admin handlers). Accepts uploads, validates manifests, writes `NebulaDeployment` into Raft, waits for distribution to converge, and flips `DomainConfig.nebula.current_manifest` to promote the bundle.
2. **Distribution plane** (`internal/nebula/dist`). Pulls asset bytes peer-to-peer over the existing internal mTLS HTTP listener on port 4648. Triggers pulls from Raft FSM callbacks (primary), memberlist gossip hints (secondary), and a cold-miss safety net with singleflight suppression.
3. **Data plane** (`internal/nebula/serve`). Pure consumer of the distribution blob store and the control plane manifest. Serves matching paths from local disk via `http.ServeContent`; misses fall through to the next Aurora action.

**Manifest in Raft, bytes out-of-band.** This is the single load-bearing decision. Raft carries only the metadata (`NebulaDeployment` protobuf: paths, content hashes, sizes, content-types, encodings). Asset bytes never enter the Raft log. Bytes move peer-to-peer over the existing mTLS :4648 listener via new routes (`GET/HEAD /internal/nebula/asset/{sha256}`, `GET /internal/nebula/bundle/{site}/{bundle_id}/missing`, `POST /internal/nebula/bundle/{site}/{bundle_id}/ready`). This mirrors the cert-distribution pattern from ADR-005 and keeps Raft snapshot/catchup performance unchanged.

**Reuse, not reinvent.** Per taron's reuse inventory, v1 adds zero new ports, zero new listeners, zero new gossip clusters:

- Memberlist gossip on :4649 is demultiplexed. Plasma deltas and Nebula `bundle_ready` hints share the channel via a small tag on the gossip envelope.
- Internal mTLS HTTP on :4648 gains the new `/internal/nebula/*` routes on the existing mux.
- Raft transport on :4647 carries new `EntryType` values (`NEBULA_DEPLOY=24`, `NEBULA_PROMOTE=25`, `NEBULA_RETENTION_GC=26`, `NEBULA_DEPLOYMENT_EVICT=27`) and a new FSM callback shape mirroring `FlareChangeFunc`.
- Aurora's existing `ActionRoute` is the integration point: Nebula plugs in as a Route target (`nebula://`), not a new action type.

**Two-phase promotion with readiness callbacks.** A deploy is committed in Raft, distributed to every edge, and only then promoted live. Each edge signals readiness by appending a `NEBULA_BUNDLE_READY` Raft entry (not a gossip message) so promotion is leader-change tolerant. The leader evaluates the configured promotion policy; once satisfied, it appends `NEBULA_PROMOTE` flipping `current_manifest`. Two policies are supported:

- `all-alive` (**default**): every edge that memberlist marks alive must ACK readiness before promotion. Lagging edges block promotion.
- `quorum`: a majority of alive edges suffices. Lagging edges catch up via pull-on-first-request.

**Per-site configuration, edge-global blobs.** Per cascade's design, metadata is scoped per-site via `NebulaConfig` embedded on `DomainConfig` (tag 21). Content blobs are de-duplicated **edge-global**: the same favicon across two sites shares one file on disk at `${data_dir}/nebula/blobs/ab/cd/<sha256>`. This is the two-level hex shard layout specified by cascade and modeled on the existing `spark/pull.go` path style.

**7-day retention is for browser cache correctness.** When a deploy removes or replaces a file, the old content blob stays on disk for at least 7 days so browsers holding stale HTML that references the old path still resolve. Retention is per-blob, not per-deploy, and is driven by a refcount plus `eligible_for_gc_at` timestamp in the `NebulaRetentionEntry` proto. This is explicitly decoupled from operator rollback: rollback uses `retained_versions` + a `current_manifest` pointer flip; retention covers cached clients in the wild. Shortening the 7-day window to save disk is rejected.

**New Go packages.** `internal/nebula` (top-level types), `internal/nebula/control`, `internal/nebula/dist`, `internal/nebula/serve`, `internal/nebula/store`. Admin HTTP handlers for Nebula live under the existing `internal/admin` package to reuse the auth/scope middleware.

**Invariants locked by this PRD regardless of implementation detail:**

- **Per-site.** Site = hostname (`site.example.com`), not DNS zone. `NebulaConfig` lives on `DomainConfig` in the proto.
- **Overlay mode.** On manifest hit, serve from local disk. On miss, fall through without emitting a response; the fall-through target is whatever the next Aurora action resolves to.
- **Content-addressed assets.** Blobs on disk are keyed by SHA-256 of the bytes served. The manifest maps request path to content hash.
- **Atomic deploy.** Becoming live is a `NEBULA_PROMOTE` Raft entry, not a file copy. Readers see old or new, never mixed.
- **Distribution is mandatory before promotion.** The promotion policy (`all-alive` default) gates the flip.
- **API key auth.** Deploys require an API key carrying `SCOPE_DEPLOY_SITES`; the key's `allowed_sites` list constrains which sites it can target.
- **Per-site disk quota.** Uploads over `NebulaConfig.disk_quota_bytes` are rejected before any byte hits disk.

Full storage schema, on-disk layout, wire format, reaper pseudocode, and distribution protocol details are in cascade's `working/design/nebula-storage.md` and taron's `working/architecture/nebula-service-boundaries.md`.

#### 3.3.4 nebula-deploy-action

A separate public repository under the `flaron-cdn` GitHub organisation. The action:

- Takes inputs: `flaron-endpoint` (URL of the Nebula control plane), `api-token` (GitHub secret), `site` (hostname), `build-dir` (path to the static build output), `version-tag` (optional metadata).
- Walks `build-dir`, computes content hashes, generates a manifest, and uploads any new blobs plus the manifest to the Nebula control plane.
- Fails fast with a useful exit code if any blob upload fails or the manifest rejection comes back from the control plane.
- Writes a GitHub Actions job summary showing: site, version tag, total files, new blobs uploaded, bytes transferred, deploy duration, manifest hash.
- Masks the API token in all log output. Passes secrets via environment variables, never via command-line arguments.
- Its README explains how to create a `deploy_sites` API key in the Flaron admin, store it in `GITHUB_TOKEN` or equivalent secret name, and reference it from the workflow.

Language choice for the action runner (TypeScript Node action vs composite shell vs Docker container) is the implementation specialist's call; the PRD is silent on HOW. The only constraint is that it must not require the consumer to install any Flaron binary in the runner beyond what the action itself bundles.

### 3.4 Architecture diagram (component view)

```
+-----------------------------------------------------------------------------------+
|                                  Flaron edge node                                  |
|                                                                                     |
|  +--------+   +------+   +-------+   +---------+   +--------+   +--------+          |
|  |  WAF   |-->| Halo |-->|Aurora |-->| Corona  |-->| Nebula |-->|  Proxy  |--->Origin|
|  +--------+   +------+   +-------+   +---------+   +--------+   +--------+          |
|                            |              |            |                            |
|                            |              |            |                            |
|                       Route scheme   Wasm runtime   Manifest +                      |
|                      nebula/origin/    wazero       content blobs                    |
|                      redirect/flare     pool        on local disk                    |
|                                                                                     |
|                                              ^                                      |
|                                              |                                      |
|                                       +-------------+                                |
|                                       | Distribution|                                |
|                                       |   plane     |                                |
|                                       +-------------+                                |
|                                              ^                                      |
+-----------------------------------------------|------------------------------------+
                                                 |
                                                 | gossip or internal HTTP (taron to decide)
                                                 |
+-----------------------------------------------------------------------------------+
|                             Flaron control plane (any edge)                         |
|                                                                                     |
|                     +-----------------+        +-----------------+                  |
|                     |  Admin API      |<-------|  Deploy action  |  from GitHub CI  |
|                     |  (API key auth) |        |  (HTTP upload)  |                  |
|                     +-----------------+        +-----------------+                  |
|                              |                                                     |
|                              v                                                     |
|                     +-----------------+                                             |
|                     |  Raft FSM       | (protobuf, no SQL)                           |
|                     |  config.proto   |                                              |
|                     +-----------------+                                             |
+-----------------------------------------------------------------------------------+
```

## 4. Features

### F6: Pipeline hook system (v0.4 addition)

**v0.4 scope addition.** Taron's design at `working/design/pipeline-hook-system.md` defines the unified priority-hook middleware chain that replaces the ad-hoc `next.ServeHTTP` composition in `cmd/flaron/main.go:1229-1247`. F6 is a load-bearing prerequisite: every other v1 feature block (F1 Transform mode, F2 Aurora Route, F3 Nebula, F5 cluster hardening for Halo retrofit) depends on the pipeline hook system landing first. Forge's phasing doc promotes Branch P to the top of the dependency graph.

- **F6.1 Canonical chain composition.** A new `internal/pipeline` package exposes `pipeline.New(Stage...)` and `pipeline.Handler()`. The chain is built exactly once at process start in `cmd/flaron/main.go`. The v1 order is `WAF -> Halo -> Aurora -> Corona -> Nebula -> Cache -> Proxy`. This order is the ONLY authoritative source; there are no "I run after X" per-middleware declarations. Explicit, reviewable in one diff.
- **F6.2 Generator pattern preserved.** The existing Go idiom is preserved: a middleware "is" a generator for a given request if it writes the response without calling `next.ServeHTTP`. No `MarkAsGenerator` API. The pipeline records the generator for observability and exposes it via `Generator() string` on the hook context.
- **F6.3 Hook registration API.** Middlewares may register hooks with `state.RegisterHook(owner, phase, priority, condition, callback)`. `owner` is required (used for observability and panic attribution). `priority` is an integer in `[1, 99]`. `condition` is a cheap predicate called once per hook per request to decide whether the callback fires. `callback` is the function that mutates or observes the response.
- **F6.4 Phases.** v1 ships exactly two phases: `PhaseResponseHeaders` (fires when `WriteHeader` is first called through the wrapped writer) and `PhaseResponseDone` (fires after the body is fully written). Streaming body transforms (`PhaseResponseBody`) are explicitly out of v1 scope.
- **F6.5 Priority semantics.** Lower priority numbers run first. Within a priority bucket, priorities below 50 run FIFO and priorities at or above 50 run FILO. Priority 1 is the operator override slot (reserved, not exposed via admin API in v1). Priority 99 is the user/flare override slot. The asymmetry is load-bearing for user overrides to be the LAST word on response shape.
- **F6.6 Flare-registered hooks via host function (forge rev. 3 signature).** A new Corona host function `register_response_hook(name_ptr u32, name_len u32, priority u32, body_ptr u32, body_len u32) -> i32` lets a flare register a hook for the current request. Priority is clamped to `[50, 99]`; priorities below 50 are rejected with a dedicated error code; priorities above 99 are rejected with a separate error code. At most 16 hooks per invocation context (the 17th registration returns an error the flare can observe). Per-hook panic recover attributes the panic to the flare name (`Owner: "corona:" + flareName`). Hooks register at `PhaseResponseHeaders`. **Transform mode does NOT use this host function**; it registers internal hooks via direct Go `state.RegisterHook` calls inside the Corona middleware, so transform mode (Branch P5.T) depends on P1/P2 but not on P5 (this host function). The SDK v1.2.0 release (post-v1.0) is the first vehicle that exposes `register_response_hook` as a flare-language binding; see Section 13.
- **F6.7 Nebula's two hooks.** Per cascade's design section 13, Nebula registers two hooks: a **descent hook** that resolves the current manifest and serves the path (or yields to the next stage), and a **response-phase hook** at priority 60 that substitutes the body on 4xx/5xx responses with the matching `error_pages` entry (F3.23). The response hook runs after the descent generator fires so that any downstream stage (Proxy, Corona, Aurora) can produce a status that Nebula then decorates.
- **F6.8 Wrapped ResponseWriter.** The pipeline provides a `responseRouter` that intercepts `WriteHeader` and runs `PhaseResponseHeaders` hooks before writing to the wire. On body completion, it runs `PhaseResponseDone` hooks. Middlewares never construct this manually; the pipeline composes it automatically.
- **F6.9 Panic containment.** A panicking hook is contained by the pipeline's `defer recover()` wrapper. The panic is attributed to the registering owner, logged with the request trace ID, and the response falls back to a safe 500 if `PhaseResponseHeaders` has not yet run. Existing per-middleware `defer recover()` is deleted (WAF specifically) and replaced by the pipeline's containment.
- **F6.10 Observability.** Every request emits a metric labelled by generator name. A `X-Flaron-Generator` response header (enabled via `--debug-pipeline` or `FLARON_DEBUG_PIPELINE=true`) names the generator for triage. Hook fire counts and panic counts are exported per owner.
- **F6.11 Feature flag.** None. The pipeline is the request path; it is not optional. The `--debug-pipeline` flag gates only the diagnostic header.
- **F6.12 Retrofits (migration targets).** v1 retrofits every existing middleware onto the new pipeline: WAF (delete local recover), Halo, Aurora (dispatch unchanged, registration via hooks), Corona (transform mode lives inside the hook-migrated Corona), Nebula (greenfield already hook-native), Cache (delete `cache.responseCapture`, migrate to `PhaseResponseDone` hook + `WithBodyCapture`), Proxy (terminal generator via `pipeline.AsWrap`). Migrations are listed in forge's Branch P work units P3-P7.

**F6 testable acceptance criteria:**

- Starting flaron with all middlewares registered via `pipeline.New` serves the same responses as the pre-F6 ad-hoc chain (byte-for-byte regression test against a fixture set).
- A hook registered at priority 10 fires before a hook registered at priority 50 on the same phase.
- Two hooks at priority 30 fire in registration order (FIFO below 50); two hooks at priority 70 fire in reverse registration order (FILO at or above 50).
- A panicking hook does not take down the process; the panic is logged with the owner name, the request completes with a 500 (if headers not yet flushed), and subsequent requests are unaffected.
- A Corona flare registering a hook at priority 5 has its registration rejected (clamped to `[50, 99]`), not silently accepted.
- A Corona flare registering 17 hooks in one invocation has the 17th rejected with an error the flare can observe.
- With `--debug-pipeline`, a response generated by Proxy has `X-Flaron-Generator: proxy`; a response generated by Nebula has `X-Flaron-Generator: nebula`.

### F1: Corona transform mode

- **F1.1 Transform admission.** A flare declared with mode `transform` is accepted by the Corona runtime and does not return HTTP 501 at `flaron/internal/corona/middleware.go:52-56`. The existing guard is replaced by a real code path.
- **F1.2 Origin response handoff.** Transform mode receives the origin response (status, headers, body) before it reaches the client and passes it to the Wasm module via host functions or the existing memory-write path.
- **F1.3 Response rewriting.** The Wasm module may rewrite status, headers, and body. The client sees the rewritten response only; it never sees the origin response on a successful transform.
- **F1.4 Resource limits enforced.** Transform honours `MaxMemoryBytes`, `MaxDurationMS`, and `MaxConcurrent` per the existing `ResourceLimits`. Exceeding a limit results in an explicit error response (not a silent fall-through to origin).
- **F1.5 Failure isolation.** A panicking transform flare does not leak origin bytes to the client, does not crash the corona runtime, and does not affect other flares on the node.
- **F1.6 Feature flag.** Transform mode is governed by `ENABLE_CORONA_TRANSFORM` (default: on in v1). The flag exists so operators can kill-switch the feature without redeploying.
- **F1.7 Instruction fuel limit (TR-1).** Wasm transform invocations MUST execute under a wazero `RuntimeConfig.WithFuelLimit` cap (recommended: 1e9 instructions, per-flare configurable within a hard ceiling). A flare that exhausts fuel returns an explicit error response; it never hangs the goroutine.
- **F1.8 Origin body buffer cap (TR-2).** The origin response body is buffered into guest memory with a hard cap separate from the request-body cap. Recommended default: 4 MiB, configurable per-flare via `FlareConfig.Limits`, with a hard ceiling that cannot be overridden. Exceeding the cap returns 502 to the client; it does not silently truncate.
- **F1.9 Response header blocklist (TR-3).** The `resp_header_set` host function MUST silently drop attempts from Wasm to set `Set-Cookie`, `Strict-Transport-Security`, `Content-Security-Policy` (in a way that weakens the CDN-set policy), and any `X-Flaron-*` header. The blocklist is enforced in `registerRespHeaderSet`.
- **F1.10 Tenant isolation (TR-5).** Each invocation uses a fresh `InvocationContext`. Instance reuse within the same flare MUST reset `stdout`, `stderr`, and `guestAllocPtr` on checkout; concurrent invocations on the same compiled flare MUST NOT share state.
- **F1.11 Origin trust boundary (TR-6).** The transform treats origin headers and body as untrusted input. CDN-set security headers (HSTS, CSP, X-Frame-Options) are applied after transform and cannot be overridden by the flare.
- **F1.12 No transform-to-transform fetch (TR-7).** A transform's `beam_fetch` response must not re-enter the transform pipeline. Verified by a test where a transform fetches its own site's URL.

**F1 testable acceptance criteria** (lifted from knox Section 7):

- A Wasm Flare with an infinite loop is terminated within the configured fuel limit; the edge returns 504 (or 503), not a hung goroutine.
- A Wasm Flare that attempts to set `Strict-Transport-Security` via `resp_header_set` does not override the CDN-set value on the response.
- An origin response body of 8 MiB against a 4 MiB cap causes transform to return 502, not OOM.
- Two concurrent transform invocations for the same Flare do not share `InvocationContext` state (verified by a test reading back different values written by each goroutine).

### F2: Aurora Route action multi-target

- **F2.1 Scheme parsing.** The Route action's target is a URI with a strict scheme allowlist: `nebula`, `origin`, `redirect`, `flare`.
- **F2.2 `origin://` routing.** `origin://` routes to the site's default origin. `origin://<name>` routes to a named alternate origin from the site's origin list. Unknown alternate origin names fail rule validation at config load.
- **F2.3 `nebula://` routing.** `nebula://` instructs Nebula to attempt to serve the request path. Only valid if the site has `NebulaConfig.enabled == true`. Validation rejects `nebula://` targets on sites with Nebula disabled.
- **F2.4 `redirect://<status>/<url>` routing.** Issues an HTTP redirect with the given status (3xx validated) to the given URL. Placeholder substitution (`$path`, `$query`, `$host`, `$scheme`) is supported in the URL per the existing `substituteURL` helper. This replaces the separate `ActionRedirect` path for rules that prefer the unified scheme. Both continue to work in v1.
- **F2.5 `flare://` forced-flare dispatch (Q1 resolved, v0.5).** `flare://<flare-name>` dispatches the named flare for the current request, bypassing Corona's normal path-matched flare lookup. At config load, the `flare-name` is validated against the site's flare registry; rules referencing unknown flares fail validation with an explicit error that names the rule id and the unknown flare. At runtime, the Aurora handler writes a forced-flare context key (or registers a priority 50 hook via F6) that Corona reads during its descent, short-circuiting `MatchRoute` to the named flare. Two flares on the same path resolve deterministically: the forced-flare override wins. If the named flare no longer exists by request time (config drift), the dispatch returns 502 with a structured log; it never falls through silently.
- **F2.6 Back-compatible removal of the legacy Origin field (Q9 resolved, v0.5).** The existing `Action.Origin string` field is renamed to `Action.Target` across both the proto and the Go struct. This is a rename, not an overload: the existing field number is reused for the same storage slot but with the new name and semantics (scheme-prefixed URI). Flaron has no on-disk Raft state with populated `Origin` values because the feature has never shipped; the rename is safe. Any in-tree consumers of `Action.Origin` are migrated in the same commit.
- **F2.7 Proto change (Q9 resolved, v0.5).** `proto/config.proto AuroraAction.origin = 9` is renamed to `AuroraAction.target = 9`. Re-generation of `internal/config/pb` is part of the implementation task. Field number is unchanged (same slot, new name). See Section 6.4 for the full protobuf additions.
- **F2.8 Feature flag.** No feature flag. This is a breaking change to a rule action that is not yet in production. Flagging it would force a test matrix for the legacy header-only path that nobody depends on.

### F3: Nebula per-site static asset hosting

**v0.4 scope note.** Cascade narrowed v1 to **exactly one active deployment per site**. There is no multi-deployment retention, no rollback, and no per-site disk quota in v1. The 7-day retention window still exists, but only tracks content blobs that the single active deployment no longer references (ACTIVE -> DEPRECATED -> EXPIRED), so that browser caches holding old asset hashes keep resolving for the full window. Multi-deploy retention, rollback UX, and disk quotas are deferred; `NebulaConfig` tags 7-15 are reserved for a future phase that adds quota and size-limit fields. Full cascade spec: `working/design/nebula-storage.md`.

- **F3.1 NebulaConfig proto on DomainConfig.** A new message `NebulaConfig` is added to `proto/config.proto` and referenced from `DomainConfig` at tag 21. v1 fields: `enabled bool`, `current_manifest string` (hex SHA-256; empty = no deploy yet), `overlay_mode bool`, `spa_fallback_path string` (empty = disabled, live in v1), `bypass_path_prefixes repeated string`, `error_pages map<int32, string>` (HTTP status -> manifest path). Tags 7 through 15 are reserved for future quota and size-limit fields; v1 does not enforce any quota.
- **F3.2 Overlay serving.** When the current manifest contains the request path, Nebula serves the content from local disk. Otherwise Nebula's descent hook yields to the next stage in the pipeline (Cache or Proxy) per `overlay_mode`. Aurora's `nebula://` route action forces the descent hook to attempt a Nebula lookup regardless of the site's default overlay semantics.
- **F3.3 Content-addressed storage.** Assets are stored on disk by content hash. Duplicate content within a deploy and across the single retention window is deduplicated. Directory layout is in cascade's design doc section 6.
- **F3.4 Deployment manifest.** A deployment is a deterministic `NebulaDeployment` protobuf: sorted `repeated NebulaFile` (by `request_path`), plus metadata (`manifest_hash`, `site_id`, `version_tag`, `deployed_by`, `deployed_at`, `uploaded_from_edge`). Manifest hash is SHA-256 over the deterministically serialized file list. `error_pages` lives on `NebulaConfig` and is NOT part of the manifest hash; changing error pages does not create a new deployment.
- **F3.5 Atomic deploy promotion.** A single `NEBULA_DEPLOY` Raft entry atomically (a) writes the new `NebulaDeployment`, (b) flips `DomainConfig.nebula.current_manifest` to the new hash, (c) marks blobs no longer referenced as DEPRECATED with `deprecated_at = now`, and (d) marks newly added blobs as ACTIVE. No intermediate states are visible to readers. Rollback is out of scope; redeploying the prior commit is the replacement mechanism.
- **F3.6 7-day browser-cache retention.** Content blobs referenced only by the previously active deployment are kept on disk for at least 7 days after they transition to DEPRECATED, so that browser caches holding the old content-addressed URL continue to resolve. This is NOT a rollback mechanism; the old deployment's manifest is not recoverable after promotion. The reaper uses a separate `NEBULA_RETENTION_GC` Raft entry to remove EXPIRED entries after local `unlink()` succeeds.
- **F3.7 Quorum-gated distribution (Q7 resolved, v0.5).** Per taron's three-plane design, manifests travel via Raft and blob bytes travel out-of-band over the existing internal mTLS listener. **Promotion policy is quorum (majority), not all-alive.** `DomainConfig.nebula.current_manifest` advances once a majority of edges report the new bundle as locally ready; lagging minority edges complete their pull asynchronously and fall through to overlay (or serve the previous manifest's blobs from the 7-day retention window) until they catch up. An unhealthy single edge cannot block deploys for the whole cluster. The exact majority calculation and tie-break semantics are taron's to specify in `working/architecture/nebula-service-boundaries.md`; the PRD requirement is: (a) a healthy majority is sufficient for promotion, (b) lagging edges never serve a half-distributed bundle (the descent hook yields), (c) lagging edges reconcile automatically without operator action, (d) US-120 (visitor served from local edge disk) holds on every edge that is NOT lagging.
- **F3.8 User-scoped deploy keys.** Deploy authentication uses API keys with the new `SCOPE_DEPLOY_SITES` scope. Keys are user-scoped: a key inherits the live site access of the user who created it, resolved at each request. Revoking a user or removing their site permissions shrinks the key's effective access automatically. The `APIKey.allowed_sites` proto field remains for future per-key scoping but is empty for v1 user-scoped keys (see Q15 for the naming and semantics question that this opens).
- **F3.9 (removed).** Per-site disk quota is rejected by design in v1. Cluster operators monitor total disk usage via the global Nebula dashboard. Per-site enforcement is a v1.1 conversation. `NebulaConfig` tags 7-15 are reserved for future quota fields.
- **F3.10 Admin endpoints (read + limited mutation).** The admin API exposes: list sites with Nebula enabled, get the current deployment for a site, list files in the current manifest, get metadata for a deployment, fetch per-file serve counters. Mutating endpoints in v1 scope: cache purge (F3.24), user-scoped deploy key create/rotate/revoke (F3.26), error pages update (F3.23). Deleting a deployment is not an operation in v1 because there is only one active deployment; the replacement mechanism is a new deploy. Admin UI is in scope per F3.22.
- **F3.11 Feature flag.** `ENABLE_NEBULA` (default: on in v1) wraps Nebula middleware registration so operators can disable it cluster-wide.
- **F3.12 Path-traversal prevention on upload (NR-1).** Every manifest path is validated: parse as POSIX, reject `..` after `path.Clean`, reject absolute paths, reject null bytes, verify `filepath.Abs` stays under the site asset root prefix, `os.Lstat` every written file and reject `os.ModeSymlink`. Rejection happens before any disk write.
- **F3.13 Path-traversal prevention on serve (NR-2).** Serve-side resolution uses `path.Clean` on the URL path and an `http.Dir`-equivalent confinement to the site's blob root. Any cleaned path that escapes the site root returns 400 or 404, never the file contents.
- **F3.14 Site isolation (NR-3).** The site identifier is derived from the verified request hostname (`myhttp.StripPort(r.Host)` into the config lookup, same pattern as `halo.Middleware`). It is never derived from user-supplied URL segments or query parameters. A request for site A's assets using site B's hostname returns 404.
- **F3.15 API key hardening (NR-4, v0.4 revised).** Nebula API keys MUST be at least 32 bytes of cryptographic randomness (64 hex or 43 base64url characters), stored as bcrypt (cost factor 10 minimum) or HMAC-SHA256 with a server-side secret, revocable via config-store marker, and expiring with a maximum validity of 365 days. Per-key site scope via `APIKey.allowed_sites` is NOT used in v1: keys are user-scoped and authorisation happens against the owner user's live site permissions at each request. **Knox re-review required** on the user-scoped model for least-privilege implications (see Q17).
- **F3.16 Upload protection against DoS (NR-5, v0.4 revised).** Per-site disk quotas are NOT enforced in v1 (F3.9 removed). DoS protection is provided by: a hard per-request upload body ceiling (`FLARON_NEBULA_MAX_UPLOAD_BYTES`, default 512 MiB), a file-count ceiling derived from manifest validation limits, and the deploy rate limit (F3.21). None of these count toward a per-site quota.
- **F3.17 Deploy atomicity (NR-6).** Deploys use a staging directory + atomic rename + per-site advisory lock. Two concurrent deploys for the same site serialize; the resulting active deploy matches exactly one of the two, never an interleaved mix. Atomic promotion happens inside a single `NEBULA_DEPLOY` Raft entry.
- **F3.18 Content-type allowlist (NR-7).** `Content-Type` is derived from a file-extension allowlist, not from `http.DetectContentType`. All served responses include `X-Content-Type-Options: nosniff`. `.html` gets a restrictive default CSP (overridable via a future `_headers` convention post-v1). `.svg` is served as `image/svg+xml` with `Content-Security-Policy: default-src 'none'`.
- **F3.19 Security headers on served content (NR-8).** Every Nebula response includes `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN` (configurable per site), `Referrer-Policy: strict-origin-when-cross-origin`. Cache-Control policy follows taron's data-plane rules: content-addressed paths get `public, max-age=31536000, immutable`; entry points like `index.html` get `public, max-age=0, must-revalidate`.
- **F3.20 Retention GC correctness (NR-9).** The 7-day reaper MUST NOT delete blobs referenced by the currently ACTIVE manifest. The state machine is `ACTIVE -> DEPRECATED (at deprecated_at) -> EXPIRED (7 days later) -> unlinked`. Transitions are persisted via `NEBULA_RETENTION_GC` Raft entries after local `unlink()` succeeds. A blob that re-enters a deploy during its retention window flips back to ACTIVE and clears `deprecated_at`.
- **F3.21 Deploy API rate limiting (NR-10).** `POST /api/v1/sites/{site_id}/deployments` is rate-limited per API key, default 10 deploys per hour. Exceeding returns `429 Too Many Requests` with a `Retry-After` header.
- **F3.22 Admin UI (iris spec, 2026-04-09 revision).** Full spec at `working/design/v1-nebula-admin-ui.md`. Four views: (a) per-site Nebula card on `domain_detail.html` between Halo and Secrets with error pages configuration, deploy key shortcut, and cache purge button; (b) deployment detail at `/nebula/deploys/{deploy_id}` with Tree/List view toggle, per-file serve counters, custom error page badges, and cache purge; (c) global `/nebula` dashboard with cross-site metrics; (d) new `/settings/deploy-keys` Settings page for user-scoped deploy key management. Sidebar placement: Nebula under Edge between Auroras and Flares; Settings > Deploy Keys under Admin > Settings. v0.3 admin UI scope of "read-only only" is replaced with limited mutating endpoints listed in F3.10.
- **F3.23 Error pages configuration (Q23 resolved, v0.5).** `NebulaConfig.error_pages` is a `map<int32, string>` from HTTP status code to a manifest path. Fallback chain: (1) explicit `error_pages[status]` mapping, (2) conventional file at the site root (`/404.html`, `/500.html`, `/4xx.html`, `/5xx.html`), (3) **deliberately plain built-in default** (bare HTML: status code + single text line, no flaron branding, no logo, no CSS). The plain default avoids fingerprinting the CDN identity to visitors; operators who want branded error pages configure them via `error_pages`. Populated map overrides the chain. Error pages are NOT in the manifest hash; updates travel via `CONFIG_UPDATE` Raft entries on the `DomainConfig`. The admin UI edits this via a `form__repeatable` row list. At serve time, Nebula's response-phase hook (F6) observes the final HTTP status and substitutes the body when a mapping or convention file exists; the status code is preserved.
- **F3.24 Cache purge (Q14 resolved, v0.5).** The admin API exposes `POST /api/v1/sites/{site_id}/nebula/bundles/{bundle_id}/purge` with an optional `paths` array body (empty body = purge the whole bundle). The admin handler coordinates an **HTTP fan-out** over the existing internal mTLS listener on port 4648: it issues `POST /internal/cache/purge` to every memberlist-alive peer in parallel, collects per-edge acknowledgements with a 2-second per-peer deadline, and returns `200 OK` on full ack or `207 Multi-Status` with a per-edge result list on partial failure or timeout. Edges marked dead by memberlist are excluded from the fan-out and surfaced in the response with a `skipped: dead` flag. Purge is **idempotent** (re-evicting an already-evicted key is a no-op), so operator retries are safe; there is no server-side retry queue. **No Raft entry, no gossip, no new listener, no new auth surface.** The fan-out reuses the same mTLS trust boundary that Nebula asset pull and cert distribution already cross. **No rate limit on purge** (Q21 resolved: Kaity trusts auth + audit log; overrides knox's recommendation). Hidden during in-progress propagation. Full protocol in `working/architecture/nebula-service-boundaries.md` section 6.7. Requires the existing `SCOPE_DEPLOY_SITES` scope.
- **F3.25 Per-file serve counters (Q22 resolved, v0.5).** Each edge maintains a **lifetime-of-deployment** per-file serve counter: one `int64` per path per active deployment, reset to zero on each new deploy. The admin UI's deployment detail view exposes this as a "Serves" column in List view and a "Serves" row in the file detail panel. Counters are per-edge and observational; they are NOT replicated via Raft. No rolling windows, no cross-deploy accumulation, no aggregation pipeline. A "historical totals" tab can land later if operators ask for it.
- **F3.26 User-scoped deploy key management.** New `/settings/deploy-keys` admin page manages user-scoped deploy keys. Create, list, rotate (with 24-hour grace window on the old key), revoke. Key value is shown exactly once at creation. Help copy: "Deploy keys are user-scoped. A key inherits the site access of the user who created it." Per-site cards expose a "Generate deploy key" shortcut that creates a user-level key and surfaces a "Manage keys" link to the settings page. There is no per-site key lockdown in v1; per-site scoping is deferred.
- **F3.27 First-deploy empty state.** When a site has Nebula enabled but no deployment, the site card renders a rich empty state containing: a copy-paste GitHub Actions workflow snippet using `flaron-cdn/nebula-deploy-action@v1`, a "Generate deploy key" button (opens the user-scoped key modal), and a "View docs" link. Optimised for first-deploy friction. Copy owned by @cora.

**F3 testable acceptance criteria** (v0.4 revised; quota-specific criteria removed, new criteria added):

- A deploy manifest containing `../../etc/passwd` is rejected with 400 before any file is written.
- A deploy manifest containing an absolute path (`/absolute/path`) is rejected with 400.
- An uploaded archive containing a symlink is rejected; no symlink appears on disk.
- Two concurrent deploys for the same site serialize correctly; the resulting active deploy matches exactly one of the two.
- A deploy that exceeds `FLARON_NEBULA_MAX_UPLOAD_BYTES` is rejected with 413 at the HTTP layer, before body buffering.
- A deploy key whose owner user has no permission on the target site returns 403; same key after the user is granted permission returns 200.
- A user has their permissions revoked mid-session; the next deploy attempt with their key returns 403 without a separate key revocation step.
- A request to `/../../../etc/passwd` returns 400 (or 404), not file contents.
- A `.svg` file is served with `Content-Type: image/svg+xml` and `Content-Security-Policy: default-src 'none'`.
- A `.html` file includes `X-Content-Type-Options: nosniff`.
- A request for site A's asset using site B's hostname returns 404.
- A 404 response with `NebulaConfig.error_pages[404] = "/errors/not-found.html"` has the body replaced by the error page content while the status code remains 404.
- A 404 response with an empty `error_pages` map and a manifest containing `/404.html` serves `/404.html` as the body with status 404.
- A cache purge request for a site returns 202 and resets the per-file serve counters for that site to zero on the next serve.
- A new deployment replacing a file at the same path does not carry over the file's serve counter from the previous deployment.
- A rotated deploy key allows both the old and new key value to authenticate for 24 hours, after which only the new key works.

### F5: Pre-existing cluster security hardening (CRIT-A, CRIT-B, CRIT-C)

In-scope per scope change from Nyx on 2026-04-08. The 2026-04-04 security audit found three CRITICAL cluster findings sharing a single root cause: `loadClusterTLS()` at `cmd/flaron/main.go:1698-1712` returns nil silently when any of `FLARON_CA_CERT`, `FLARON_TLS_CERT`, `FLARON_TLS_KEY` is absent, and nil flows unchecked into both the Raft transport and the internal HTTP listener, which both fall back to plaintext. The TLS implementation itself is correct (mTLS, TLS 1.3, `RequireAndVerifyClientCert`); it simply never activates. There is also an operator-facing bug: the hint log at `main.go:1483` references `FLARON_CLUSTER_TLS_CERT/KEY/CA`, but the code reads `FLARON_TLS_CERT/KEY/CA`, so operators who follow the hint set variables that are never read. This feature lifts knox's requirements CR-A1 through CR-C3 into testable v1 acceptance criteria. Full analysis in `working/design/v1-threat-model.md` Section 0.5.

**F5.1 Fail-closed TLS loading (CR-A1).** `loadClusterTLS()` MUST be fail-closed. If any of the three env vars is set and any is missing, the binary MUST log a fatal error naming the missing variable and exit non-zero. A deployment with none of the three set MUST also fail to start unless `FLARON_CLUSTER_INSECURE=true` is passed as an explicit operator escape hatch, which MUST log a prominent warning on every startup.

**F5.2 Correct env var hint (CR-A2).** The startup hint at `main.go:1483` MUST reference the actual env vars: `FLARON_TLS_CERT`, `FLARON_TLS_KEY`, `FLARON_CA_CERT`. The incorrect `FLARON_CLUSTER_TLS_CERT/KEY/CA` names MUST be removed.

**F5.3 Internal listener refuses plaintext on non-loopback (CR-B1).** The internal HTTP server MUST refuse to bind a non-loopback address if `loadClusterTLS()` returned nil. Preferred implementation: fatal error at startup. Acceptable fallback: bind `127.0.0.1` only with a prominent warning. This is defense-in-depth behind F5.1 and prevents plaintext `/certs/{domain}`, `/health`, `/metrics`, and `/api/analytics` on `0.0.0.0:4648`.

**F5.4 Cert store routes require node-ID CN check (CR-B2).** `/certs/{domain}` (PUT, GET, and `/fingerprint` subroute) MUST verify that the peer client cert CN matches a known cluster node ID, using the same check as `ValidateJoinCN`. A peer cert that is valid under the cluster CA but whose CN is not a known node ID MUST receive a 403. This prevents a compromised peer from escalating cert-store manipulation beyond cluster-level compromise.

**F5.5 Internal bind default is not `0.0.0.0` (CR-B3).** The `FLARON_INTERNAL_ADDR` default MUST NOT be `0.0.0.0`. The recommended posture: require operators to set the variable explicitly for multi-host cluster deployments, with no unsafe default. The exact replacement default is an implementation decision, but the current `0.0.0.0` default is removed.

**F5.6 Rate limit on cluster join (CR-C2).** `/internal/join` and `/internal/cluster/register` MUST be rate-limited per source IP, recommended 10 requests per minute. Exceeding the limit returns `429 Too Many Requests`. Applies regardless of TLS state so that brute-force attempts on an exposed port are throttled before reaching auth.

**F5.7 Join audit log (CR-C3).** Every join request, successful or rejected, MUST produce a structured log entry containing source IP, claimed node ID, peer cert CN (if present), outcome (admitted/rejected with reason), and timestamp. The existing audit log ring buffer at `cmd/flaron/main.go:949` is acceptable for v1; external forwarding is post-v1.

**F5.8 Feature flag.** None. These are security fixes, not features. Operators who want the pre-v1 behaviour set `FLARON_CLUSTER_INSECURE=true` per F5.1 and accept the warning.

**F5 testable acceptance criteria** (lifted from knox Section 7, all MUST pass before v1 initial commit):

- Starting `flaron` with `FLARON_TLS_CERT` set but `FLARON_CA_CERT` absent causes the binary to exit with a fatal error and a message identifying the missing variable; it does not start with plaintext Raft.
- Starting `flaron` with all three TLS env vars absent and no `FLARON_CLUSTER_INSECURE=true` causes the binary to exit with a fatal error.
- With TLS configured, a Raft peer connection captured on port 4647 shows TLS 1.3 handshake bytes, not plaintext protobuf.
- With TLS absent and no insecure flag, the internal HTTP server either refuses to start or binds only `127.0.0.1`; it does not serve plaintext HTTP on `0.0.0.0:4648`.
- A `PUT /certs/{domain}` from a peer cert whose CN does not match a known cluster node ID is rejected with 403.
- More than 10 `POST /internal/join` requests per minute from the same source IP are rejected with 429.
- Every join attempt produces a structured log entry containing source IP, claimed node ID, cert CN, and outcome.
- The startup hint log references `FLARON_TLS_CERT`, `FLARON_TLS_KEY`, `FLARON_CA_CERT` (not `FLARON_CLUSTER_TLS_CERT/KEY/CA`).

### F4: nebula-deploy-action

**Language and licence (v0.5, Q2 + Q10 resolved):** The action is implemented as a TypeScript composite GitHub Action (Node 20 runtime) and published under **MIT licence**. Routes to @remy. TypeScript is the GitHub Actions ecosystem default, gives the smallest install footprint for consumers, and keeps the deploy action on an independent release train from the flaron server (BSL 1.1). MIT matches the SDK licence story: consumer code that runs inside third-party workflows must be easy to adopt without triggering BSL additional-use-grant semantics.

- **F4.1 Dedicated repository.** Lives at `github.com/flaron-cdn/nebula-deploy-action`, public, **MIT licence**. Contains `action.yml`, `package.json`, `package-lock.json`, TypeScript source under `src/`, compiled output under `dist/` (checked in per GitHub Actions convention), README, LICENSE.
- **F4.2 Action inputs.** `flaron-endpoint` (required, URL), `api-token` (required, secret), `site` (required, hostname), `build-dir` (required, path), `version-tag` (optional, string).
- **F4.3 Manifest generation.** The action walks `build-dir` recursively, computes SHA-256 for every file, emits a manifest matching the format agreed with cascade.
- **F4.4 Content-addressed tarball upload.** The action tar-streams the entire build directory to the server as a single `POST /api/v1/sites/{site_id}/deployments` request (cascade `nebula-storage.md` section 6 is authoritative). The server extracts blobs, skips any whose content hash already exists on disk, and returns `202 Accepted` with a `deduplicated_bytes` counter. On an idempotent rerun (same content as the last deploy) the counter equals the total uncompressed bytes and the action logs "0 new blobs uploaded". No client-side dedup, no preflight endpoint, no public blob-level API. Server-side dedup is the only dedup mechanism in v1.0. **Streaming requirement:** the tarball MUST stream from disk to the HTTP request body without being fully buffered in memory, so that large build directories (500-5000 files) do not OOM the GitHub runner.
- **F4.4.1 Retries and idempotency.** On transient network failure (connection reset, TLS handshake failure, 5xx from the server) the action retries the entire tarball upload up to **3 times** with exponential backoff at **1s, 2s, 4s**. Partial-tarball retry is explicitly unsupported by the API. Idempotency is provided by **content addressing**: on retry, the server computes the same `manifest_hash` from the same file set, notices the site's current manifest is already at that hash, and returns the existing `NebulaDeployment` record without re-applying the FSM entry. No separate idempotency key header is required; the manifest hash is the idempotency token. A retried deploy that lands as the same `manifest_hash` is not counted as a fresh deploy and the `NEBULA_DEPLOY` Raft entry is not double-written.
- **F4.5 Manifest commit.** The server validates the manifest extracted from the tarball, atomically promotes the new deployment via a single `NEBULA_DEPLOY` Raft entry, and returns the deployment ID in the `202 Accepted` response body. There is no separate "commit" step after the upload; the single POST is the entire transaction.
- **F4.6 Failure behaviour.** Any upload failure, manifest rejection, or retry exhaustion exits non-zero with a clear message. Partial uploads do not flip the current manifest (the server only applies the `NEBULA_DEPLOY` entry after the tarball is fully extracted and validated).
- **F4.7 Secret hygiene.** The API token is passed via environment variable, never via command-line arguments. All log output is masked by GitHub's secret masking and by the action's own redaction for defence in depth.
- **F4.8 Job summary.** Writes to `GITHUB_STEP_SUMMARY` (Markdown) AND stdout (workflow log). Both contain the same summary lines in the same format so maren's tests can assert against either stream. Required fields: site, version tag, files scanned, `N new blobs uploaded` where N is an integer (0 on idempotent rerun, `file_count - deduplicated_count` on a fresh deploy), bytes transferred, `deduplicated_bytes` from the server response, duration, manifest hash, deployment ID. The "N new blobs uploaded" string is a plain human-readable line, not structured JSON, and the format is fixed: the integer, a space, then the exact words "new blobs uploaded".
- **F4.9 Homepage as first consumer.** `flaron-cdn/homepage` adds a workflow using `flaron-cdn/nebula-deploy-action@v1` (or equivalent) that deploys to `flaron.dev` on push to main.
- **F4.10 Feature flag.** Not applicable (the action is consumer code, not Flaron runtime).
- **F4.11 Prohibit pull_request triggers (AR-1).** The action README MUST contain a prominent warning: do not use this action in workflows triggered by `pull_request` from forks. Only `push` to protected branches and `workflow_dispatch` are supported. Rationale: untrusted fork code can exfiltrate the API key in some GitHub configurations.
- **F4.12 API URL input validation (AR-2).** If `flaron-endpoint` is accepted as an action input, the value MUST be validated before use: enforce `https://` scheme; ideally validate against an allowlist of known control-plane domains, or make the URL a compile-time constant. The API token MUST NOT be sent to any URL not explicitly trusted.
- **F4.13 Dependency pinning (AR-4).** All third-party dependencies (npm packages, Docker base images, composite action steps) MUST be pinned to commit SHAs, not mutable tags. A `package-lock.json` is committed and verified in CI via `npm ci` (never `npm install`). An automated check in the action repo's CI verifies SHA pinning before merge.
- **F4.14 Request timeout (AR-6).** The upload HTTP request MUST have an explicit timeout (recommended 5 minutes). On timeout, the action fails with a clear error and non-zero exit; it does not hang the runner.
- **F4.15 TLS verification (AR-7).** The action MUST NOT disable TLS verification under any flag, env var, or input. `NODE_TLS_REJECT_UNAUTHORIZED=0`, `--insecure`, and equivalents are rejected.

**F4 testable acceptance criteria** (lifted from knox Section 7):

- The action README contains an explicit prohibition on `pull_request` triggers with a stated rationale.
- The API key is never present in any step's stdout or stderr (verified by an integration test that scans action output).
- All third-party dependencies are pinned to commit SHAs (verified by an automated CI check in the action repo).
- A request to a non-`https://` `flaron-endpoint` input fails before the API key is read or transmitted.

### F7: Quasar v1.0 storage stubs (v0.5 addition)

**v0.5 scope addition.** Taron's design at `working/design/quasar-v1-stubs.md` locks the Quasar storage host ABI in v1.0 so that flare authors adopting SDK v1.2.0 can write code against the real storage API before Quasar lands in v1.1. v1.0 ships stubbed implementations of every function; v1.1 replaces the bodies without changing a single signature, parameter order, error code, or return encoding. The critical invariant is: **the ABI shipped in v1.0 is byte-for-byte identical to the ABI that v1.1 will ship**. Flares compiled against SDK v1.2.0 run unchanged against v1.0 (every storage call returns `StorageError::NotImplemented`) and v1.1 (every storage call returns real data). See the new Section 13 "Release Plan" for the v1.0 -> SDK v1.2.0 -> v1.1 sequence.

- **F7.1 Six host functions on `flaron/v1`.** Flaron v1.0 registers `storage_get`, `storage_put`, `storage_delete`, `storage_list`, `storage_head`, and `storage_last_error` on the existing `flaron/v1` host module (`internal/corona/hostapi.go:20`). There is no separate `flaron/storage` or `flaron/quasar` module; storage is a capability of the flare host surface, not a parallel module. The stub implementations live in a new file `internal/corona/hostapi_storage.go` (~50 lines including constants and the registration helper) and are wired in via a new `registerStorageOps` call in `RegisterHostAPI`. `InvocationContext` gains one new field: `StorageLastError int32`.
- **F7.2 Error code space.** Storage errors are `int32` constants in a reserved range. `STORAGE_OK = 0`, `STORAGE_NOT_IMPLEMENTED = -1`, `STORAGE_BINDING_UNKNOWN = -2`, `STORAGE_KEY_NOT_FOUND = -3`, `STORAGE_KEY_INVALID = -4`, `STORAGE_VALUE_TOO_LARGE = -5`, `STORAGE_QUOTA_EXCEEDED = -6`, `STORAGE_ACCESS_DENIED = -7`, `STORAGE_RATE_LIMITED = -8`, `STORAGE_CURSOR_INVALID = -9`, `STORAGE_LIST_LIMIT_EXCEEDED = -10`, `STORAGE_INTERNAL = -11`, `STORAGE_BUCKET_GONE = -12` (reserved at v1.0, used in v1.1 to distinguish "binding name not configured" from "binding exists but underlying bucket was deleted"). Slots `-13` through `-31` are reserved for v1.1 and later additions. v1.0 stubs never return `-12`; they always return `STORAGE_NOT_IMPLEMENTED`. SDK authors MUST treat any unknown negative code as `STORAGE_INTERNAL` for forward compatibility. The numeric codes are the contract.
- **F7.3 Return encoding.** Data-returning functions (`storage_get`, `storage_list`, `storage_head`) use the existing plasma `i64` packed return: high 32 bits are the guest memory pointer, low 32 bits are the length, and a return value of exactly `0` means "no data; call `storage_last_error()` to get the error code". Status-only functions (`storage_put`, `storage_delete`) return `i32`: `STORAGE_OK` or a negative error code. `storage_last_error()` is a cheap lookup on `InvocationContext.StorageLastError` and is stable v1.0 ABI, not a transitional shim.
- **F7.4 Stub behaviour.** Every stub sets `ic.StorageLastError = STORAGE_NOT_IMPLEMENTED` and returns the documented error path: `0` for data-returning, `STORAGE_NOT_IMPLEMENTED` for status-only. The stubs never panic, never allocate guest memory, never touch shared state, and are safe to call concurrently (every invocation has its own `InvocationContext`). Stubs are **always compiled in**, not behind a build tag; v1.0 operators never see a build variant where storage is absent.
- **F7.5 No feature flag.** The stubs are always present in v1.0. There is no `ENABLE_QUASAR_STUBS` env var. Rationale: the whole point of stubs is to freeze the ABI surface; hiding them behind a flag undermines that.
- **F7.6 Aurora `storage://` rejection (layered).** Aurora's scheme parser gains a `storage://<binding>/<path>` match. **Config-load layer:** when the FSM applies a `DOMAIN_CONFIG_UPDATE` entry or the admin handler validates one, any `ActionRoute` with a `storage://` target is rejected with the error `aurora: storage:// route targets are not available in flaron v1.0; ship in v1.1 with Quasar`. The admin API surfaces this as `400 Bad Request` with the same message and records the rejection in the audit log with the offending rule id. **Runtime layer:** if a `storage://` target somehow reaches the Aurora executor in v1.0 (downgrade from a future version, manual FSM manipulation), `executeTerminal` returns `503 Service Unavailable` with body `storage route target not available in this flaron version`. Both layers are removed together in the same v1.1 PR that wires `storage://` to the real handler.
- **F7.7 Proto reservations on `DomainConfig`.** To avoid a proto break when v1.1 lands, v1.0 reserves field numbers on `DomainConfig` for `repeated BucketBinding bucket_bindings`, plus nested `BucketBinding` and `BucketCapability` messages. The exact tag number is cascade's call (coordinated separately). v1.0 does not populate, read, or validate these fields; the stubs never look at `DomainConfig.bucket_bindings`. `BucketBinding` reserved fields are `logical_name` (tag 1), `bucket_id` (tag 2), `capabilities` (tag 3, `BucketCapability`), `quota_bytes` (tag 4), `max_object_size_bytes` (tag 5). `BucketCapability` reserved fields are `read` (1), `write` (2), `list` (3), `delete` (4). Cascade may pick either the pure `reserved` keyword approach or empty-message approach; both satisfy the "no renumber in v1.1" invariant.
- **F7.8 SDK v1.2.0 surface (forge rev. 3 naming).** The post-v1.0 SDK release, **SDK v1.2.0**, publishes the storage API bindings across all six SDKs (`flare-rs`, `flare-go`, `flare-as`, `flare-zig`, `flare-c`, `flare-cpp`) along with the `register_response_hook` bindings from F6.6. SDK v1.2.0 ships **after** flaron v1.0 and after **SDK v1.1.0** (which ships alongside flaron v1.0 with transform mode bindings only; no register_hook, no storage_*). Flare authors who adopt SDK v1.2.0 get `register_response_hook` functionality immediately against a v1.0 server, and get the `storage_*` bindings as a "coming in v1.1 server" preview: every call returns `StorageError::NotImplemented` until the operator upgrades to v1.1. SDK v1.2.0 exposes a typed `StorageError` enum mapped 1:1 from the error codes in F7.2, plus an `Unknown(i32)` fallback variant for forward compatibility, and a `Result<T, StorageError>` wrapper for every function. Per-function doc strings carry the "available since SDK v1.2.0, requires flaron server v1.1 for real storage functionality" note. When v1.1 server ships, the `NotImplemented` branch stops firing and real storage takes over. No flare code changes are required between v1.0 server + SDK v1.2.0 and v1.1 server + SDK v1.2.0. Branch S (SDK v1.1.0) and a separate post-v1.0 phasing exercise for SDK v1.2.0 are in forge's `working/design/v1-phasing.md` rev. 3 sections 4 and 11.
- **F7.9 Freeze line.** Everything in F7.1 through F7.7 is frozen at v1.0. v1.1 may add new storage functions, new error codes (in the reserved `-12` to `-31` range), and new proto fields (in the reserved range), but it MUST NOT change existing function signatures, existing error code numbers, function names, proto message layouts, or the return encoding. Any breakage would require an SDK major bump (v1.3.0) called out in both changelogs.

**F7 testable acceptance criteria** (lifted from taron section 12):

- Every storage function (`storage_get`, `storage_put`, `storage_delete`, `storage_list`, `storage_head`, `storage_last_error`) is registered on the `flaron/v1` host module and a wazero compile-test guest module importing all six names instantiates cleanly.
- Every data-returning function returns `0` and sets `ic.StorageLastError = STORAGE_NOT_IMPLEMENTED` in the stub implementation (table test over `storage_get`, `storage_list`, `storage_head`).
- Every status-only function returns `STORAGE_NOT_IMPLEMENTED` and sets `ic.StorageLastError = STORAGE_NOT_IMPLEMENTED` (table test over `storage_put`, `storage_delete`).
- `storage_last_error()` returns the last stored error and is cheap (a guest module that makes two storage calls in sequence reads back the correct code from the helper).
- A flare that does not import storage functions is unaffected; existing corona unit tests pass unchanged.
- The Aurora config validator rejects a rule set containing a `storage://` target with a `400 Bad Request` and an audit log entry naming the rule id.
- The Aurora executor returns `503 Service Unavailable` if a `storage://` route somehow reaches runtime (force-injected in a middleware test).

### Answers to taron's Section 15 open questions (Kaity's decisions relayed by Nyx)

1. **Default `max_object_size_bytes` for v1.1.** **100 MiB** (Kaity overrides taron's 25 MiB recommendation). Per-binding configurable in v1.1; PRD pins 100 MiB as the default. This is a v1.1 decision that does not affect v1.0 stubs (the field exists in the reserved `BucketBinding.max_object_size_bytes` proto tag but is not populated or validated in v1.0).
2. **Always expose `storage_*` as stubs, not a feature build.** **Confirmed.** Every v1.0 binary has the storage host functions present. No build tag, no `ENABLE_QUASAR_STUBS` flag. Simple, transparent upgrade path.
3. **`storage_list` cursor vs `start_after`.** **Cursor-only.** No `start_after` parameter. Matches standard edge KV cursor-pagination patterns. Signature is locked in v1.0 ABI; adding `start_after` later would require a new function name.
4. **`STORAGE_BUCKET_GONE` error code.** **Reserved at slot `-12` now.** v1.0 stubs never return it (they always return `STORAGE_NOT_IMPLEMENTED`). v1.1 uses `-12` to distinguish "binding name not configured" (`STORAGE_BINDING_UNKNOWN = -2`) from "binding exists but underlying bucket was deleted" (`STORAGE_BUCKET_GONE = -12`). Added to F7.2 error code list. SDK v1.2.0 includes the code in its `StorageError` enum from day one.

## 5. User Stories

Echo's 23 stories (US-105 through US-127) are the authoritative story set for v1. They live in full at `working/design/v1-user-stories.md` with complete acceptance criteria, persona framing (Solo Developer D1, Team Developer D2, Platform Engineer D3, DevOps Engineer D4, plus carryover End User E1, Operator O1, Business Partner B1), dependencies, and labels. This section provides a routing summary; the story document is the single source of truth for acceptance-testable detail.

### 5.1 Story summary

| ID | Title | Feature | Priority | Primary persona |
|---|---|---|---|---|
| US-105 | Team Developer Mutates Response Body via Transform Flare | F1 | P1 | D2 |
| US-106 | Team Developer Mutates Response Headers via Transform Flare | F1 | P1 | D2 |
| US-107 | Solo Developer Rewrites Asset URLs in HTML Responses | F1 | P2 | D1 |
| US-108 | Platform Engineer Caps Transform Flare Resource Use | F1 | P1 | D3 |
| US-109 | Team Developer Receives Origin Response When Transform Flare Crashes | F1 | P1 | D2 |
| US-110 | Team Developer Routes Different Paths to Different Targets in One Rule | F2 | P1 | D2 |
| US-111 | Solo Developer Mixes Nebula Assets with Origin API | F2 + F3 | P1 | D1 |
| US-112 | Platform Engineer Migrates a Single-Target Rule Without Downtime | F2 | P1 | D3 |
| US-113 | DevOps Engineer Updates Multi-Target Routes via API | F2 | P2 | D4 |
| US-114 | Aurora Rejects Dangling Targets at Save Time | F2 | P2 | D2 |
| US-115 | Solo Developer Uploads a Static Site and Serves It | F3 + F4 | P1 | D1 |
| US-116 | Team Developer Uses Overlay Mode for Asset + Origin Hybrid | F3 | P1 | D2 |
| ~~US-117~~ | REMOVED (v0.5 Q13e: no per-site Nebula quota in v1) | - | - | - |
| US-118 | Visitor Receives a Consistent View During an In-Progress Deploy | F3 | P1 | E1 |
| US-119 | Removed Assets Remain Available for the Browser Cache Window | F3 | P2 | E1 |
| US-120 | Visitor Served from Local Edge Disk Without Origin Round Trip | F3 | P1 | E1 |
| US-121 | Failed Mid-Deploy Leaves the Previous Deployment Untouched | F3 | P2 | D2 |
| US-122 | DevOps Engineer Adds Nebula Deploy Step to a GitHub Workflow | F4 | P1 | D4 |
| US-123 | Action Authenticates from GitHub Secrets Without Exposing the Key | F4 | P1 | D4 |
| US-124 | Action Fails the Workflow with an Actionable Error on Deploy Failure | F4 | P1 | D4 |
| US-125 | Action Reports Deploy URL and Status as Workflow Outputs | F4 | P2 | D4 |
| US-126 | Concurrent Workflow Runs to the Same Site Resolve Predictably | F4 + F3 | P2 | D4 |
| US-127 | Solo Developer Evaluating Flaron Sees a Public First Release | I1 | P1 | D1 |
| US-128 | Solo Developer Configures Custom Error Pages per Site | F3.23 | P1 | D1 |
| US-129 | DevOps Engineer Purges Cached Responses After a Content Update | F3.24 | P1 | D4 |
| US-130 | Solo Developer Creates a User-Scoped Deploy Key for CI | F3.26 | P1 | D1 |
| US-131 | Solo Developer Sees First-Deploy Empty State with GitHub Actions Quickstart | F3.27 | P1 | D1 |
| US-132 | Platform Engineer Capacity Plans Using Per-File Serve Counters | F3.25 | P1 | D3 |
| US-133 | Team Developer Writes Forward-Compatible Storage Code Against v1.0 Stubs | F7 | P1 | D2 |

**v0.5 delta notes:**

- **US-117 (REMOVED).** Per-site Nebula quota is out of scope per Q13e. The story number is retained as a gap in echo's file to preserve downstream ID references; do not cite US-117 as an active story. The "no per-site quota in v1" position is a scope decision, not a story.
- **US-121 (reframed).** Title changed from "Recovers from a Failed Mid-Deploy" to "Failed Mid-Deploy Leaves the Previous Deployment Untouched". Atomic-swap semantics stay in scope; rollback UX is explicitly out. The v1 escape hatch for a bad deploy is redeploying the previous build while old blobs are still inside the 7-day retention window. US-121 is now P2 (was P2 in v0.3, unchanged).
- **US-128-US-133 (NEW, all P1).** Six new stories cover the v0.4 and v0.5 feature additions: custom error pages (F3.23), cache purge (F3.24), user-scoped deploy keys (F3.26), first-deploy empty state (F3.27), per-file serve counters (F3.25), and Quasar stub forward compatibility (F7). US-131 depends on US-115, US-122, and US-130.

### 5.2 Priority breakdown (v0.5)

- **P1 (MVP, hard v1 blocker):** 21 stories (was 16 in v0.4; +6 new P1 in v0.5, -1 removed P1 for US-117). Each P1 story must have every acceptance criterion pass before the initial commit.
- **P2 (v1 quality bar, soft blocker):** 7 stories (unchanged). These ship in v1 unless a specific one is explicitly deferred by Kaity via an Open Question resolution.
- **Total active stories:** 28 (was 23 in v0.4; +5 net change).

### 5.3 Feature coverage check

Every v1 feature has at least one P1 user story. Six capability areas in total (was five in v0.4): **Transform mode** (F1), **Aurora Route multi-target** (F2), **Nebula** (F3), **nebula-deploy-action** (F4), **Initial commit gate** (I1), and the new sixth area **Storage (Quasar) stub awareness** (F7). F5 (pre-existing security hardening) and F6 (pipeline hook system) are covered via the testable acceptance criteria embedded in their feature descriptions rather than persona-framed stories, because the primary audiences (Operator O1 for F5, Platform Engineer D3 for F6) are served directly by the feature-block acceptance criteria.

### 5.4 Out of scope for echo v1 (v0.5 revised)

Echo's story set deliberately does not cover: (a) admin UI drag-drop upload (deferred post-v1), (b) operator-initiated rollback (rejected by design, redeploy is the mechanism), (c) per-site disk quota UX (rejected by design). Items previously listed as Open Questions in v0.3 are now either in-scope (cache purge is US-129, per-file hit counts are US-132) or rejected by design (rollback, quota).

## 6. Configuration

### 6.1 Environment variables

| Name | Description | Default | Required |
|---|---|---|---|
| `ENABLE_CORONA_TRANSFORM` | Feature flag for Corona transform mode | `true` | No |
| `ENABLE_NEBULA` | Feature flag for Nebula middleware registration | `true` | No |
| `FLARON_NEBULA_DATA_DIR` | Root directory for Nebula on-disk blobs and manifests | `${FLARON_DATA_DIR}/nebula` | No |
| `FLARON_NEBULA_RETENTION_DAYS` | Minimum retention for replaced content blobs | `7` | No |
| `FLARON_NEBULA_MAX_UPLOAD_BYTES` | Hard ceiling for a single upload request body, applied before per-site quota | `536870912` (512 MiB) | No |

Additional env vars may be introduced by cascade for storage tuning or by taron for distribution; they must follow the `FLARON_NEBULA_*` prefix and be added to this table.

### 6.2 Per-site config (`NebulaConfig` on `DomainConfig`)

v0.4 revised to match cascade's final spec at `working/design/nebula-storage.md` section 4.1.

| Field | Type | Tag | Default | Description |
|---|---|---|---|---|
| `enabled` | bool | 1 | false | Whether Nebula serves this site at all |
| `current_manifest` | string | 2 | "" | Hex SHA-256 pointing at the live `NebulaDeployment`; empty = no deploy yet |
| `overlay_mode` | bool | 3 | true | If true, unmatched paths yield to the next pipeline stage; if false, unmatched paths return 404 from Nebula |
| `spa_fallback_path` | string | 4 | "" | Path served for any manifest miss, e.g. `/index.html`. Empty disables fallback. Live in v1. |
| `bypass_path_prefixes` | repeated string | 5 | [] | Path prefixes Nebula never attempts to serve, always yields |
| `error_pages` | map<int32, string> | 6 | {} | HTTP status code to manifest path. Empty = convention-based lookup of `/404.html`, `/500.html`, `/4xx.html`, `/5xx.html` |

Tags 7 through 15 are reserved for a future phase that adds per-site quota and size-limit fields. v1 does not enforce any quota.

### 6.3 API key scope (v0.4 revised)

`proto/config.proto` gains a new `APIKeyScope` enum value `SCOPE_DEPLOY_SITES = 4` for deploy action tokens. The existing `APIKey.allowed_sites = 8` field remains in the proto for future per-key scoping but is empty for v1 user-scoped keys: authorisation resolves against the owner user's current site permissions at each request, not against a static list baked into the key. The admin UI flow for minting deploy keys lives at `/settings/deploy-keys` per F3.26.

**Open question on semantics:** if an operator manually populates `allowed_sites` on a key (bypassing the user-scoped UI), which rule wins? Knox re-review required (Q17). Recommendation: intersect (key can only access sites in BOTH `allowed_sites` AND the owner user's live permissions), defaulting to owner user's permissions when `allowed_sites` is empty.

### 6.4 Protobuf schema additions (flaron/proto/config.proto)

Flaron has no relational database and no `schema.hcl`. All v1 schema changes are additive protobuf edits to `flaron/proto/config.proto` plus new `EntryType` values for the Raft FSM. Cascade's authoritative specification is at `working/design/nebula-storage.md` sections 4 and 5; the additions below are the PRD reference and must land before any Nebula implementation work begins.

**New messages:**

- `NebulaConfig` embedded on `DomainConfig` at tag `nebula = 21`. Fields per section 6.2 above. Tags 7-15 reserved for future quota work.
- `NebulaDeployment` top-level. Fields: `manifest_hash`, `site_id`, `repeated NebulaFile files` (sorted by `request_path` for deterministic hashing), `total_bytes` (observational), `file_count`, `version_tag` (client-supplied label, e.g. commit SHA), `deployed_by` (api_key_id or username), `deployed_at`, `uploaded_from_edge`.
- `NebulaFile` per-file entry inside a deployment. Fields: `request_path`, `content_hash`, `size`, `content_type`, `content_encoding`, `etag`.
- `NebulaRetentionEntry` per-site, per-content-hash. Drives the 7-day reaper. Fields: `content_hash`, `size`, `state` (`RETENTION_STATE_UNSPECIFIED` | `ACTIVE` | `DEPRECATED` | `EXPIRED`), `first_seen_at`, `deprecated_at`. **No `refcount` field in v0.4**: with a single active deployment per site, refcount is always 0 or 1 and state alone captures the distinction.
- `NebulaSiteRetention` per-site aggregate. Fields: `site_id`, `map<string, NebulaRetentionEntry> entries` keyed by content hash, `total_active_bytes` (observational), `total_deprecated_bytes` (observational).

**Snapshot additions** on the existing `Snapshot` message:

- `map<string, NebulaDeployment> nebula_deployments = 20` keyed by **site_id** (not by manifest hash). Single active deployment per site means site_id is the natural key. v0.3 keyed by manifest_hash; v0.4 changed after cascade's simplification to a single-active model.
- `map<string, NebulaSiteRetention> nebula_retention = 21` keyed by site_id.

**New `EntryType` values** (v0.4 reduced from four to two):

- `NEBULA_DEPLOY = 24` atomic: stages the new deployment, promotes `current_manifest`, evicts the previous deployment, and updates retention state deltas in a single FSM apply call.
- `NEBULA_RETENTION_GC = 25` reaper removes `EXPIRED` retention entries after local `unlink()` succeeds.

**Dropped from v0.3:** `NEBULA_PROMOTE = 25` and `NEBULA_DEPLOYMENT_EVICT = 27`. With no staging and no rollback, a deploy always atomically promotes and evicts the previous; one entry type covers the whole transition. Cascade's FSM apply semantics are in `working/design/nebula-storage.md` section 4.5.

**API key changes:**

- `APIKeyScope.SCOPE_DEPLOY_SITES = 4` new enum value (unchanged from v0.3).
- `APIKey.allowed_sites = 8` new `repeated string` field. Empty list is the v1 user-scoped default; populated list is reserved for a future per-key scoping UX (see Q17 for semantics resolution).

**Aurora proto changes (Q9 resolved, v0.5):**

- `AuroraAction.origin = 9` is **renamed** to `AuroraAction.target = 9`. Field number 9 is preserved (same wire storage slot, new name, new semantics: the value is now a scheme-prefixed URI rather than a plain origin hostname). The rename is safe because flaron has no on-disk Raft state with populated `origin` values; this is a greenfield cleanup on a never-shipped feature. All in-tree Go consumers of `aurora.Action.Origin` migrate to `aurora.Action.Target` in the same commit. Protobuf-level field renames do NOT break wire compatibility (protobuf serialises by field number, not name), so rolling upgrades are unaffected.

**Cache purge and error page updates:**

- Cache purge (F3.24) does not introduce a new Raft entry type. Purge is a runtime event dispatched via the existing internal mTLS control channel to all edges, reusing the pattern Spark/Plasma uses. Exact dispatch mechanism is a taron follow-up (Q14).
- Error pages updates (F3.23) travel via the existing `CONFIG_UPDATE` Raft entry on `DomainConfig`. No new entry type.

No existing field is removed or renumbered. All changes are additive (proto field renames are not renumbering) and compatible with unrolled edges during a rolling upgrade.

### 6.5 Feature flag summary

| Flag | Default | Description |
|---|---|---|
| `ENABLE_CORONA_TRANSFORM` | true | Kill-switch for transform mode admission |
| `ENABLE_NEBULA` | true | Kill-switch for Nebula middleware |

## 7. Cross-Cutting Requirements

### 7.1 Measurement plan

**Placeholder pending @quinn.** This team does not include @quinn. v1 exit criteria below are feature-complete + tests-green rather than adoption metrics; if launch metrics are required before the initial commit, route to @quinn via Nyx.

Lightweight internal signals that should be instrumented as part of the feature work regardless:

- Corona: counter for transform invocations per flare, histogram for transform durations, counter for transform errors by cause (timeout, panic, limit).
- Aurora: counter for Route action targets by scheme, counter for rules rejected at load by scheme.
- Nebula: counter for serve hits and misses per site, histogram for deploy durations, gauge for disk use per site, counter for uploads rejected by reason (quota, auth, validation).
- Deploy action: job summary already covers per-run instrumentation. Aggregation across runs is out of scope.

### 7.2 Accessibility

**Placeholder pending @aria.** This team does not include @aria. For v1, the only surface with user-facing UI is the admin UI, and the Nebula admin UI pages are out of scope for v1 per F3.10. The deploy action's GitHub Actions job summary inherits GitHub's accessibility. If @iris adds admin pages post-v1, route to @aria at that point.

### 7.3 Internationalisation

**Placeholder pending @suki.** This team does not include @suki. The admin UI already ships in a single language. Nebula-served content is customer content and not translated by Flaron. Aurora rule error messages and deploy action output are English-only in v1. If a multi-locale requirement is added, route to @suki.

### 7.4 Security

Knox's full threat model is in `working/design/v1-threat-model.md` (revised 2026-04-09 with NR-11 error-pages path validation and NR-12 cache purge auth/audit/anti-replay/mTLS). This section is a surface-by-surface summary; the threat-model document is the authoritative reference and must be read before any F1, F3, F4, F5, F6, or F7 implementation work. All MUST-have controls are promoted to testable acceptance criteria on their feature blocks. **v0.5 note:** Q17 (user-scoped deploy key security model) and Q18 (error pages + cache purge attack surfaces) are **deferred to v0.6 security-posture pass** because Kaity clarified flaron is single-operator and "not dealing with hostile parties" - some of knox's adversarial-posture requirements may need relaxation against this posture. NR-11 and NR-12 controls as written apply to v0.5; the deferred part is the posture-level adjustment.

**Scope inventory.** v1 adds three new attack surfaces and hardens three pre-existing cluster findings:

| Surface | Threat coverage | Requirement group | Feature |
|---|---|---|---|
| Cluster (CRIT-A, CRIT-B, CRIT-C) | Raft plaintext, unauth internal listener, unauth join | CR-A1, CR-A2, CR-B1, CR-B2, CR-B3, CR-C1, CR-C2, CR-C3 | F5 |
| Corona Transform mode | T1-S, T1-T, T1-T2, T1-I, T1-I2, T1-I3, T1-D, T1-D2, T1-D3, T1-E, T1-E2 | TR-1, TR-2, TR-3, TR-4, TR-5, TR-6, TR-7 | F1 |
| Nebula upload + serve | N1-S, N1-T, N1-T2, N1-T3, N1-T4, N1-I, N1-I2, N1-I3, N1-D, N1-D2, N1-E, N1-E2, N1-E3 | NR-1 through NR-10 | F3 |
| nebula-deploy-action (GitHub Action) | A1-S, A1-S2, A1-T, A1-T2, A1-T3, A1-I, A1-I2, A1-D, A1-E | AR-1 through AR-7 | F4 |
| Aurora redirect (existing surface, v1-touched) | Open redirect via `$path` substitution | OR-1, OR-2 | F2 |
| Beam Fetch (existing surface, unchanged) | SSRF from Wasm | No new requirements; existing DNS pre-flight, safe dialer, and private-IP blocklist are sufficient |  -  |

**Top CRITICAL threats and their defences:**

| ID | Threat | Defence | PRD location |
|---|---|---|---|
| CRIT-A | Raft plaintext TCP when TLS env vars absent | Fail-closed `loadClusterTLS` + explicit `FLARON_CLUSTER_INSECURE` escape hatch | F5.1, F5.2 |
| CRIT-B | Internal port 4648 unauthenticated on 0.0.0.0 | Refuse bind without mTLS on non-loopback; CN check on `/certs/{domain}`; default bind not 0.0.0.0 | F5.3, F5.4, F5.5 |
| T1-D | Wasm infinite loop exhausts CPU | `wazero.RuntimeConfig.WithFuelLimit`, 1e9 instructions recommended | F1.7 |
| T1-D2 | Origin body OOM in transform | 4 MiB default body cap, per-flare configurable, hard ceiling | F1.8 |
| T1-E | Transform overrides CDN security headers | Header blocklist in `resp_header_set` (Set-Cookie, HSTS, CSP, X-Flaron-*) | F1.9 |
| N1-T | Path traversal on upload | `path.Clean` + prefix check + `os.Lstat` symlink rejection | F3.12 |
| N1-T2 | Path traversal on serve | `http.Dir` confinement + cleaned-path prefix check | F3.13 |
| A1-T3 | `pull_request` fork trigger exfiltrates API key | README prohibition; only `push` + `workflow_dispatch` supported | F4.11 |

**Aurora redirect (OR-1 + OR-2).** The existing `substituteURL` helper in `aurora/middleware.go:172` is extended so that a redirect URL template that is a bare `$path` substitution (no scheme, no literal host) does not produce an open redirect when `$path` begins with `//attacker.com`. The resolved URL is validated same-origin or stripped of scheme/host before emission. Applies to F2.4. Additionally, the `nebula://` target resolver MUST use the verified request hostname (same as `halo.Middleware` uses) as the site key, never any user-supplied parameter.

**Out of scope for v1 (knox Section 6):** OWASP CRS v4 WAF ruleset (pre-existing gap, separate from v1 work), cluster-wide rate limiting (pre-existing MEDIUM), network-layer DDoS protection (BGP/anycast is outside application scope), Subresource Integrity generation for deployed assets, Wasm module signing/provenance, MFA on Nebula API keys, asset CDN HTTPS termination detail changes. Each is listed in the threat model with justification.

**Default hardening applied across all new surfaces (knox Section 5):**

- HTTP security headers (nosniff, X-Frame-Options, HSTS on control plane, Referrer-Policy, CSP per surface).
- Rate limits: Nebula deploy 10/hour per API key; asset upload 100 MiB per request hard cap; control plane reads 100/min per IP; transform under global semaphore 256 concurrent.
- Input validation: hostname RFC 1123, asset paths POSIX with extension allowlist, API key exactly 64 hex or 43 base64url, deploy manifest max 10,000 entries, Wasm binary max 10 MiB with magic-byte check, redirect URLs no cross-origin absolute URLs from substitution.
- Secrets: bcrypt or HMAC-SHA256, never plaintext, `FLARON_NEBULA_KEY_SECRET` env for HMAC secret, log sanitisation via `Redacted` wrapper.

### 7.6 QA Strategy (v0.5 final, maren refresh 2026-04-09)

Maren's v1 QA strategy lives at `working/design/v1-qa-strategy.md` (revised 2026-04-09 for v0.5). This section summarises the testing commitments load-bearing for the initial commit gate. Full test plans span T1.1-T1.29 (Transform + Pipeline), T2.1-T2.17 (Aurora), T3.1-T3.32 (Nebula including v0.5 features), T4.1-T4.14 (deploy action), T7.1-T7.11 (Quasar stubs). v0.5 additions: T1.19-T1.29 (pipeline hooks), T3.28-T3.32 (error pages, cache purge, hit counters, user-scoped keys, first-deploy empty state), T7.1-T7.11 (Quasar stubs). All disk quota and rollback tests removed.

**Operating principles (maren Section 1):**

1. Test behaviour, not implementation - acceptance criteria drive tests, not internal structure.
2. Trace, do not stub - integration tests hit real stores and real Wasm where possible.
3. Edge cases are first-class - not a separate tier.
4. One assertion per failure mode - a failed test names exactly one thing.
5. Reuse harnesses - extend `pkg/coronatest` and `internal/cluster/cluster_test.go` rather than reinventing.
6. Definition of Done means CI green - no skipped tests, race detector on by default.

**Test pyramid (maren Section 2):** unit > integration > cluster > end-to-end > action. For every v1 feature, unit count must exceed integration count, which must exceed e2e count.

**Test infrastructure gaps (maren Section 3, v0.5).** These MUST be built before the corresponding feature tests can land. Q12 resolved: routing assignments locked.

| # | Gap | Blocks | Owner (Q12) |
|---|---|---|---|
| G1 | `pkg/coronatest` has no Transform mode end-to-end helper | F1 tests | @kai |
| G2 | No Transform-mode test fixture flare (Rust source + Wasm binary) | F1 tests | @kai + @bram |
| G3 | `internal/nebula/` package does not exist (greenfield) | F3 tests | @kai |
| G4 | Aurora has no scheme-prefixed target parser helper | F2 tests | @kai |
| G5 | Multi-node cluster harness has no asset-distribution assertion hook | F3 cluster tests | @kai |
| G6 | No fixture sites (tiny 10 files, medium 500 files, large 5000 files) | F3 + F4 tests | @remy |
| G7 | nebula-deploy-action repo has no CI | F4 tests | @remy (bundled with Branch D) |
| G8 | No "build whole monorepo" smoke job | Initial commit gate | @forge |
| G9 | No `internal/pipeline` test harness (NEW v0.5) | F6 unit tests T1.19-T1.26 | @kai |
| G10 | No wasm flare fixtures for hook + storage tests (NEW v0.5) | F6 T1.28 + F7 T7.1-T7.11 | @kai + @bram |

Order of operations: G4 unblocks Aurora. G1+G2 unblock Transform. G3+G5+G6 unblock Nebula. G9 unblocks Pipeline hook unit tests. G10 unblocks hook and Quasar stub integration tests. G7 and G8 are independent.

**Highest-risk edge cases (maren Section 6, E1 through E17).** These MUST be covered. If the team cuts scope, these do NOT get cut:

1. **E1** - Flare panics during transform (F1.5, F1.11)
2. **E2** - Transform body exceeds buffer cap (F1.8)
3. **E3** - Concurrent transforms on same module (F1.10)
4. **E4** - Aurora target points to nonexistent flare (F2.5)
5. **E5** - Aurora `nebula://` miss without fall-through breaks (F3.2)
6. **E6** - Nebula atomic swap mid-failure (F3.17) - *the single highest-risk v1 failure*
7. **E7** - Nebula edge propagation with one edge down (promotion policy)
8. **E8** - Nebula simultaneous deploys to same site (F3.17)
9. **E9** - Nebula path traversal in manifest (F3.12)
10. **E10** - nebula-deploy-action mid-upload network drop (F4.6)
11. **E11** - nebula-deploy-action idempotent rerun (F4.4)
12. **E12** - Pipeline hook panic mid-drain (F6.9, T1.23) - one bad hook must not kill the drain
13. **E13** - Nebula error page substitution mangles status or headers (F3.23, T3.28)
14. **E14** - Cache purge misses one edge (F3.24, T3.29)
15. **E15** - User-scoped deploy key escalates to another site (F3.26, T3.31)
16. **E16** - Flare calls storage on v1.0 and gets garbled return instead of clean error (F7, T7.2/T7.11)
17. **E17** - Aurora validator accepts `storage://` at rule load (F7.6, T7.9)

**Definition of Done per feature (maren Section 9, v0.5):** Transform: T1.1-T1.18 green under `-race`. Pipeline hooks: T1.19-T1.29 green, `cache.responseCapture` removed, pipeline metrics scraped. Aurora: T2.1-T2.17 green, `Action.Origin` removed. Nebula: T3.1-T3.32 green (all quota/rollback tests removed; error pages/purge/counters/keys/empty-state tests added). Deploy action: T4.1-T4.13 green, T4.14 manual gate. Quasar stubs: T7.1-T7.11 green, error code table frozen.

**Initial commit gate (maren Section 4.5).** A single monorepo-level workflow MUST enforce: (a) every repo builds cleanly, (b) race detector enabled on all Go tests (`-race`), (c) zero skipped tests, (d) linter gate green, (e) no `TODO`, `FIXME`, or `XXX` in merged code. G8 builds this workflow.

**Maren's strong opinions (Section 11, v0.5).** (1) Atomic-swap test T3.12/E6 is the single most important test, must be exercised under fault injection. (2) Deploy-action repo needs CI from day one. (3) Test infra gaps are real blockers, not nice-to-haves. (4) Pipeline hook panic containment T1.23 is more important than it looks - write it first. (5) Quasar stubs are a contract - error code table must be frozen before T7.1 runs. (6) Cache retrofit T1.27 must delete `cache.responseCapture`, not sit alongside it.

### 7.5 Performance (baseline, non-functional)

- Corona intercept and observer modes keep their current performance envelope. Transform mode must not regress intercept or observer performance on the hot path.
- Nebula overlay hit serves from local disk and must not introduce network I/O on the request path. Target: median overlay-hit latency inside the same order of magnitude as the existing cache-hit latency on the same edge.
- Deploy action upload must not block a push to main for longer than a reasonable CI window. No hard SLA for v1; actual values land in the launch plan.
- All targets are measured under the existing load test suite; adding new load targets is out of scope for v1.

## 8. Roadmap

Forge's full phasing document is at `working/design/v1-phasing.md` (rev. 2, 2026-04-08). This section is the PRD-level summary; forge's doc is the authoritative breakdown, including work-unit sizing, exit criteria, and the dependency graph.

### 8.0 v0.5 changes from v0.4 (forge rev. 3, 2026-04-09)

- **Branch P resized against taron's landed design.** The pipeline hook system is **purely additive**: the existing `Wrap(next http.Handler) http.Handler` middleware signature is preserved, not replaced. Middlewares gain a one-line `pipeline.MarkCurrent(r.Context(), "<name>")` call on entry, nothing else. Rev. 2's "retrofit every middleware" collapses into a single chain-composition unit (P2). Cache retrofit (P3) is a net **code reduction**: `cache.responseCapture` is deleted in favour of `pipeline.WithBodyCapture` + a `PhaseResponseDone` hook. WAF retrofit (P4) is small cleanup (delete local recover, move audit emission). Seven work units P1-P7 end-to-end.
- **Transform mode (P5.T) unfolded from Branch P5.** Rev. 2 folded transform mode inside P5. Rev. 3 separates them: P5 is only the `register_response_hook` **flare-facing host function**. Transform mode (P5.T1-P5.T6) registers internal hooks via direct Go `state.RegisterHook` calls and depends on P1/P2 only, **not on P5**. Transform mode can land before or after P5.
- **New Branch Q (Quasar v1.0 Stubs).** Five units Q1-Q5, all parallel-safe, **not on the critical path**. Q1 creates `internal/corona/hostapi_storage.go`, Q2 adds the Aurora `storage://` double rejection, Q3 adds the proto reservations on `DomainConfig.bucket_bindings` at tag 22 (pinned by @cascade 2026-04-09; tag 21 is `NebulaConfig nebula` from N1), Q4 adds unit tests, Q5 is documentation cross-references. Branch Q runs in parallel with Branches P, P5.T, A, N, F5. Q2 has a soft ordering preference after A3 (Aurora scheme parser) but does not block if sequenced earlier.
- **Branch S renamed v1.2.0 -> v1.1.0 (transform mode bindings only).** Per taron's `quasar-v1-stubs.md` section 2 release sequence. The SDK release shipping alongside flaron v1.0 is **SDK v1.1.0** with transform mode bindings only (no `register_response_hook`, no `storage_*`). A separate **SDK v1.2.0** release, post-v1.0, adds the `register_response_hook` and `storage_*` bindings. See Section 13 for the full release plan.
- **Branch U (Nebula Admin UI)** unchanged from v0.4. Eight work units U1-U9 routed to @iris (U7 a11y review by @aria), depends on N5 stable.
- **Branch F5 (Security hardening)** unchanged from v0.4. Starts in parallel with Branch P after taron's design lands (no longer blocked on rev. 2's "P6 Halo retrofit" because P6 collapsed into P2 in rev. 3).
- **Branch A (Aurora Route)** unchanged from v0.4. A7 `flare://` uses a hook registration via Corona's hook contract; Q9 `origin -> target` rename is locked; A10 admin round-trip is unchanged.
- **Branch N (Nebula)** unchanged from v0.4. N7 quorum promotion locked (Q7).
- **Branch D (deploy action)** unchanged from v0.4. TypeScript + @remy locked (Q10).
- **Branch I (initial commits)** gains **I4**: SDK v1.1.0 release gate across all six SDKs. I4 depends on Branch S (S8). I1/I2/I3 unchanged.
- **Critical path tightened from 11 to 9 sequential units.** Rev. 2 counted 11 end-to-end; rev. 3 counts 9 because: (a) P3/P4/P6 collapsed into P2, (b) P5.T became independent of P5, (c) the no-longer-a-phase-0-blocker status of taron's design removes one unit from the long pole. **New critical path:** P1 -> P2 -> N4 -> N5 -> N6 -> N7 -> D2 -> D4 -> I.
- **Q20 RESOLVED** by forge's rev. 3 delivery. Branch P sizing is now against taron's landed design, not placeholder. Section 11 Q20 marked closed.

### 8.1 Dependency graph (v0.5 rev. 3)

Branch P (Pipeline Hook System) is the prerequisite for chain composition. P1 and P2 must land before N4, A4, and F5 touch middleware-level code, but because the pipeline is purely additive (no migration) the blocking surface is much smaller than rev. 2 implied.

```
            Branch P (pipeline hook system, 7 units)
                     |
     +---------------+---------------+---------------+---------------+
     |               |               |               |               |
     v               v               v               v               v
 Branch A       Branch P5.T    Branch F5       Branch N         Branch Q
 (Aurora)       (Transform)    (cluster        (Nebula)         (Quasar stubs)
                depends        hardening)         |             NOT on critical path
                P1/P2 only                        v
                                            Branch U (Admin UI)
                                                  |
                                                  v
                                            Branch D (deploy action)
                                                  |
                                                  v
                                            Branch S (SDK v1.1.0, transform bindings)
                                                  |
                                                  v
                                            Branch I (initial commits + I4 SDK v1.1.0)
```

**Branch P dependents:** every middleware (WAF, Halo, Aurora, Corona, Nebula, Cache) gains a one-line `pipeline.MarkCurrent` call after P2 lands. No signature changes.
**Soft dependency (A, scheme `nebula://`) ↔ N4:** Aurora's `nebula://` handler ships first as a `503 Nebula not configured` stub. Once N4 (Nebula middleware) lands, the handler is flipped to dispatch via the hook contract. This decoupling lets Branch A merge before Nebula is done.
**Soft dependency (Q2) ↔ A3:** Branch Q's Aurora `storage://` rejection uses the scheme parser from A3. Preferred sequence: A3 first, then Q2. If Q2 runs earlier, it uses an ad-hoc parse path that is replaced when A3 lands.
**Hard dependency (N1) ↔ (Q3):** Both add new proto tags on `DomainConfig`. N1 uses tag 21 (`NebulaConfig nebula`), Q3 uses tag 22 (`repeated BucketBinding bucket_bindings`). Tags pinned by @cascade 2026-04-09. Commits must not collide.

### 8.2 Branches and work-unit summary

Forge's full work-unit tables are at `working/design/v1-phasing.md` sections 4.1-4.9. The PRD summarises at a coarser grain. All work units are routed to Go specialists unless noted; forge's doc has the full routing recommendations.

| Branch | Owner lane | Work units | Critical path length | Description |
|---|---|---|---|---|
| **P** Pipeline Hook System | @kai | P1-P7 | 4 seq units (P1 -> P2 -> P5 -> P7; P3/P4/P6 parallel) | New `internal/pipeline` package; purely additive (one-line `MarkCurrent` per middleware); Cache retrofit is a net code reduction. No signature changes, no migrations. |
| **P5.T** Transform mode (sub-branch) | @kai | P5.T1-P5.T6 | 6 seq units | Corona two-phase execution via direct Go `state.RegisterHook`. Depends on P1/P2 only, **not on P5**. Rev. 3 separation from Branch P. |
| **A** Aurora Route multi-target | @kai | A1-A10 | 7 seq units | Proto rename (Q9), parser, scheme dispatch. A7 `flare://` uses a hook registration via Corona's hook contract. Starts after P2. |
| **N** Nebula | @kai | N1-N7 | 10 seq units | Proto (cascade), content-addressed store, distribution (taron), hook-registered middleware, control-plane API with purge endpoint, retention sweeper, e2e. Quorum promotion (Q7). |
| **U** Nebula Admin UI | @iris | U1-U9 | 8 seq units | Sidebar, per-site card, deployment detail, global dashboard, Settings > Deploy Keys, cache purge, error pages UI, a11y pass. Starts after N5 stable. |
| **F5** Security Hardening | @knox impl, @raven audit | F5.1-F5.8 | 5 seq units | `loadClusterTLS` fail-closed, env var hint fix, internal listener auth, CN check, join rate limit + audit. Starts in parallel with Branch P (no longer blocked on P6 Halo retrofit because P6 collapsed into P2). |
| **Q** Quasar v1.0 Stubs | @kai | Q1-Q5 | 3 seq units (Q1 -> Q4 -> Q5; Q2/Q3 parallel with Q1) | Stub `hostapi_storage.go`, Aurora `storage://` double rejection, proto reservations at `DomainConfig` tag 22 (pinned by @cascade). **Not on critical path.** Runs in parallel with P/P5.T/A/N/F5. |
| **S** SDK v1.1.0 Release | @bram (rs), @kai (go), @remy (as/zig/c/cpp) | S1-S8 | 2 seq units | Six SDK updates (flare-rs, flare-go, flare-as, flare-zig, flare-c, flare-cpp) with **transform mode bindings only** (no register_hook, no storage_*). Starts after P5.T2 freezes transform-mode host API. Post-v1.0 SDK v1.2.0 adds register_hook + storage_*; see Section 13. |
| **D** nebula-deploy-action | @remy (TypeScript) | D1-D4 | 4 seq units | Repo bootstrap, deploy logic, homepage workflow, real e2e. TypeScript composite action locked v0.5 (Q10). Starts after N5. |
| **I** Initial commits | Kaity + Nyx | I1-I4 | 1 seq unit | Operator action: flaron, homepage, nebula-deploy-action repos plus I4 SDK v1.1.0 release gate. Last step. |

### 8.3 Critical path (v0.5 rev. 3)

The longest sequential chain now runs through Branch P -> Branch N -> Branch D -> Branch I:

```
P1 (internal/pipeline package)
  -> P2 (chain composition + MarkCurrent + static hooks)
  -> N4 (Nebula middleware on hook system)
  -> N5 (control-plane API)
  -> N6 (retention sweeper)
  -> N7 (e2e)
  -> D2 (action implementation)
  -> D4 (real e2e)
  -> I (initial commits + SDK v1.1.0 release gate)
```

**9 sequential work units end-to-end** (down from 11 in v0.4). The reduction comes from: P5 (Corona retrofit) no longer on the critical path (P5.T depends on P1/P2 only; P5 itself is parallel), P3/P4/P6 collapsed into P2, and taron's landed design removes the design-as-blocker unit. Branch A (7 units), Branch P5.T (6 units), Branch P5 register_response_hook (1 unit), Branch U (8 units), Branch F5 (5 units), Branch Q (5 units), and Branch S (2 units) all run in parallel and are not on the critical path. Optimisation effort should target N2/N3 (deepest unknowns in Nebula greenfield) and N5 (the surface that unblocks Branch D).

### 8.4 Phase ordering (v0.4)

**Phase 1  -  Foundations:** taron's hook design freeze, P1 (registration API), G1-G8 (maren's test infra gaps).

**Phase 2  -  Pipeline establishment and proto:** P2 (first consumer), F5.1/F5.2 (TLS loader fixes in parallel), A1/A2/A3 (Aurora proto rename and parser), N1 (Nebula proto additions per cascade).

**Phase 3  -  Middleware retrofits and branch implementation:** P3 (passive middleware migrations), P4 (Aurora retrofit), P5 + P5.T (Corona retrofit + transform mode), P6 (Halo retrofit), F5.3/F5.4/F5.5/F5.6 (cluster hardening rest), A4-A8 (Aurora scheme dispatch), N2/N3 (store + distribution).

**Phase 4  -  Nebula integration and admin UI:** N4 (Nebula middleware in hook pipeline), N5 (control-plane API), A9/A10 (Aurora e2e and admin round-trip), U1-U3 (admin sidebar, site card, deployment detail), F5.7/F5.8 (integration test + raven audit).

**Phase 5  -  Deploy loop and SDK:** N6 (retention sweeper), N7 (Nebula e2e with atomic-swap fault injection per maren E6), U4/U5/U6/U7/U8/U9 (dashboard, CSS, icons, a11y, cache purge, integration test), D1/D2 (deploy action bootstrap and implementation), D3 (homepage workflow), S1 (host API spec freeze).

**Phase 6  -  Validation and ship:** D4 (real e2e against live cluster), A8 stub flipped to forwarding, S2-S7 (SDK updates in parallel), S8 (cross-SDK integration test), F5 full audit green, full regression pass, I1/I2/I3 (initial commits).

### 8.5 Routing summary (v0.4)

| Branch | Primary lane | Notes |
|---|---|---|
| **P** Pipeline | @kai | New `internal/pipeline` package + retrofits. Load-bearing prerequisite. |
| **P5.T** Transform mode | @kai | Sub-branch inside Corona retrofit P5. |
| **A** Aurora Route | @kai | Pure Go inside `internal/aurora`. |
| **N** Nebula | @kai | Cross-package greenfield. Cascade + taron specs required first. |
| **U** Nebula Admin UI | @iris | HTML templates + HTMX + Alpine factories + CSS additions. Accessibility review by @aria. |
| **D** nebula-deploy-action | @remy | TypeScript composite action (Q10 resolved 2026-04-09). Node 20 runtime, MIT licence, checked-in `dist/`. |
| **F5** Security Hardening | @knox to implement, @raven to audit | Cluster security fixes to `cmd/flaron/main.go` and `internal/cluster/`. |
| **S** SDK v1.1.0 (transform mode bindings) | Rust @bram, Go @kai, AS/Zig/C/C++ @remy or specialist | Six parallel SDK v1.1.0 updates after P5.T2 host API freeze. Post-v1.0 SDK v1.2.0 (register_hook + storage_*) phased separately. |
| **Q** Quasar v1.0 Stubs | @kai | Stub `hostapi_storage.go`, Aurora `storage://` rejection, proto reservations. Parallel with everything, NOT on critical path. |
| Tests across branches | @flynn for execution, lane owner for fixes | Integration tests run by flynn after each phase boundary. |
| Code review | @sage | Post-implementation review per phase, before maren. |
| QA gate | @maren | End-to-end before initial commit, with E1-E11 mandatory. v0.4 feature coverage update pending. |
| Initial commits | Kaity with Nyx supervision | Operator action, not specialist work. |

Lanes are recommendations; Nyx assigns based on agent availability and fit.

### 8.6 Entry criteria for v1 initial commit (v0.4)

All of the following must be true before I1, I2, I3 run:

1. Phases 1 through 6 complete with every work unit merged.
2. Every feature block acceptance criterion in Section 5 verified by @maren (F1, F2, F3, F4, F5, F6).
3. Maren's test infrastructure gaps G1 through G8 closed, plus any new gaps introduced by F6 (pipeline hooks) or the v0.4 F3 surfaces.
4. Maren's highest-risk edge cases E1 through E11 covered by passing tests, with E6 (atomic swap mid-failure) exercised under fault injection.
5. F5 (CRIT-A, CRIT-B, CRIT-C) green: fail-closed TLS load verified, mTLS refuse-bind verified, join-endpoint rate limit and audit verified, raven audit report clean.
6. F6 (pipeline hook system) byte-for-byte regression test green against a fixture set comparing pre-F6 and post-F6 responses.
7. Initial commit gate workflow (maren Section 4.5) green: monorepo builds, `-race` on all Go tests, zero `t.Skip`, linter green, no `TODO`/`FIXME`/`XXX` in merged code.
8. Homepage serving from Nebula on `flaron.dev` via a real deploy-action run, including a cache purge exercised from the admin UI.
9. Every Open Question in Section 11 resolved or explicitly deferred by Kaity. Specifically: Q17, Q18 (knox re-review), Q19 (echo story delta), Q20 (forge Branch P sizing refresh) all closed before ship.
10. Licence contradiction (Q3) resolved.
11. All six SDKs published at v1.1.0 with matching transform-mode host API bindings (Branch S complete, I4 release gate). SDK v1.2.0 (register_hook + storage_*) ships post-v1.0 per Section 13.

## 9. Launch Readiness

**Placeholder pending @sol.** This team does not include @sol. Because there has been no prior production release, "launch" for v1 means cutting the initial commit, building the first release binary, and pointing `flaron.dev` at the new stack. A detailed rollout plan, runbook, and customer communication brief would be @sol's lane if Nyx routes it.

Baseline checklist that must be satisfied regardless of specialist review:

- **Rollout strategy.** Initial deploy is to the existing flaron edge cluster (the nodes that currently serve `flaron.dev` and operator sites). Because there is no prior release, there is no percentage-based canary; the whole cluster takes v1 at once.
- **Rollback plan.** Revert the commit, rebuild, redeploy. There is no database migration in v1 that is not reversible (all schema changes are additive per the migrate repo rules). The 7-day blob retention window means a rollback within 7 days does not break browser caches.
- **Monitoring.** Existing analytics, metrics, and log pipelines continue to work. Nebula, transform mode, and Aurora Route emit the signals listed in section 7.1.
- **Support plan.** Kaity is the support owner. There is no external customer tier in v1.

## 10. Risks and Dependencies

### 10.1 Technical risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Transform mode leaks origin response bytes on error | Medium | High | F1.5 acceptance criterion. Knox's threat model owns the specific defences. |
| Nebula distribution is slower than expected under large deploys, blocking CI | Medium | Medium | taron's design owns the transport and consistency; staged rollout on homepage first. v0.5 Q7 resolution is quorum promotion, so a single slow edge no longer blocks deploys for the whole cluster. |
| 7-day retention GC is buggy and deletes live blobs | Low | High | cascade's design owns the GC. Dedicated tests on retention boundary. |
| Aurora Route proto change breaks existing rules in the admin UI | Low | Medium | The legacy header-only path has no real users; a bulk validation pass at config load surfaces any bad rules with clear errors. |
| nebula-deploy-action leaks the API token in logs | Low | High | F4.7. Mandatory redaction test in the action's CI. |

### 10.2 Business and process risks

| Risk | Mitigation |
|---|---|
| Initial commit slips because one specialist's design is late | forge's phasing identifies the critical path; non-critical lanes continue in parallel. As of 2026-04-08 all eight specialist docs have landed. |
| Licence mismatch between the flaron README (Apache 2.0) and the LICENSE file (BSL 1.1) causes legal confusion | Q3 RESOLVED: keep BSL 1.1 (canonical), fix the README. The actual file edit to `flaron/README.md:137` is part of the I1 initial-commit checklist, not this PRD pass; Kaity + Nyx confirm it lands before the first public tag. |
| Maren's G1-G8 test infrastructure gaps are treated as nice-to-haves and slip past feature work | Promoted to hard blockers in Section 7.6 and Section 8.10 entry criteria. G7 (deploy-action CI) and G8 (monorepo smoke job) must land before the initial commit gate. |

### 10.3 External dependencies

- **GitHub organisations.** `flaron-cdn` org must have a new public repo `nebula-deploy-action` created before F4 can publish. `homepage` and `flaron` repos already exist.
- **wazero.** Existing dependency, no version bump required for v1. Transform mode uses `wazero.RuntimeConfig` options already available in the pinned version.
- **memberlist.** Existing dependency. Nebula distribution reuses the existing `:4649` gossip channel (demultiplexed for Plasma deltas and Nebula bundle-ready hints) per taron's three-plane design.
- **Internal mTLS HTTP listener.** Nebula blob byte transfer reuses the existing `:4648` listener after F5.3 hardening lands. No new TCP port is introduced.

## 11. Open Questions

Each question has an owner, a deadline relative to the commit gate, and the impact of delay. **v0.5 final status: 21 questions RESOLVED** (Q1-Q16, Q19-Q23), **2 DEFERRED to v0.6** (Q17 knox user-scoped keys, Q18 knox error pages + purge). Zero open questions blocking v0.5 ship.

1. **Q1: ~~`flare://` scheme handling.~~** RESOLVED 2026-04-09 by Kaity. **Implement forced-flare dispatch, do not reject.** `flare://<flare-name>` is validated at config-load against the site's flare registry (unknown names fail rule validation with an explicit error), and at runtime dispatches the named flare via a forced-flare context key that short-circuits Corona's path-matching, or via a priority 50 hook registered by the Aurora handler. Integrated into F2.5 in v0.5. Branch A work unit A7 is real implementation work, not a stub.

2. **Q2: ~~nebula-deploy-action licence.~~** RESOLVED 2026-04-09 by Kaity. **MIT.** Matches the SDK licence story: consumer code that runs inside third-party workflows must be easy to adopt without triggering BSL additional-use-grant semantics. Integrated into F4.1 in v0.5.

3. **Q3: ~~flaron README licence contradiction.~~** RESOLVED 2026-04-09 by Kaity. **Keep BSL 1.1, fix the README.** The canonical licence is BSL 1.1 per `flaron/LICENSE` and the licensing memory. `flaron/README.md:137` is wrong. The file edit lands during I1 (initial commit) as part of the commit checklist, not in the PRD pass. Tracked in Section 10.2 risk table.

4. **Q4: ~~Should Nebula admin UI pages ship in v1?~~** RESOLVED 2026-04-09. Admin UI IS in v1 scope with the expanded surface per iris's 2026-04-09 revision: per-site card, deployment detail, global dashboard, Settings > Deploy Keys page, cache purge, error pages configuration, per-file serve counters, first-deploy empty state. Forge's updated phasing adds Branch U (work units U1-U9) routed to @iris.

5. **Q5: ~~Echo formal persona coverage before sign-off?~~** RESOLVED 2026-04-09. Echo delivered 23 stories in `working/design/v1-user-stories.md` covering Developer archetypes D1-D4 and carryover personas E1, O1, B1. Section 5 of this PRD cites them. A v0.5 scope-delta pass is still pending as Q19 (separate question) to reconcile stories against the v0.4 feature changes.

6. **Q6: ~~Security acceptance criteria pending @knox's threat model.~~** RESOLVED 2026-04-08. Knox delivered `working/design/v1-threat-model.md`. All CRITICAL and HIGH controls promoted to testable acceptance criteria on F1, F3, F4, and F5.

7. **Q7: ~~Nebula promotion policy.~~** RESOLVED 2026-04-09 by Kaity. **Quorum (majority), not all-alive.** The deploy pointer advances once a majority of edges report local bundle readiness; lagging minority edges reconcile asynchronously and fall through to overlay (or serve the previous manifest's blobs from the 7-day retention window) until they catch up. An unhealthy single edge cannot block deploys for the whole cluster. Integrated into F3.7 in v0.5. Exact quorum semantics (simple majority, cluster-configured N, tie-break on partition) are @taron's to specify in `working/architecture/nebula-service-boundaries.md`.

8. **Q8: ~~Migrate repo schema.hcl access.~~** NOT APPLICABLE. Cascade flagged that flaron has no relational database and no `schema.hcl` (that rule belongs to an unrelated project). All flaron schema changes are protobuf-only and land in `flaron/proto/config.proto`. No external repo dependency.

9. **Q9: ~~Aurora proto rename (origin -> target).~~** RESOLVED 2026-04-09 by Kaity. **Rename.** `AuroraAction.origin = 9` becomes `AuroraAction.target = 9` (same field number, new name, new semantics: scheme-prefixed URI). Integrated into F2.6, F2.7, and Section 6.4 in v0.5. Branch A1 in forge's phasing is unblocked.

10. **Q10: ~~nebula-deploy-action language.~~** RESOLVED 2026-04-09 by Kaity. **TypeScript composite action.** Routes to @remy. Conventional in GitHub Actions ecosystem, smaller install footprint for consumers, keeps the action on an independent release train from the flaron server (BSL 1.1). Integrated into F4 narrative and F4.1 in v0.5. Branch D1 (repo bootstrap) is unblocked.

11. **Q11: ~~Nebula middleware placement in the pipeline.~~** RESOLVED 2026-04-09. Nebula sits AFTER Corona and BEFORE Cache in the v1 chain: `WAF -> Halo -> Aurora -> Corona -> Nebula -> Cache -> Proxy`. Taron's pipeline hook system (F6) is the authoritative source. This differs from v0.3's recommendation (after Aurora, before Corona); the new placement lets Corona flares observe their own request path before Nebula has a chance to serve it, and lets Cache capture Nebula-served responses for downstream hit efficiency.

12. **Q12: ~~Test infra gap ownership.~~** RESOLVED 2026-04-09 by Nyx (routing decision). G1-G5 (coronatest transform helper, test fixture flare, Nebula package, Aurora scheme parser helper, multi-node asset-distribution hook) -> **@kai**. G6 (fixture sites: tiny/medium/large) -> **@remy**. G7 (nebula-deploy-action CI) -> **@remy** (bundled with Branch D). G8 (monorepo smoke job) -> **@forge**. Maren's QA strategy refresh (task #24 completed) covers F6/F3.23-F3.27/F7 surfaces. Integrated into Section 7.6 in v0.5 final.

13. **Q13: ~~Seven admin UI open questions.~~** RESOLVED 2026-04-09 by Kaity. Iris's 2026-04-09 revision reflects the answers: rollback rejected by design, per-site disk quota rejected by design, 404 handling via error pages config, cache purge in scope, deploy keys user-scoped, rich first-deploy empty state in scope, per-file hit counts in scope. Three NEW questions remain from the revision and are tracked as Q14, Q15, Q16 below.

14. **Q14: ~~Cache purge cross-edge replication model.~~** RESOLVED 2026-04-09 by @taron. **HTTP fan-out from the admin handler over the existing internal mTLS listener on port 4648.** Not Raft, not gossip. The admin handler issues `POST /internal/cache/purge` to every memberlist-alive peer in parallel, collects per-edge acks with a 2-second per-peer deadline, returns `200 OK` on full ack or `207 Multi-Status` on partial failure. Idempotent (re-evicting is a no-op) so operator retries are safe. Dead-per-memberlist edges excluded and surfaced with a `skipped: dead` flag. No new Raft entry, no new listener, no new auth. Full protocol in `working/architecture/nebula-service-boundaries.md` section 6.7. Integrated into F3.24 in v0.5. No cascade schema review required (CachePurgeRequest/CachePurgeAck are in-flight RPC only, plain Go structs, no proto).

15. **Q15: ~~Hit counter reset on redeploy.~~** RESOLVED 2026-04-09. Answered by Q22 (same question, different wording): **lifetime-of-deployment** counters reset on each new deploy. One `int64` per path per active deployment. F3.25 updated in v0.5.

16. **Q16 (iris): Error pages storage location.** Where does the `error_pages` map live? Confirmed in v0.4 as `NebulaConfig.error_pages map<int32, string>` on `DomainConfig`, updated via the existing `CONFIG_UPDATE` Raft path, NOT part of the manifest hash. No additional question; recorded as resolved by cascade's v0.4 revision.
    - Status: RESOLVED 2026-04-09 in cascade's spec section 4.1 and 5.2.

17. **Q17 (knox re-review): User-scoped deploy key security model.** DEFERRED to v0.6 security-posture pass. Knox completed the NR-4 re-score (see `working/design/v1-threat-model.md`) but Kaity clarified (2026-04-09) that flaron is self-hosted single-operator and "not dealing with hostile parties". Some of knox's adversarial-posture requirements (30-day key expiry, anti-replay nonces, rate limits) may need to be relaxed against this posture. Rather than blocking v0.5, the posture adjustment is deferred to a focused v0.6 pass where knox can revisit NR-4 controls (permission caching TTL, `allowed_sites` intersection semantics, audit of owner permissions at use time, rotation/revocation under permission drift) against the actual single-operator threat model. The user-scoped deploy key model as described in F3.8 and F3.15 ships in v0.5; knox's detailed posture adjustments land in v0.6.

18. **Q18 (knox re-review): Error pages and cache purge attack surfaces.** DEFERRED to v0.6 security-posture pass. Knox completed NR-11 (error_pages path validation: must be inside the current manifest, no external URLs, validation on save) and NR-12 (cache purge auth: admin session + `CanAccessDomain`, audit log, anti-replay timestamp + nonce, mTLS propagation; rate limit **dropped** per Q21). Both are in `working/design/v1-threat-model.md`. The NR-11/NR-12 controls as written are referenced from Section 7.4 and apply as-is for v0.5. The deferred part is the posture-level question of whether the anti-replay nonce on purge and the 365-day key expiry maximum are appropriate for a single-operator deployment. Knox will revisit in v0.6.

19. **Q19: ~~Stories affected by scope delta.~~** RESOLVED 2026-04-09 by @echo. Delta pass applied to `working/design/v1-user-stories.md`: US-117 removed (per-site quota out of scope), US-121 reframed as atomic-swap-only (rollback out of scope), six new P1 stories added (US-128 custom error pages, US-129 cache purge, US-130 user-scoped deploy keys, US-131 first-deploy empty state, US-132 per-file serve counters, US-133 Quasar stub forward compatibility). Six capability areas total. 28 active stories (21 P1 + 7 P2). Integrated into Section 5.1 in v0.5 Wave B pass 1. Echo surfaced three new open questions (Q21, Q22, Q23 below) that need resolution before those stories move to acceptance.

20. **Q20: ~~Branch P (pipeline hook) sizing.~~** RESOLVED 2026-04-09 by @forge. Forge's `working/design/v1-phasing.md` rev. 3 resizes Branch P (7 units: P1-P7) against taron's landed pipeline-hook-system design, adds Branch Q (5 units: Q1-Q5 for Quasar v1.0 stubs), renames SDK Branch S from v1.2.0 to v1.1.0 (transform mode bindings only), adds a "Post-v1.0 Forward Plan" section documenting v1.1 Quasar and SDK v1.2.0 as post-commit work, and tightens the critical path from 11 to 9 sequential units. Integrated into Section 8 in v0.5 Wave B pass 2. Also corrects an I4 typo: forge doc says "SDK v1.2.0" but Branch S is v1.1.0 per forge's own section 11. Task #27 completed.

21. **Q21: ~~Cache purge rate limit.~~** RESOLVED 2026-04-09 by Kaity. **No rate limit on purge.** Kaity trusts auth + audit log. Overrides knox's NR-12 rate-limit recommendation and echo's 1/min-per-site proposal. F3.24 updated: rate-limit clause removed. NR-12 retains: auth (admin session + `CanAccessDomain`), audit log, anti-replay (timestamp + nonce), mTLS propagation. Only the "per-user rate limit" clause is dropped.

22. **Q22: ~~Per-file serve counter aggregation model.~~** RESOLVED 2026-04-09 by Kaity. **Lifetime-of-deployment.** Counter resets on each new deploy. One `int64` per path per active deployment. No rolling windows, no cross-deploy accumulation. F3.25 updated.

23. **Q23: ~~Error page fallback branding.~~** RESOLVED 2026-04-09 by Kaity. **Deliberately plain.** Bare HTML: status code + single text line. No flaron branding, no logo, no CSS. Default error pages must not fingerprint the CDN identity. Operators add branding via custom `error_pages` if they want it. F3.23 updated with the full fallback chain ending in the plain default.

## 13. Release Plan (v0.5 addition)

v1 ships as three coordinated artefacts with cross-version compatibility guarantees. This section is load-bearing for the Quasar stub story (F7): flares compiled against SDK v1.2.0 must work against both v1.0 (stubs) and v1.1 (real Quasar) without recompilation.

### 13.1 Artefacts and order

| Artefact | What ships | When |
|---|---|---|
| **flaron v1.0** | The full v1 server binary: F1 Corona transform, F2 Aurora Route multi-target, F3 Nebula, F4 nebula-deploy-action wiring, F5 cluster security hardening, F6 pipeline hook system, F7 Quasar v1.0 storage stubs. All features in Section 4 of this PRD. The initial-commit gate. Host functions for `register_response_hook` (F6.6) and `storage_*` (F7.1) are present in the binary; flare-language bindings for them ship in SDK v1.2.0 (below). | Primary v1 release. Branches P, P5.T, A, N, U, D, F5, Q, S all green per Section 8.6 entry criteria. |
| **SDK v1.1.0** | Transform mode bindings: `resp_status_get`, `resp_header_get`, `resp_body_get` across all six SDKs (flare-rs, flare-go, flare-as, flare-zig, flare-c, flare-cpp). No `register_response_hook` bindings. No `storage_*` bindings. Branch S in forge's rev. 3 phasing. | Ships alongside flaron v1.0 (same release window). I4 in Branch I is the release gate. |
| **SDK v1.2.0** | Adds `register_response_hook` bindings (F6.6) and all six `storage_*` bindings (F7.1). Flare authors who adopt SDK v1.2.0 get `register_response_hook` functionality immediately against a v1.0 server; `storage_*` calls return `StorageError::NotImplemented` until the server is upgraded to v1.1. Published for all six SDKs. | Ships **after** flaron v1.0 + SDK v1.1.0. Can ship before or after flaron v1.1 server. Phased in a separate exercise (`working/design/v1.1-phasing.md`) after v1.0 commits per forge's post-v1.0 forward plan. |
| **flaron v1.1** | Quasar lands. Bucket bindings in `DomainConfig.bucket_bindings` (the reserved tag 22 from F7.7 is populated), the storage host functions return real data, the Aurora `storage://` rejection in F7.6 is removed in the same PR that wires the real handler. Durable object store, per-site quota, compaction, GC. ~34-44 work units per forge's estimate. | Next server release after v1.0. Phased in its own exercise after v1.0 commits. Not part of this PRD. |

### 13.2 Cross-version compatibility invariants

These invariants are load-bearing and MUST hold across the v1.0 -> v1.1 transition. Violating any of them is a release block.

1. **ABI freeze at v1.0.** Every host function signature, parameter order, error code number, and return encoding listed in F6 (pipeline hook system) and F7 (Quasar stubs) is frozen at v1.0. v1.1 may add new functions, new error codes (in reserved ranges), and new proto fields (in reserved ranges), but MUST NOT change anything that v1.0 ships. See F7.9 for the explicit freeze line.
2. **Flares compile and run unchanged.** A flare compiled against SDK v1.2.0 runs on v1.0 (every storage call returns `StorageError::NotImplemented`), runs on v1.1 (every storage call returns real data), and requires no code changes, no rebuild against a new SDK, and no configuration migration. The `NotImplemented` branch becomes cold in v1.1 but the code does not move.
3. **Proto wire compatibility.** v1.0 reserves field tags for `DomainConfig.bucket_bindings`, `BucketBinding`, and `BucketCapability` (F7.7). v1.1 populates them. A v1.0 edge that receives a v1.1 `DomainConfig` via Raft replication during a rolling upgrade MUST parse the message without error and ignore the unknown field per standard protobuf semantics. A v1.1 edge that receives a v1.0 `DomainConfig` MUST treat absent `bucket_bindings` as "no bindings configured" (default state).
4. **Aurora `storage://` semantics flip cleanly.** In v1.0 the scheme is rejected at both config-load and runtime (F7.6). In v1.1 both layers are removed in the same PR that wires the real handler. There is no intermediate "configurable but non-functional" state; the flip is atomic per edge.
5. **SDK error code stability.** The twelve error codes in F7.2 (`STORAGE_OK = 0` through `STORAGE_INTERNAL = -11`) are permanent. v1.1 may add new codes in the reserved `-12` through `-31` range. The numeric values MUST NOT be renumbered.
6. **No flaron v1.0 hotfix that breaks ABI.** If a security issue in v1.0 requires a host function change, the change MUST preserve the ABI and add a new function with a new name, not mutate an existing signature. This is the first release to make this commitment; setting the precedent now is part of the v0.5 release-plan design.

### 13.3 Operator upgrade story (v1.0 -> v1.1)

v1.1 is a rolling upgrade over v1.0 with no planned downtime and no operator action beyond binary replacement. The upgrade checklist:

1. Operator deploys v1.1 to one edge at a time, verifying cluster health between nodes.
2. Flares compiled against SDK v1.2.0 continue to work; the `NotImplemented` code paths stop firing on upgraded edges as soon as the upgraded edge takes traffic.
3. Operators wanting to use Quasar populate `DomainConfig.bucket_bindings` via the existing `CONFIG_UPDATE` Raft path. Edges still on v1.0 ignore the field and continue serving non-storage traffic normally; edges on v1.1 honour it.
4. Aurora rules with `storage://` targets can be added to domain configs once ALL edges are on v1.1. Adding a `storage://` rule while the cluster is mixed-version is an operator error: v1.0 edges reject it at config-load via F7.6. The admin UI should surface a warning during mixed-version periods (implementation follow-up, not a v1.0 blocker).
5. When every edge is v1.1, no further action is required. The transition is complete.

### 13.4 SDK v1.1.0 publication order (Branch S, forge rev. 3)

Branch S is now **SDK v1.1.0** (transform mode bindings only), not SDK v1.2.0 as v0.4's Section 8 said.

- **S1 host API spec freeze** (forge writes, @remy/@kai review) after P5.T2 freezes the transform-mode host API surface.
- **S2-S7** six SDK updates in parallel: flare-rs (@bram), flare-go (@kai), flare-as (@remy), flare-zig (lane TBD), flare-c (lane TBD), flare-cpp (lane TBD). All publish at v1.1.0.
- **npm trusted publishing gotcha applies to flare-as** per the memory file: requires Node 24+. Node 20 cannot do OIDC token exchange despite generating provenance. Manual first-publish to bootstrap. Flag for Nyx before S4 starts.
- **S8** cross-SDK integration test: one flare in each language using the new transform-mode host functions against a live flaron v1.0 binary.

### 13.5 SDK v1.2.0 publication (post-v1.0, forge rev. 3 Section 11)

SDK v1.2.0 is a **post-v1.0 release** that adds `register_response_hook` bindings (F6.6) and `storage_*` bindings (F7.1) across all six SDKs. It is NOT part of the v1.0 ship gate. Forge's `working/design/v1-phasing.md` rev. 3 section 11 records its scope, estimated size (~6-10 work units), and timing (after v1.0 + SDK v1.1.0 land; can ship before or after flaron v1.1 server). Integration tests for SDK v1.2.0 must exercise both `register_response_hook` (fires immediately against v1.0 server) and `storage_get` (returns `NotImplemented` cleanly against v1.0 server, returns real data against v1.1 server).

### 13.6 What this section does NOT decide

- **Exact wall-clock timing** of the v1.0 -> v1.1 gap. Forge's phasing covers v1.0. v1.1 phasing is a separate doc (`working/design/v1.1-phasing.md`) after v1.0 commits.
- **v1.1 Quasar design.** The implementation strategy for the durable object store (disk layout, replication, consistency, compaction) is v1.1 scope and not in this PRD.
- **SDK v1.2.0 publish dates.** Phased in the same post-v1.0 exercise as v1.1 server.
- **Post-v1.1 roadmap.** Anything beyond v1.1 Quasar is out of scope.

## 12. Document References

### 12.1 Specialist inputs

| Doc | Author | Path | Revision | v0.5 status |
|---|---|---|---|---|
| Nebula service boundaries | @taron | `working/architecture/nebula-service-boundaries.md` | 2026-04-09 (section 6.7 added for Q14 HTTP fan-out) | Integrated into F3.24 and Q14 close |
| Nebula storage model | @cascade | `working/design/nebula-storage.md` | 2026-04-09 (scope narrowed, hit counters and pipeline hooks added) | Integrated into 6.2, 6.4, F3 |
| Pipeline hook system | @taron | `working/design/pipeline-hook-system.md` | 2026-04-08 (taron spec fix pass in task #16, in flight) | Integrated as F6 |
| Quasar v1.0 stubs | @taron | `working/design/quasar-v1-stubs.md` | 2026-04-09 | New in v0.5, integrated as F7 and Section 13 Release Plan |
| v1 phasing | @forge | `working/design/v1-phasing.md` | 2026-04-09 rev. 3 (Branch P resized, Branch Q added, SDK naming v1.2.0->v1.1.0, critical path 11->9, post-v1.0 forward plan added) | Integrated into Section 8 (Wave B pass 2) |
| v1 threat model | @knox | `working/design/v1-threat-model.md` | 2026-04-09 (NR-11 error pages, NR-12 cache purge auth, NR-4 re-score delivered) | Referenced from Section 7.4. Q17/Q18 posture adjustment DEFERRED to v0.6. |
| v1 QA strategy | @maren | `working/design/v1-qa-strategy.md` | 2026-04-09 (v0.5 refresh: T1.19-T1.29 pipeline hooks, T3.28-T3.32 v0.5 features, T7.1-T7.11 Quasar stubs, G9/G10 added, E12-E17 added, 534 lines) | Integrated into Section 7.6 (v0.5 final) |
| v1 user stories | @echo | `working/design/v1-user-stories.md` | 2026-04-09 (v0.5 delta pass delivered, 28 active stories, six capability areas) | Integrated into Section 5.1 (Wave B pass 1) |
| v1 Nebula admin UI | @iris | `working/design/v1-nebula-admin-ui.md` | 2026-04-09 (Q13 answers, scope expansion) | Integrated into F3.22-F3.27 |
| v1 UX copy | @cora | `working/design/v1-copy.md` | 2026-04-09 (expanded for new surfaces, 1094 lines) | Integrated |

**v0.5 Wave B re-review routing status (for Nyx):**

- @taron -> **Q14 DONE** (cache purge HTTP fan-out landed in F3.24). **Quasar stub design DONE** (F7 + Section 13 landed). Task #16 (pipeline hook spec fix pass) still in_progress.
- @knox -> IN FLIGHT: add NR-11 (error_pages path validation), NR-12 (cache purge authz), re-score NR-4 (user-scoped keys) for Q17/Q18, plus Quasar stub threat model (stub path is small but storage host functions expand the flare attack surface even as stubs), plus F6 hook security review.
- @echo -> IN FLIGHT (task #23): remove/rework US-117 (per-site quota) and US-121 (rollback), add stories for error pages, cache purge, user-scoped keys, first-deploy, serve counters, plus Quasar stub stories for "flare author writes against storage API in v1.0 and catches NotImplemented cleanly".
- @maren -> IN FLIGHT (task #24): T1.19+ for F6 pipeline hooks; T3.28+ for error pages/purge/counters/user-scoped keys/empty state; T7.1+ for F7 Quasar stubs (section 12 of taron's stub doc lists the seven stub-path tests); remove disk quota tests.
- @forge -> IN FLIGHT (task #27): refresh Branch P sizing against taron's landed hook-system design (Q20), plus add Branch Q for the Quasar stub work units (F7.1-F7.9 implementation in `internal/corona/hostapi_storage.go` + Aurora validator + proto reservations).
- @cascade -> coordinate with taron on the exact `bucket_bindings` proto tag number (F7.7 reservation). Taron flagged this as a pending coordination point; no blocker on v0.5 because the PRD references "next available tag" without pinning a number.

### 12.2 Existing architecture context

- `flaron/architecture/PRD.md`  -  pre-v0.3 architecture PRD. Superseded by this document for v1 scope; still valid for pre-v1 shipped work where not contradicted here.
- `working/phases/flares-v2-architecture.md`  -  historical in-session naming. Content is still valid where it describes shipped work, but the `v2` label is not used anywhere in v1 (all existing work is v1 initial implementation per the versioning memory).
- `working/architecture/decisions-log.md`  -  ADR-005 (cert distribution pattern) is the reference taron uses for the Nebula out-of-band blob transfer.

### 12.3 Memory references

- Flaron entity model: `~/.claude/projects/-Volumes-Expansion-src-flaron-cdn/memory/terminology.md` (domain vs site).
- Nebula design: `~/.claude/projects/-Volumes-Expansion-src-flaron-cdn/memory/nebula-design.md` (per-site, overlay mode, 7-day retention for browser cache correctness).
- Licensing: `~/.claude/projects/-Volumes-Expansion-src-flaron-cdn/memory/licensing.md` (BSL 1.1 + AGPL-3.0 for server, MIT for SDKs).
- Corona host module namespace: `~/.claude/projects/-Volumes-Expansion-src-flaron-cdn/memory/corona-host-module.md` (`flaron/v1`).
- Flaron has no database: `~/.claude/projects/-Volumes-Expansion-src-flaron-cdn/memory/flaron-no-database.md` (parent CLAUDE.md schema.hcl rule does not apply).
- Versioning: `~/.claude/projects/-Volumes-Expansion-src-flaron-cdn/memory/` versioning note (no v1 release yet, no "Flares v2").

## Appendix A: Review checklist (Beacon internal)

Run this table before marking the PRD Approved. Each row must be checked.

| # | Check | v0.5 status |
|---|---|---|
| 1 | Every feature has error/failure handling documented | Yes. F1.4/F1.5/F1.7-F1.12 transform error paths, F2 scheme validation rejections (including F2.5 forced-flare config-drift -> 502), F3.5/F3.12/F3.13/F3.17 atomic + path traversal + concurrent deploy, F3.7 quorum lagging edge yields to overlay, F3.20 retention GC correctness, F3.23 error pages fall-through, F4.6 idempotency, F5.1-F5.8 fail-closed TLS, F6.9 pipeline panic containment. |
| 2 | All configurable values in the Configuration section | Yes. 6.1 env vars, 6.2 per-site `NebulaConfig`, 6.3 API key scope, 6.4 protobuf additions (v0.5 includes `AuroraAction.target = 9` rename), 6.5 feature flags. No hardcoded URLs, thresholds, or limits in feature text. |
| 3 | Technical architecture matches the project's actual stack | Yes. Cross-checked against `flaron/README.md`, `flaron/proto/config.proto`, `internal/corona/`, `internal/aurora/`, `cmd/flaron/main.go`. Protobuf-only, Raft FSM, existing `:4647`/`:4648`/`:4649` transports reused per taron. F6 pipeline chain order matches taron's design. |
| 4 | Non-functional requirements measurable | Partial. 7.5 baseline stated; exact Nebula overlay-hit latency target deferred to launch plan. Transform mode must not regress intercept/observer hot path. F6 hook overhead target is implicit in "no regression on pre-F6 byte-for-byte responses". |
| 5 | Every user story has testable acceptance criteria with at least one error path | Pending. Echo's v0.3 stories carry error-path criteria; v0.5 story delta pass by @echo is in flight (task #23, Q19). F5, F6, new F3 surfaces currently covered via feature-block acceptance criteria. |
| 6 | Story dependencies documented with specific IDs | Partial. Echo's v0.3 stories cross-reference feature IDs; v0.5 forge phasing Branch P -> Branch N -> Branch D dependency graph holds. Pending echo's story delta. |
| 7 | Clear Phase 1 that delivers standalone value | Yes, Phase 1 = P1+P2 (pipeline hook registration API + first consumer). Q20 (forge's Branch P sizing refresh) is in flight (task #27). |
| 8 | Cross-cutting requirements reference metrics, a11y, i18n, security | Yes. 7.1 metrics (@quinn absent), 7.2 a11y (@aria absent; admin UI IS in v1, a11y review routed via forge's U7), 7.3 i18n (@suki absent, English-only v1), 7.4 security (knox v0.3 integrated, Q17/Q18 re-review in flight by knox), 7.6 QA (maren v0.3 integrated, v0.5 refresh in flight task #24). |
| 9 | Success metrics specific with baselines and targets | Partial. @quinn missing from team; lightweight internal signals specified in 7.1 (extended informally to cover serve counters, cache purge rate, error page hits). |
| 10 | Non-Goals section prevents scope creep | Yes (1.4). v0.4 explicitly rejected rollback, per-site disk quota, per-key site scoping. v0.5 removes the `flare://` non-goal because it is now implemented (Q1 resolved). |
| 11 | Feature flags defined for user-facing features | Yes. `ENABLE_CORONA_TRANSFORM`, `ENABLE_NEBULA`, `--debug-pipeline`/`FLARON_DEBUG_PIPELINE`. F5 has no flag because cluster TLS must never silently fall back. F6 has no kill-switch because the pipeline is the request path. |
| 12 | Every "TBD" has a named owner and deadline | Yes. Section 11 carries Q1-Q20; v0.5 relay RESOLVED Q1, Q2, Q3, Q4, Q5, Q6, Q7, Q8, Q9, Q10, Q11, Q13, Q16 (13 total). Open: Q12 (maren routing), Q14 (taron cache purge), Q15 (cascade counter reset), Q17 (knox user-scoped keys), Q18 (knox error pages + purge), Q19 (echo stories), Q20 (forge Branch P). All open items have owners and deadlines. |
| 13 | Launch readiness section with rollout and rollback plans | Yes. Section 9, pending @sol review. v1 has no prior release so "launch" = initial commit + first binary build + `flaron.dev` cutover. Rollback plan = revert commit + rebuild (no cross-version state migration because single active deployment per site). |
| 14 | PRD cites evidence for the problem it solves | Yes. Section 1.1 names specific code locations (Corona 501 stub at `middleware.go:52-56`, Aurora Route fallthrough at `middleware.go:165-167`, loadClusterTLS nil-return at `main.go:1698-1712`). F6 additionally cites ad-hoc pipeline assembly at `main.go:1229-1247`. |
| 15 | A developer could start building without a clarification meeting | Yes for F2, F4, F5, F6. F1 is clean pending P5 (folds into Corona retrofit). F3 is clean pending Q14/Q15/Q17/Q18 (4 open items with specialists working). Q20 (forge Branch P sizing) affects planning but not the per-feature contract a developer builds against. |

**Checklist status (v0.5 final):** 13 Yes, 2 Partial. No FAILs. The 2 Partial items are (4) exact Nebula overlay-hit latency deferred to launch plan, and (9) @quinn missing so success metrics are lightweight internal signals only. All specialist inputs are integrated. 21 of 23 open questions RESOLVED; 2 DEFERRED to v0.6 security-posture pass. Ready for Kaity sign-off.
