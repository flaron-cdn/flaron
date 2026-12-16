// Package nebula is the static asset serving plane for the Flaron CDN.
//
// It contains the request-phase middleware (Middleware), per-path hit
// counters with Plasma rollup (HitCounter), and three child packages:
//
//   - internal/nebula/store implements the on-disk content-addressed blob
//     store. Each edge holds a local copy of every blob it has seen, keyed
//     by lowercase hex SHA-256.
//   - internal/nebula/dist implements the peer-to-peer serving and pulling
//     layer over the cluster's internal mTLS listener. The handler reads
//     from the local store; the puller fetches missing blobs from peers
//     and writes them through the store.
//
// The middleware serves assets when Aurora dispatches a request to a
// nebula:// target via routectx.Directive.NebulaPath. On cold miss, the
// puller is invoked synchronously with a 10-second timeout. For sites
// with configured error pages, a PhaseResponseBody hook replaces 4xx/5xx
// response bodies with the matching error page from the blob store.
package nebula
