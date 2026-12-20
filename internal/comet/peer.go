package comet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

// Internal endpoint paths served on the cluster mTLS listener (:4648).
const (
	InternalBlobPath  = "/internal/comet/blob"
	InternalStatsPath = "/internal/comet/stats"
	InternalPurgePath = "/internal/comet/purge"
)

// selectShieldPeers chooses up to maxPeerAttempts candidate peers for a given
// (profile, host, key) using deterministic Rendezvous (HRW) hashing so edges
// converge on the same shield peer for a given object. When strict cache
// residency applies to host, excluded peers are strictly omitted.
func (m *Manager) selectShieldPeers(profile *pb.CometProfile, host, key string) []PeerNode {
	if profile == nil || !profile.PeerShieldEnabled || m.peerResolver == nil || m.peerClient == nil {
		return nil
	}
	allPeers := m.peerResolver.ListPeers()
	if len(allPeers) == 0 {
		return nil
	}

	enforceSov := false
	if m.sovereignty != nil && host != "" {
		eff := m.sovereignty.ResolveEffectiveSovereignty(host)
		enforceSov = eff.StrictCacheResidency()
	}

	var explicitSet map[string]struct{}
	if len(profile.ShieldNodeIds) > 0 {
		explicitSet = make(map[string]struct{}, len(profile.ShieldNodeIds))
		for _, id := range profile.ShieldNodeIds {
			id = strings.TrimSpace(id)
			if id != "" {
				explicitSet[id] = struct{}{}
			}
		}
	}

	type scoredPeer struct {
		peer PeerNode
		hash [32]byte
	}
	candidates := make([]scoredPeer, 0, len(allPeers))
	for _, peer := range allPeers {
		if peer.ID == "" || peer.ID == m.nodeID || strings.TrimSpace(peer.InternalAddr) == "" {
			continue
		}
		if explicitSet != nil {
			if _, ok := explicitSet[peer.ID]; !ok {
				continue
			}
		} else if !peer.ShieldEligible {
			continue
		}
		if enforceSov {
			if allowed, _ := m.sovereignty.IsNodeIDCompliantForDomain(host, peer.ID); !allowed {
				continue
			}
		}
		h := sha256.Sum256([]byte(key + "\x00" + peer.ID))
		candidates = append(candidates, scoredPeer{peer: peer, hash: h})
	}

	if len(candidates) == 0 {
		return nil
	}
	sort.Slice(candidates, func(i, j int) bool {
		return bytes.Compare(candidates[i].hash[:], candidates[j].hash[:]) > 0
	})

	limit := maxPeerAttempts
	if len(candidates) < limit {
		limit = len(candidates)
	}
	out := make([]PeerNode, limit)
	for i := 0; i < limit; i++ {
		out[i] = candidates[i].peer
	}
	return out
}

func peerBaseURL(addr string) string {
	addr = strings.TrimSpace(addr)
	addr = strings.TrimRight(addr, "/")
	if strings.HasPrefix(addr, "https://") || strings.HasPrefix(addr, "http://") {
		return addr
	}
	return "https://" + addr
}

// pullFromPeers attempts to fetch a cached blob from eligible peer shield nodes
// over the cluster mTLS client before hitting upstream egress. Returns nil if
// no peer holds a fresh copy.
func (m *Manager) pullFromPeers(ctx context.Context, profile *pb.CometProfile, host, key string) *fetchResult {
	peers := m.selectShieldPeers(profile, host, key)
	if len(peers) == 0 {
		return nil
	}

	timeout := minNonZeroDuration(effectiveUpstreamTimeout(profile), defaultPeerTimeout)
	for _, peer := range peers {
		if ctx.Err() != nil {
			return nil
		}

		reqURL := peerBaseURL(peer.InternalAddr) + InternalBlobPath + "?key=" + url.QueryEscape(key)
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, reqURL, nil)
		if err != nil {
			cancel()
			continue
		}

		resp, err := m.peerClient.Do(req)
		if err != nil {
			cancel()
			m.logger.Debug("comet peer pull failed", "peer", peer.ID, "key", key, "err", err)
			continue
		}

		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			cancel()
			continue
		}

		ct := resp.Header.Get(headerInternalContentType)
		if ct == "" {
			ct = resp.Header.Get("Content-Type")
		}
		etag := resp.Header.Get(headerInternalETag)
		if etag == "" {
			etag = resp.Header.Get("ETag")
		}
		var expiresAt time.Time
		if rawExp := resp.Header.Get(headerInternalExpiresAt); rawExp != "" {
			if sec, parseErr := strconv.ParseInt(rawExp, 10, 64); parseErr == nil && sec > 0 {
				expiresAt = time.Unix(sec, 0).UTC()
			}
		}
		var lastMod time.Time
		if rawLM := resp.Header.Get(headerInternalLastModified); rawLM != "" {
			if parsed, parseErr := http.ParseTime(rawLM); parseErr == nil {
				lastMod = parsed
			}
		} else if rawLM := resp.Header.Get("Last-Modified"); rawLM != "" {
			if parsed, parseErr := http.ParseTime(rawLM); parseErr == nil {
				lastMod = parsed
			}
		}

		return &fetchResult{
			Status:        http.StatusOK,
			FromPeer:      true,
			Body:          &cancelOnCloseReadCloser{ReadCloser: resp.Body, cancel: cancel},
			ContentType:   ct,
			ContentLength: resp.ContentLength,
			ETag:          etag,
			LastModified:  lastMod,
			ExpiresAt:     expiresAt,
		}
	}
	return nil
}

// ServeInternalBlob serves a locally cached blob to a peer edge over the
// internal mTLS listener (:4648). Strictly local-store-only (never recurses to
// other peers or upstream).
func (m *Manager) ServeInternalBlob(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	key := strings.TrimSpace(r.URL.Query().Get("key"))
	if !isValidHexKey(key) {
		http.Error(w, "invalid key", http.StatusBadRequest)
		return
	}

	f, entry, err := m.store.Open(key)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "store read error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = f.Close() }()

	now := m.now()
	if !entry.ExpiresAt.IsZero() && now.After(entry.ExpiresAt) {
		_, _, _ = m.store.Delete(key)
		http.NotFound(w, r)
		return
	}

	// Enforce strict cache residency on peer-shield pulls: reject excluded
	// callers identified via mTLS peer certificate CN with 403 Forbidden.
	if m.sovereignty != nil {
		domainsToCheck := m.domainsForEntry(entry)
		callerPeerID := extractPeerNodeID(r)
		for _, dom := range domainsToCheck {
			eff := m.sovereignty.ResolveEffectiveSovereignty(dom)
			if !eff.StrictCacheResidency() {
				continue
			}
			if m.nodeID != "" {
				if localOK, _ := m.sovereignty.IsNodeIDCompliantForDomain(dom, m.nodeID); !localOK {
					http.Error(w, "forbidden by edge sovereignty policy", http.StatusForbidden)
					return
				}
			}
			if callerPeerID != "" {
				if peerOK, _ := m.sovereignty.IsNodeIDCompliantForDomain(dom, callerPeerID); !peerOK {
					http.Error(w, "peer excluded by edge sovereignty policy", http.StatusForbidden)
					return
				}
			}
		}
	}

	m.store.TouchAccess(key, entry.LastAccessAt, now)

	ct := entry.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set(headerInternalContentType, ct)
	if entry.ETag != "" {
		w.Header().Set("ETag", entry.ETag)
		w.Header().Set(headerInternalETag, entry.ETag)
	}
	if !entry.ExpiresAt.IsZero() {
		w.Header().Set(headerInternalExpiresAt, strconv.FormatInt(entry.ExpiresAt.Unix(), 10))
	}
	modTime := entry.LastModified
	if modTime.IsZero() {
		modTime = entry.CreatedAt
	}
	if !modTime.IsZero() {
		w.Header().Set(headerInternalLastModified, modTime.UTC().Format(http.TimeFormat))
	}

	http.ServeContent(w, r, path.Base(entry.Path), modTime, f)
}

// ServeInternalStats writes this node's live Comet Stats as JSON for cluster
// fan-out queries on the internal mTLS listener (:4648).
func (m *Manager) ServeInternalStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(m.Stats())
}

// InternalPurgeRequest is the JSON payload accepted by POST /internal/comet/purge.
type InternalPurgeRequest struct {
	Profile    string `json:"profile"`
	PathPrefix string `json:"path_prefix"`
}

// InternalPurgeResponse is the JSON response returned by POST /internal/comet/purge.
type InternalPurgeResponse struct {
	Status        string `json:"status"`
	Profile       string `json:"profile,omitempty"`
	PathPrefix    string `json:"path_prefix,omitempty"`
	PurgedEntries int64  `json:"purged_entries"`
}

// ServeInternalPurge handles peer purge fan-out on the internal mTLS listener (:4648).
func (m *Manager) ServeInternalPurge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req InternalPurgeRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}

	purged, err := m.Purge(req.Profile, req.PathPrefix)
	if err != nil {
		http.Error(w, "purge failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(InternalPurgeResponse{
		Status:        "purged",
		Profile:       req.Profile,
		PathPrefix:    req.PathPrefix,
		PurgedEntries: purged,
	})
}

func (m *Manager) domainsForEntry(entry *CacheEntry) []string {
	if entry == nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	if entry.Domain != "" {
		d := normalizeDomainKey(entry.Domain)
		if d != "" {
			seen[d] = struct{}{}
			out = append(out, d)
		}
	}
	if entry.Profile != "" {
		bindings := *m.bindings.Load()
		for dom, b := range bindings {
			if b.Profile == entry.Profile {
				if _, ok := seen[dom]; !ok {
					seen[dom] = struct{}{}
					out = append(out, dom)
				}
			}
		}
	}
	return out
}

func extractPeerNodeID(r *http.Request) string {
	if r == nil || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	cn := strings.TrimSpace(r.TLS.PeerCertificates[0].Subject.CommonName)
	cn = strings.TrimSuffix(cn, ".flaron.internal")
	cn = strings.TrimPrefix(cn, "flaron-")
	return strings.TrimSpace(cn)
}
