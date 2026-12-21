package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

var cometProfileNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// CometStats holds aggregated or per-node Comet disk-cache telemetry.
type CometStats struct {
	Hits        int64   `json:"hits"`
	PeerHits    int64   `json:"peer_hits"`
	Misses      int64   `json:"misses"`
	NegHits     int64   `json:"neg_hits"`
	Errors      int64   `json:"errors"`
	BytesServed int64   `json:"bytes_served"`
	BytesSaved  int64   `json:"bytes_saved"`
	CachedFiles int64   `json:"cached_files"`
	CachedBytes int64   `json:"cached_bytes"`
	MaxBytes    int64   `json:"max_bytes"`
	MaxFiles    int64   `json:"max_files"`
	Evictions   int64   `json:"evictions"`
	HitRate     float64 `json:"hit_rate"`
}

// CometNodeStats represents Comet stats reported by a single edge node.
type CometNodeStats struct {
	NodeID      string  `json:"node_id"`
	Enabled     bool    `json:"enabled"`
	Hits        int64   `json:"hits"`
	PeerHits    int64   `json:"peer_hits"`
	Misses      int64   `json:"misses"`
	NegHits     int64   `json:"neg_hits"`
	Errors      int64   `json:"errors"`
	BytesServed int64   `json:"bytes_served"`
	BytesSaved  int64   `json:"bytes_saved"`
	CachedFiles int64   `json:"cached_files"`
	CachedBytes int64   `json:"cached_bytes"`
	MaxBytes    int64   `json:"max_bytes"`
	MaxFiles    int64   `json:"max_files"`
	Evictions   int64   `json:"evictions"`
	HitRate     float64 `json:"hit_rate"`
	Error       string  `json:"error,omitempty"`
}

// CometPeerError reports a non-fatal per-node failure during Comet stats fan-out.
type CometPeerError struct {
	NodeID string `json:"node_id"`
	Error  string `json:"error"`
}

// CometStatsResponse is the JSON payload returned by GET /api/v1/comet/stats.
type CometStatsResponse struct {
	Node       string           `json:"node"`
	Totals     CometStats       `json:"totals"`
	Nodes      []CometNodeStats `json:"nodes,omitempty"`
	PeerErrors []CometPeerError `json:"peer_errors,omitempty"`
}

// CometPurgeRequest is the JSON input for POST /api/v1/comet/purge.
type CometPurgeRequest struct {
	Profile    string `json:"profile,omitempty"`
	PathPrefix string `json:"path_prefix,omitempty"`
}

// CometPurgeResponse is the JSON output for POST /api/v1/comet/purge.
type CometPurgeResponse struct {
	Status        string            `json:"status"`
	Profile       string            `json:"profile,omitempty"`
	PathPrefix    string            `json:"path_prefix,omitempty"`
	PurgedEntries int64             `json:"purged_entries"`
	Edges         map[string]string `json:"edges,omitempty"`
}

// CometFanout queries Comet disk-cache stats and fans out cache purges across
// the local node and cluster peers over internal mTLS :4648.
type CometFanout interface {
	QueryCometStats(ctx context.Context, node string) ([]CometNodeStats, []CometPeerError)
	PurgeComet(ctx context.Context, profile, pathPrefix string) (int64, map[string]string, error)
}

// CometProfileResponse is the JSON representation of a Comet pull-through cache profile.
type CometProfileResponse struct {
	Name                    string            `json:"name"`
	Description             string            `json:"description,omitempty"`
	Enabled                 bool              `json:"enabled"`
	UpstreamURLs            []string          `json:"upstream_urls"`
	PathPrefix              string            `json:"path_prefix,omitempty"`
	StripQuery              bool              `json:"strip_query,omitempty"`
	MaxObjectBytes          int64             `json:"max_object_bytes,omitempty"`
	MaxAgeSeconds           int32             `json:"max_age_seconds,omitempty"`
	ClientCacheTTLSeconds   int32             `json:"client_cache_ttl_seconds,omitempty"`
	NegativeCacheTTLSeconds int32             `json:"negative_cache_ttl_seconds,omitempty"`
	PeerShieldEnabled       bool              `json:"peer_shield_enabled,omitempty"`
	ShieldNodeIDs           []string          `json:"shield_node_ids,omitempty"`
	AllowedContentTypes     []string          `json:"allowed_content_types,omitempty"`
	CustomErrorBodies       map[string]string `json:"custom_error_bodies,omitempty"`
	UpstreamTimeoutSeconds  int32             `json:"upstream_timeout_seconds,omitempty"`
	HasUpstreamSecret       bool              `json:"has_upstream_secret,omitempty"`
	CORSAllowOrigins        []string          `json:"cors_allow_origins,omitempty"`
	Domains                 []string          `json:"domains,omitempty"`
	CreatedAt               string            `json:"created_at,omitempty"`
	UpdatedAt               string            `json:"updated_at,omitempty"`
}

// CometProfileRequest is the JSON input for creating or updating a Comet profile.
type CometProfileRequest struct {
	Name                    string            `json:"name"`
	Description             string            `json:"description,omitempty"`
	Enabled                 bool              `json:"enabled"`
	UpstreamURLs            []string          `json:"upstream_urls"`
	PathPrefix              string            `json:"path_prefix,omitempty"`
	StripQuery              bool              `json:"strip_query,omitempty"`
	MaxObjectBytes          int64             `json:"max_object_bytes,omitempty"`
	MaxAgeSeconds           int32             `json:"max_age_seconds,omitempty"`
	ClientCacheTTLSeconds   int32             `json:"client_cache_ttl_seconds,omitempty"`
	NegativeCacheTTLSeconds int32             `json:"negative_cache_ttl_seconds,omitempty"`
	PeerShieldEnabled       bool              `json:"peer_shield_enabled,omitempty"`
	ShieldNodeIDs           []string          `json:"shield_node_ids,omitempty"`
	AllowedContentTypes     []string          `json:"allowed_content_types,omitempty"`
	CustomErrorBodies       map[string]string `json:"custom_error_bodies,omitempty"`
	UpstreamTimeoutSeconds  int32             `json:"upstream_timeout_seconds,omitempty"`
	UpstreamOriginSecret    string            `json:"upstream_origin_secret,omitempty"`
	ClearUpstreamSecret     bool              `json:"clear_upstream_secret,omitempty"`
	CORSAllowOrigins        []string          `json:"cors_allow_origins,omitempty"`
}

func computeCometHitRate(hits, peerHits, negHits, misses int64) float64 {
	total := hits + peerHits + negHits + misses
	if total <= 0 {
		return 0
	}
	pct := float64(hits+peerHits+negHits) * 100.0 / float64(total)
	return math.Round(pct*10) / 10
}

func (h *Handler) domainsUsingCometProfile(name string) []string {
	var result []string
	for _, d := range h.store.ListDomains() {
		if d.CometProfile == name {
			result = append(result, d.Domain)
		}
	}
	sort.Strings(result)
	return result
}

func (h *Handler) cometProfileToResponse(p *pb.CometProfile, domains []string) CometProfileResponse {
	upstreams := p.UpstreamUrls
	if upstreams == nil {
		upstreams = []string{}
	}
	resp := CometProfileResponse{
		Name:                    p.Name,
		Description:             p.Description,
		Enabled:                 p.Enabled,
		UpstreamURLs:            upstreams,
		PathPrefix:              p.PathPrefix,
		StripQuery:              p.StripQuery,
		MaxObjectBytes:          p.MaxObjectBytes,
		MaxAgeSeconds:           p.MaxAgeSeconds,
		ClientCacheTTLSeconds:   p.ClientCacheTtlSeconds,
		NegativeCacheTTLSeconds: p.NegativeCacheTtlSeconds,
		PeerShieldEnabled:       p.PeerShieldEnabled,
		ShieldNodeIDs:           p.ShieldNodeIds,
		AllowedContentTypes:     p.AllowedContentTypes,
		UpstreamTimeoutSeconds:  p.UpstreamTimeoutSeconds,
		HasUpstreamSecret:       p.UpstreamOriginSecret != "",
		CORSAllowOrigins:        p.CorsAllowOrigins,
		Domains:                 domains,
	}
	if len(p.CustomErrorBodies) > 0 {
		resp.CustomErrorBodies = make(map[string]string, len(p.CustomErrorBodies))
		for code, body := range p.CustomErrorBodies {
			resp.CustomErrorBodies[strconv.Itoa(int(code))] = body
		}
	}
	if p.CreatedAt > 0 {
		resp.CreatedAt = time.Unix(p.CreatedAt, 0).UTC().Format(time.RFC3339)
	}
	if p.UpdatedAt > 0 {
		resp.UpdatedAt = time.Unix(p.UpdatedAt, 0).UTC().Format(time.RFC3339)
	}
	return resp
}

func (h *Handler) validateCometUpstreamURL(raw string) (string, error) {
	uStr := strings.TrimSpace(raw)
	if uStr == "" {
		return "", errors.New("upstream URL cannot be empty")
	}
	for _, ch := range uStr {
		if ch < 0x20 || ch == 0x7f {
			return "", fmt.Errorf("upstream URL %q contains control characters", raw)
		}
	}
	parsed, err := url.Parse(uStr)
	if err != nil {
		return "", fmt.Errorf("invalid upstream URL %q: %w", uStr, err)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
		if strings.TrimSpace(parsed.Host) == "" {
			return "", fmt.Errorf("upstream URL %q must include a host", uStr)
		}
		return uStr, nil
	case "origin":
		originName := strings.TrimSpace(parsed.Host)
		if originName == "" {
			return "", fmt.Errorf("origin upstream %q must specify an origin name (origin://<name>)", uStr)
		}
		if h != nil && h.store != nil {
			if _, ok := h.store.GetOrigin(originName); !ok {
				return "", fmt.Errorf("origin upstream %q references unknown origin %q", uStr, originName)
			}
		}
		return uStr, nil
	case "quasar":
		bucketID := strings.TrimSpace(parsed.Host)
		if bucketID == "" {
			return "", fmt.Errorf("quasar upstream %q must specify a bucket ID (quasar://<bucket_id>)", uStr)
		}
		return uStr, nil
	default:
		return "", fmt.Errorf("upstream URL %q uses unsupported scheme %q (allowed: https, http, origin, quasar)", uStr, parsed.Scheme)
	}
}

func normalizeCometPathPrefix(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", nil
	}
	for _, ch := range p {
		if ch < 0x20 || ch == 0x7f {
			return "", fmt.Errorf("path prefix %q contains control characters", raw)
		}
	}
	if strings.Contains(p, "..") {
		return "", fmt.Errorf("path prefix %q cannot contain '..'", raw)
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p, nil
}

func validateCORSAllowOrigin(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	for _, ch := range s {
		if ch <= 0x20 || ch == 0x7f {
			return "", fmt.Errorf("cors_allow_origins entry %q contains whitespace or control characters", raw)
		}
	}
	if s == "*" {
		return "*", nil
	}
	parsed, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("cors_allow_origins entry %q is invalid: %w", raw, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("cors_allow_origins entry %q must be '*' or use http:// or https://", raw)
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return "", fmt.Errorf("cors_allow_origins entry %q must be an origin without path, query, or credentials", raw)
	}
	hostname := strings.ToLower(parsed.Hostname())
	if hostname == "" {
		return "", fmt.Errorf("cors_allow_origins entry %q is missing host", raw)
	}
	if strings.HasPrefix(hostname, "*.") {
		rest := strings.TrimPrefix(hostname, "*.")
		if rest == "" || strings.Contains(rest, "*") || !strings.Contains(rest, ".") || strings.HasPrefix(rest, ".") || strings.HasSuffix(rest, ".") {
			return "", fmt.Errorf("cors_allow_origins wildcard %q must be in form http(s)://*.example.com", raw)
		}
	} else if strings.Contains(hostname, "*") {
		return "", fmt.Errorf("cors_allow_origins entry %q has invalid wildcard host", raw)
	}
	if portStr := parsed.Port(); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("cors_allow_origins entry %q has invalid port %q", raw, portStr)
		}
	}
	return scheme + "://" + strings.ToLower(parsed.Host), nil
}

func (h *Handler) cometProfileFromRequest(name string, req *CometProfileRequest) (*pb.CometProfile, error) {
	normName := strings.ToLower(strings.TrimSpace(name))
	if !cometProfileNameRe.MatchString(normName) {
		return nil, fmt.Errorf("name must match ^[a-z0-9][a-z0-9._-]{0,63}$ (got %q)", name)
	}
	desc := strings.TrimSpace(req.Description)
	if len(desc) > 256 {
		return nil, errors.New("description exceeds 256 characters")
	}
	for _, ch := range desc {
		if ch < 0x20 || ch == 0x7f {
			return nil, errors.New("description contains disallowed control characters")
		}
	}

	if len(req.UpstreamURLs) == 0 {
		return nil, errors.New("at least one upstream_urls entry is required")
	}
	if len(req.UpstreamURLs) > 16 {
		return nil, errors.New("upstream_urls cannot exceed 16 entries")
	}
	upstreams := make([]string, 0, len(req.UpstreamURLs))
	for i, raw := range req.UpstreamURLs {
		u, err := h.validateCometUpstreamURL(raw)
		if err != nil {
			return nil, fmt.Errorf("upstream_urls[%d]: %w", i, err)
		}
		upstreams = append(upstreams, u)
	}

	pathPrefix, err := normalizeCometPathPrefix(req.PathPrefix)
	if err != nil {
		return nil, fmt.Errorf("path_prefix: %w", err)
	}
	if req.MaxObjectBytes < 0 {
		return nil, errors.New("max_object_bytes must be >= 0")
	}
	if req.MaxAgeSeconds < 0 {
		return nil, errors.New("max_age_seconds must be >= 0")
	}
	if req.ClientCacheTTLSeconds < 0 {
		return nil, errors.New("client_cache_ttl_seconds must be >= 0")
	}
	if req.NegativeCacheTTLSeconds < -1 {
		return nil, errors.New("negative_cache_ttl_seconds must be >= -1 (-1 disables negative caching)")
	}
	if req.UpstreamTimeoutSeconds < 0 {
		return nil, errors.New("upstream_timeout_seconds must be >= 0")
	}

	var shieldNodes []string
	if len(req.ShieldNodeIDs) > 0 {
		seen := make(map[string]struct{}, len(req.ShieldNodeIDs))
		for _, raw := range req.ShieldNodeIDs {
			id := strings.TrimSpace(raw)
			if id == "" {
				continue
			}
			for _, ch := range id {
				if ch <= 0x20 || ch == 0x7f {
					return nil, fmt.Errorf("shield_node_ids contains invalid node id %q", raw)
				}
			}
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			shieldNodes = append(shieldNodes, id)
		}
	}

	var allowedCTs []string
	if len(req.AllowedContentTypes) > 0 {
		if len(req.AllowedContentTypes) > 64 {
			return nil, errors.New("allowed_content_types cannot exceed 64 entries")
		}
		seen := make(map[string]struct{}, len(req.AllowedContentTypes))
		for _, raw := range req.AllowedContentTypes {
			ct := strings.ToLower(strings.TrimSpace(raw))
			if ct == "" {
				continue
			}
			for _, ch := range ct {
				if ch <= 0x20 || ch == 0x7f {
					return nil, fmt.Errorf("allowed_content_types contains invalid entry %q", raw)
				}
			}
			if _, dup := seen[ct]; dup {
				continue
			}
			seen[ct] = struct{}{}
			allowedCTs = append(allowedCTs, ct)
		}
	}

	var customErrors map[int32]string
	if len(req.CustomErrorBodies) > 0 {
		if len(req.CustomErrorBodies) > 32 {
			return nil, errors.New("custom_error_bodies cannot exceed 32 status codes")
		}
		customErrors = make(map[int32]string, len(req.CustomErrorBodies))
		for codeStr, body := range req.CustomErrorBodies {
			code, err := strconv.Atoi(strings.TrimSpace(codeStr))
			if err != nil || code < 400 || code > 599 {
				return nil, fmt.Errorf("custom_error_bodies key %q must be an HTTP error status code (400-599)", codeStr)
			}
			if len(body) > 65536 {
				return nil, fmt.Errorf("custom_error_bodies[%d] exceeds 65536 bytes", code)
			}
			customErrors[int32(code)] = body
		}
	}

	secret := strings.TrimSpace(req.UpstreamOriginSecret)
	if len(secret) > 512 {
		return nil, errors.New("upstream_origin_secret exceeds 512 characters")
	}
	for _, ch := range secret {
		if ch < 0x20 || ch == 0x7f {
			return nil, errors.New("upstream_origin_secret contains disallowed control characters")
		}
	}
	if req.ClearUpstreamSecret && secret != "" {
		return nil, errors.New("cannot specify both upstream_origin_secret and clear_upstream_secret")
	}

	var corsOrigins []string
	if len(req.CORSAllowOrigins) > 0 {
		if len(req.CORSAllowOrigins) > 64 {
			return nil, errors.New("cors_allow_origins cannot exceed 64 entries")
		}
		seen := make(map[string]struct{}, len(req.CORSAllowOrigins))
		for _, raw := range req.CORSAllowOrigins {
			norm, err := validateCORSAllowOrigin(raw)
			if err != nil {
				return nil, err
			}
			if norm == "" {
				continue
			}
			if _, dup := seen[norm]; dup {
				continue
			}
			seen[norm] = struct{}{}
			corsOrigins = append(corsOrigins, norm)
		}
	}

	return &pb.CometProfile{
		Name:                    normName,
		Description:             desc,
		Enabled:                 req.Enabled,
		UpstreamUrls:            upstreams,
		PathPrefix:              pathPrefix,
		StripQuery:              req.StripQuery,
		MaxObjectBytes:          req.MaxObjectBytes,
		MaxAgeSeconds:           req.MaxAgeSeconds,
		ClientCacheTtlSeconds:   req.ClientCacheTTLSeconds,
		NegativeCacheTtlSeconds: req.NegativeCacheTTLSeconds,
		PeerShieldEnabled:       req.PeerShieldEnabled,
		ShieldNodeIds:           shieldNodes,
		AllowedContentTypes:     allowedCTs,
		CustomErrorBodies:       customErrors,
		UpstreamTimeoutSeconds:  req.UpstreamTimeoutSeconds,
		UpstreamOriginSecret:    secret,
		CorsAllowOrigins:        corsOrigins,
	}, nil
}

func (h *Handler) handleListCometProfiles(w http.ResponseWriter, r *http.Request) {
	profiles := h.store.ListCometProfiles()
	byProfile := make(map[string][]string)
	info, _ := GetAuthInfoFromRequest(r)
	for _, d := range h.store.ListDomains() {
		if d.CometProfile != "" && (info.CanManage() || info.CanAccessDomain(d.Domain)) {
			byProfile[d.CometProfile] = append(byProfile[d.CometProfile], d.Domain)
		}
	}
	result := make([]CometProfileResponse, 0, len(profiles))
	for _, p := range profiles {
		domains := byProfile[p.Name]
		sort.Strings(domains)
		result = append(result, h.cometProfileToResponse(p, domains))
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleGetCometProfile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	p, ok := h.store.GetCometProfile(name)
	if !ok {
		writeError(w, http.StatusNotFound, "comet profile not found")
		return
	}
	info, _ := GetAuthInfoFromRequest(r)
	domains := h.domainsUsingCometProfile(name)
	if !info.CanManage() {
		domains = info.FilterDomains(domains)
	}
	writeJSON(w, http.StatusOK, h.cometProfileToResponse(p, domains))
}

func (h *Handler) handleCreateCometProfile(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	var req CometProfileRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	profile, err := h.cometProfileFromRequest(req.Name, &req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, exists := h.store.GetCometProfile(profile.Name); exists {
		writeError(w, http.StatusConflict, "comet profile already exists")
		return
	}

	now := time.Now().UTC().Unix()
	profile.CreatedAt = now
	profile.UpdatedAt = now

	if err := h.propose(pb.EntryType_COMET_PROFILE_ADD, profile); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, h.cometProfileToResponse(profile, nil))
}

func (h *Handler) handleUpdateCometProfile(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	name := r.PathValue("name")
	existing, ok := h.store.GetCometProfile(name)
	if !ok {
		writeError(w, http.StatusNotFound, "comet profile not found")
		return
	}

	var req CometProfileRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	profile, err := h.cometProfileFromRequest(name, &req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	now := time.Now().UTC().Unix()
	profile.CreatedAt = existing.CreatedAt
	if profile.CreatedAt == 0 {
		profile.CreatedAt = now
	}
	profile.UpdatedAt = now
	if req.ClearUpstreamSecret {
		profile.UpstreamOriginSecret = ""
	} else if profile.UpstreamOriginSecret == "" {
		profile.UpstreamOriginSecret = existing.UpstreamOriginSecret
	}

	if err := h.propose(pb.EntryType_COMET_PROFILE_UPDATE, profile); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, h.cometProfileToResponse(profile, h.domainsUsingCometProfile(name)))
}

func (h *Handler) handleDeleteCometProfile(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	name := r.PathValue("name")
	if _, ok := h.store.GetCometProfile(name); !ok {
		writeError(w, http.StatusNotFound, "comet profile not found")
		return
	}

	if domains := h.domainsUsingCometProfile(name); len(domains) > 0 {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":   "comet profile is in use by domains",
			"domains": domains,
		})
		return
	}

	if err := h.propose(pb.EntryType_COMET_PROFILE_DELETE, &pb.CometProfile{Name: name}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "name": name})
}

func (h *Handler) handleCometStats(w http.ResponseWriter, r *http.Request) {
	node := strings.TrimSpace(r.URL.Query().Get("node"))
	if node == "" {
		if h.nodeID != "" {
			node = h.nodeID
		} else {
			node = "local"
		}
	}

	resp := CometStatsResponse{
		Node:  node,
		Nodes: []CometNodeStats{},
	}
	if h.cometFanout == nil {
		writeJSON(w, http.StatusOK, resp)
		return
	}

	nodes, peerErrs := h.cometFanout.QueryCometStats(r.Context(), node)
	var totals CometStats
	outNodes := make([]CometNodeStats, 0, len(nodes))
	for _, n := range nodes {
		if n.HitRate == 0 {
			n.HitRate = computeCometHitRate(n.Hits, n.PeerHits, n.NegHits, n.Misses)
		}
		outNodes = append(outNodes, n)
		if n.Error != "" {
			continue
		}
		totals.Hits += n.Hits
		totals.PeerHits += n.PeerHits
		totals.Misses += n.Misses
		totals.NegHits += n.NegHits
		totals.Errors += n.Errors
		totals.BytesServed += n.BytesServed
		totals.BytesSaved += n.BytesSaved
		totals.CachedFiles += n.CachedFiles
		totals.CachedBytes += n.CachedBytes
		totals.MaxBytes += n.MaxBytes
		totals.MaxFiles += n.MaxFiles
		totals.Evictions += n.Evictions
	}
	totals.HitRate = computeCometHitRate(totals.Hits, totals.PeerHits, totals.NegHits, totals.Misses)
	sort.Slice(outNodes, func(i, j int) bool { return outNodes[i].NodeID < outNodes[j].NodeID })

	resp.Totals = totals
	resp.Nodes = outNodes
	if len(peerErrs) > 0 {
		resp.PeerErrors = peerErrs
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleCometPurge(w http.ResponseWriter, r *http.Request) {
	var req CometPurgeRequest
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
	}

	profile := strings.ToLower(strings.TrimSpace(req.Profile))
	if profile != "" {
		if _, ok := h.store.GetCometProfile(profile); !ok {
			writeError(w, http.StatusNotFound, "comet profile not found")
			return
		}
	}
	pathPrefix, err := normalizeCometPathPrefix(req.PathPrefix)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("path_prefix: %v", err))
		return
	}

	if h.cometFanout == nil {
		writeError(w, http.StatusNotImplemented, "comet cache purge is not configured")
		return
	}

	purged, edges, err := h.cometFanout.PurgeComet(r.Context(), profile, pathPrefix)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("comet purge failed: %v", err))
		return
	}

	writeJSON(w, http.StatusOK, CometPurgeResponse{
		Status:        "purged",
		Profile:       profile,
		PathPrefix:    pathPrefix,
		PurgedEntries: purged,
		Edges:         edges,
	})
}
