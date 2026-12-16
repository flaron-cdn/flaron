package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

// CachePurgeFanout fans out a domain cache purge to all alive cluster edges.
type CachePurgeFanout interface {
	PurgeDomainCluster(ctx context.Context, domain string) (map[string]string, error)
}

type CachePathRuleDTO struct {
	PathPrefix string `json:"path_prefix"`
	TTLSeconds int32  `json:"ttl_seconds,omitempty"`
	Bypass     bool   `json:"bypass,omitempty"`
}

type CachePolicyDTO struct {
	CacheUnauthHTML             bool               `json:"cache_unauth_html"`
	CacheUnauthJSON             bool               `json:"cache_unauth_json"`
	DefaultUnauthTTLSeconds     int32              `json:"default_unauth_ttl_seconds,omitempty"`
	StaleWhileRevalidateSeconds int32              `json:"stale_while_revalidate_seconds,omitempty"`
	PathRules                   []CachePathRuleDTO `json:"path_rules"`
	BypassPathPrefixes          []string           `json:"bypass_path_prefixes"`
}

func cachePolicyToResponse(cp *pb.CachePolicyConfig) CachePolicyDTO {
	if cp == nil {
		cp = &pb.CachePolicyConfig{}
	}
	rules := make([]CachePathRuleDTO, 0, len(cp.GetPathRules()))
	for _, r := range cp.GetPathRules() {
		rules = append(rules, CachePathRuleDTO{
			PathPrefix: r.GetPathPrefix(),
			TTLSeconds: r.GetTtlSeconds(),
			Bypass:     r.GetBypass(),
		})
	}
	return CachePolicyDTO{
		CacheUnauthHTML:             cp.GetCacheUnauthHtml(),
		CacheUnauthJSON:             cp.GetCacheUnauthJson(),
		DefaultUnauthTTLSeconds:     cp.GetDefaultUnauthTtlSeconds(),
		StaleWhileRevalidateSeconds: cp.GetStaleWhileRevalidateSeconds(),
		PathRules:                   rules,
		BypassPathPrefixes:          nonNilStrings(cp.GetBypassPathPrefixes()),
	}
}

func cachePolicyFromRequest(req *CachePolicyDTO) (*pb.CachePolicyConfig, error) {
	if req.DefaultUnauthTTLSeconds < 0 {
		return nil, errors.New("default_unauth_ttl_seconds must be non-negative")
	}
	if req.StaleWhileRevalidateSeconds < 0 {
		return nil, errors.New("stale_while_revalidate_seconds must be non-negative")
	}
	if err := validatePathPrefixList("bypass_path_prefixes", req.BypassPathPrefixes); err != nil {
		return nil, err
	}

	rules := make([]*pb.CachePathRule, 0, len(req.PathRules))
	for i, r := range req.PathRules {
		prefix := strings.TrimSpace(r.PathPrefix)
		if prefix == "" || !strings.HasPrefix(prefix, "/") || strings.Contains(prefix, "..") || strings.ContainsRune(prefix, 0) {
			return nil, fmt.Errorf("path_rules[%d]: path_prefix must start with / and not contain '..' or null bytes", i)
		}
		if r.TTLSeconds < 0 {
			return nil, fmt.Errorf("path_rules[%d]: ttl_seconds must be non-negative", i)
		}
		rules = append(rules, &pb.CachePathRule{
			PathPrefix: prefix,
			TtlSeconds: r.TTLSeconds,
			Bypass:     r.Bypass,
		})
	}

	return &pb.CachePolicyConfig{
		CacheUnauthHtml:             req.CacheUnauthHTML,
		CacheUnauthJson:             req.CacheUnauthJSON,
		DefaultUnauthTtlSeconds:     req.DefaultUnauthTTLSeconds,
		StaleWhileRevalidateSeconds: req.StaleWhileRevalidateSeconds,
		PathRules:                   rules,
		BypassPathPrefixes:          trimStrings(req.BypassPathPrefixes),
	}, nil
}

func (h *Handler) handleGetCachePolicy(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}

	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	writeJSON(w, http.StatusOK, cachePolicyToResponse(d.CachePolicy))
}

func (h *Handler) handleUpdateCachePolicy(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}

	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	var req CachePolicyDTO
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	policyPB, err := cachePolicyFromRequest(&req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	updated := proto.Clone(d).(*pb.DomainConfig)
	updated.CachePolicy = policyPB

	if err := h.propose(pb.EntryType_CONFIG_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, cachePolicyToResponse(updated.CachePolicy))
}

func (h *Handler) handleDeleteCachePolicy(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}

	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	updated := proto.Clone(d).(*pb.DomainConfig)
	updated.CachePolicy = nil

	if err := h.propose(pb.EntryType_CONFIG_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *Handler) handlePurgeDomainCache(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}

	if _, ok := h.store.GetDomain(domain); !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	if h.cachePurgeFanout != nil {
		edges, err := h.cachePurgeFanout.PurgeDomainCluster(r.Context(), domain)
		if err != nil {
			writeError(w, http.StatusBadGateway, fmt.Sprintf("cluster cache purge failed: %v", err))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "purged",
			"domain": domain,
			"edges":  edges,
		})
		return
	}

	if h.cachePurgeFunc == nil {
		writeError(w, http.StatusNotImplemented, "cache purge is not configured")
		return
	}

	h.cachePurgeFunc(domain)
	writeJSON(w, http.StatusOK, map[string]string{"status": "purged", "domain": domain})
}
