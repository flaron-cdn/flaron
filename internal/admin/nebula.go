package admin

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/nebula"
	nebulastore "github.com/flaron-cdn/flaron/internal/nebula/store"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// MaxTarballSize limits the total uncompressed tarball upload (256 MiB).
const MaxTarballSize = 256 << 20

// maxTarFileSize limits any single file within the tarball (64 MiB).
const maxTarFileSize = 64 << 20

// maxTarFiles limits the number of files accepted per deploy.
const maxTarFiles = 10_000

// NebulaHintQueuer is the interface for broadcasting deploy hints via gossip.
type NebulaHintQueuer interface {
	QueueNebulaHint(siteID, bundleHash, leaderNodeID string)
}

// WithNebulaStore sets the Nebula blob store for deploy uploads.
func WithNebulaStore(s *nebulastore.Store) Option {
	return func(h *Handler) { h.nebulaStore = s }
}

// WithNebulaHinter sets the gossip hint queuer for deploy broadcasts.
func WithNebulaHinter(q NebulaHintQueuer) Option {
	return func(h *Handler) { h.nebulaHinter = q }
}

// WithNodeID sets this node's identity for deploy metadata.
func WithNodeID(id string) Option {
	return func(h *Handler) { h.nodeID = id }
}

type deployResponse struct {
	DeploymentID      string `json:"deployment_id"`
	ManifestHash      string `json:"manifest_hash"`
	FileCount         int    `json:"file_count"`
	TotalBytes        int64  `json:"total_bytes"`
	DeduplicatedBytes int64  `json:"deduplicated_bytes"`
	Promoted          bool   `json:"promoted"`
}

type nebulaStatusResponse struct {
	SiteID             string             `json:"site_id,omitempty"`
	Enabled            bool               `json:"enabled"`
	OverlayMode        bool               `json:"overlay_mode,omitempty"`
	SpaFallbackPath    string             `json:"spa_fallback_path,omitempty"`
	BypassPathPrefixes []string           `json:"bypass_path_prefixes,omitempty"`
	CurrentManifest    string             `json:"current_manifest,omitempty"`
	Deployment         *deploymentSummary `json:"deployment,omitempty"`
	Retention          *retentionSummary  `json:"retention,omitempty"`
	ErrorPages         map[int32]string   `json:"error_pages,omitempty"`
}

type retentionEntryItem struct {
	ContentHash  string `json:"content_hash"`
	Size         int64  `json:"size"`
	State        string `json:"state"`
	FirstSeenAt  string `json:"first_seen_at,omitempty"`
	DeprecatedAt string `json:"deprecated_at,omitempty"`
}

type nebulaRetentionResponse struct {
	SiteID               string               `json:"site_id"`
	TotalActiveBytes     int64                `json:"total_active_bytes"`
	TotalDeprecatedBytes int64                `json:"total_deprecated_bytes"`
	Entries              []retentionEntryItem `json:"entries"`
}

type deploymentSummary struct {
	ManifestHash string `json:"manifest_hash"`
	FileCount    int32  `json:"file_count"`
	TotalBytes   int64  `json:"total_bytes"`
	DeployedBy   string `json:"deployed_by,omitempty"`
	DeployedAt   string `json:"deployed_at,omitempty"`
}

type retentionSummary struct {
	ActiveBytes     int64 `json:"active_bytes"`
	DeprecatedBytes int64 `json:"deprecated_bytes"`
}

type deploymentDetailResponse struct {
	ManifestHash     string           `json:"manifest_hash"`
	SiteID           string           `json:"site_id"`
	FileCount        int32            `json:"file_count"`
	TotalBytes       int64            `json:"total_bytes"`
	DeployedBy       string           `json:"deployed_by,omitempty"`
	DeployedAt       string           `json:"deployed_at,omitempty"`
	UploadedFromEdge string           `json:"uploaded_from_edge,omitempty"`
	VersionTag       string           `json:"version_tag,omitempty"`
	Files            []fileDetailItem `json:"files"`
}

type fileDetailItem struct {
	RequestPath     string `json:"request_path"`
	ContentHash     string `json:"content_hash"`
	Size            int64  `json:"size"`
	ContentType     string `json:"content_type,omitempty"`
	ContentEncoding string `json:"content_encoding,omitempty"`
	ETag            string `json:"etag,omitempty"`
}

type hitStatsResponse struct {
	Hits []hitEntry `json:"hits"`
}

type hitEntry struct {
	Path  string `json:"path"`
	Count int64  `json:"count"`
}

func (h *Handler) handleCreateDeployment(w http.ResponseWriter, r *http.Request) {
	if h.nebulaStore == nil {
		writeError(w, http.StatusServiceUnavailable, "nebula not configured")
		return
	}
	if !h.requireLeader(w, r) {
		return
	}

	siteID := r.PathValue("site_id")
	if siteID == "" {
		writeError(w, http.StatusBadRequest, "site_id required")
		return
	}

	dom, ok := h.store.GetDomain(siteID)
	if !ok {
		writeError(w, http.StatusNotFound, "site not found")
		return
	}

	if err := h.requireDeployScope(r, siteID); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}

	ct := r.Header.Get("Content-Type")
	mediaType, _, _ := mime.ParseMediaType(ct)
	if mediaType != "application/x-tar" {
		writeError(w, http.StatusBadRequest, "Content-Type must be application/x-tar")
		return
	}

	info, _ := GetAuthInfoFromRequest(r)
	files, totalBytes, dedupBytes, err := h.ingestTarball(r.Body)
	if err != nil {
		if errors.Is(err, errPathTraversal) {
			writeError(w, http.StatusBadRequest, "path traversal detected in tarball")
			return
		}
		if errors.Is(err, errTooManyFiles) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("tarball exceeds %d file limit", maxTarFiles))
			return
		}
		if errors.Is(err, errFileTooLarge) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("file exceeds %d byte limit", maxTarFileSize))
			return
		}
		if errors.Is(err, errTarballTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("tarball exceeds %d byte limit", MaxTarballSize))
			return
		}
		if errors.Is(err, nebulastore.ErrInsufficientStorage) {
			writeError(w, http.StatusInsufficientStorage, "insufficient disk space")
			return
		}
		h.logger.Error("nebula deploy: tarball ingestion failed", "site", siteID, "error", err)
		writeError(w, http.StatusBadRequest, fmt.Sprintf("tarball processing failed: %v", err))
		return
	}

	pbFiles := make([]*pb.NebulaFile, 0, len(files))
	for _, f := range files {
		etag := ""
		if len(f.ContentHash) >= 16 {
			etag = `"` + f.ContentHash[:16] + `"`
		} else if f.ContentHash != "" {
			etag = `"` + f.ContentHash + `"`
		}
		pbFiles = append(pbFiles, &pb.NebulaFile{
			RequestPath:     f.RequestPath,
			ContentHash:     f.ContentHash,
			Size:            f.Size,
			ContentType:     f.ContentType,
			ContentEncoding: f.ContentEncoding,
			Etag:            etag,
		})
	}

	manifestHash := nebulastore.ComputeManifestHash(pbFiles)

	if existing, ok := h.store.GetNebulaDeployment(siteID); ok {
		if existing.ManifestHash == manifestHash {
			writeJSON(w, http.StatusAccepted, deployResponse{
				DeploymentID:      manifestHash,
				ManifestHash:      manifestHash,
				FileCount:         len(files),
				TotalBytes:        totalBytes,
				DeduplicatedBytes: totalBytes,
				Promoted:          false,
			})
			return
		}
	}

	now := timestamppb.Now()
	deployment := &pb.NebulaDeployment{
		ManifestHash:     manifestHash,
		SiteId:           siteID,
		Files:            pbFiles,
		TotalBytes:       totalBytes,
		FileCount:        int32(len(files)),
		VersionTag:       r.Header.Get("X-Nebula-Version-Tag"),
		DeployedBy:       info.Username,
		DeployedAt:       now,
		UploadedFromEdge: h.nodeID,
	}

	if err := h.propose(pb.EntryType_NEBULA_DEPLOY, deployment); err != nil {
		h.logger.Error("nebula deploy: raft propose failed", "site", siteID, "error", err)
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("deploy failed: %v", err))
		return
	}

	if dom.Nebula == nil || !dom.Nebula.Enabled {
		if info.Role == pb.UserRole_ADMIN || info.CanAccessDomain(siteID) {
			// Only admins (or explicitly permitted domains where Nebula wasn't disabled by policy)
			// auto-enable Nebula on first deploy; non-admin operators must have Nebula enabled by an admin
			// if the domain already has a reverse-proxy Origin configured.
			if info.Role == pb.UserRole_ADMIN || dom.Origin == "" || dom.Nebula != nil {
				updated := proto.Clone(dom).(*pb.DomainConfig)
				if updated.Nebula == nil {
					updated.Nebula = &pb.NebulaConfig{}
				}
				updated.Nebula.Enabled = true
				if err := h.propose(pb.EntryType_CONFIG_UPDATE, updated); err != nil {
					h.logger.Warn("nebula deploy: failed to auto-enable nebula", "site", siteID, "error", err)
				}
			}
		}
	}

	if h.nebulaHinter != nil {
		h.nebulaHinter.QueueNebulaHint(siteID, manifestHash, h.nodeID)
	}

	promoted := false
	promotePayload := &pb.NebulaDeployment{
		SiteId:       siteID,
		ManifestHash: manifestHash,
	}
	if err := h.propose(pb.EntryType_NEBULA_PROMOTE, promotePayload); err != nil {
		h.logger.Warn("nebula deploy: promote propose failed", "site", siteID, "error", err)
	} else {
		promoted = true
	}

	writeJSON(w, http.StatusAccepted, deployResponse{
		DeploymentID:      manifestHash,
		ManifestHash:      manifestHash,
		FileCount:         len(files),
		TotalBytes:        totalBytes,
		DeduplicatedBytes: dedupBytes,
		Promoted:          promoted,
	})
}

func (h *Handler) handleGetNebulaStatus(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("site_id")
	if siteID == "" {
		writeError(w, http.StatusBadRequest, "site_id required")
		return
	}

	dom, ok := h.store.GetDomain(siteID)
	if !ok {
		writeError(w, http.StatusNotFound, "site not found")
		return
	}

	resp := nebulaStatusResponse{SiteID: siteID}
	if dom.Nebula != nil {
		resp.Enabled = dom.Nebula.Enabled
		resp.OverlayMode = dom.Nebula.OverlayMode
		resp.SpaFallbackPath = dom.Nebula.SpaFallbackPath
		resp.BypassPathPrefixes = nonNilStrings(dom.Nebula.BypassPathPrefixes)
		resp.CurrentManifest = dom.Nebula.CurrentManifest
		resp.ErrorPages = dom.Nebula.ErrorPages
	}

	if dep, ok := h.store.GetNebulaDeployment(siteID); ok {
		summary := &deploymentSummary{
			ManifestHash: dep.ManifestHash,
			FileCount:    dep.FileCount,
			TotalBytes:   dep.TotalBytes,
			DeployedBy:   dep.DeployedBy,
		}
		if dep.DeployedAt != nil {
			summary.DeployedAt = dep.DeployedAt.AsTime().Format(time.RFC3339)
		}
		resp.Deployment = summary
	}

	if ret, ok := h.store.GetNebulaSiteRetention(siteID); ok {
		resp.Retention = &retentionSummary{
			ActiveBytes:     ret.TotalActiveBytes,
			DeprecatedBytes: ret.TotalDeprecatedBytes,
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleGetDeployment(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("site_id")
	deployID := r.PathValue("deploy_id")
	if siteID == "" || deployID == "" {
		writeError(w, http.StatusBadRequest, "site_id and deploy_id required")
		return
	}

	if _, ok := h.store.GetDomain(siteID); !ok {
		writeError(w, http.StatusNotFound, "site not found")
		return
	}

	dep, ok := h.store.GetNebulaDeployment(siteID)
	if !ok || dep.ManifestHash != deployID {
		writeError(w, http.StatusNotFound, "deployment not found")
		return
	}

	files := make([]fileDetailItem, 0, len(dep.Files))
	for _, f := range dep.Files {
		files = append(files, fileDetailItem{
			RequestPath:     f.RequestPath,
			ContentHash:     f.ContentHash,
			Size:            f.Size,
			ContentType:     f.ContentType,
			ContentEncoding: f.ContentEncoding,
			ETag:            f.Etag,
		})
	}

	resp := deploymentDetailResponse{
		ManifestHash:     dep.ManifestHash,
		SiteID:           dep.SiteId,
		FileCount:        dep.FileCount,
		TotalBytes:       dep.TotalBytes,
		DeployedBy:       dep.DeployedBy,
		UploadedFromEdge: dep.UploadedFromEdge,
		VersionTag:       dep.VersionTag,
		Files:            files,
	}
	if dep.DeployedAt != nil {
		resp.DeployedAt = dep.DeployedAt.AsTime().Format(time.RFC3339)
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleGetNebulaHitStats(w http.ResponseWriter, r *http.Request) {
	if h.plasmaStore == nil {
		writeError(w, http.StatusServiceUnavailable, "plasma not configured")
		return
	}

	siteID := r.PathValue("site_id")
	if siteID == "" {
		writeError(w, http.StatusBadRequest, "site_id required")
		return
	}

	if _, ok := h.store.GetDomain(siteID); !ok {
		writeError(w, http.StatusNotFound, "site not found")
		return
	}

	plasmaNamespace := "nebula:" + siteID
	keys := h.plasmaStore.ListKeys(plasmaNamespace)

	hits := make([]hitEntry, 0, len(keys))
	for _, key := range keys {
		if !strings.HasPrefix(key, "hits:") {
			continue
		}
		path := nebula.DecodePlasmaPath(strings.TrimPrefix(key, "hits:"))
		v, ok := h.plasmaStore.GetValue(plasmaNamespace, key)
		if !ok {
			continue
		}
		count, ok := v.EffectiveCounter()
		if !ok {
			continue
		}
		hits = append(hits, hitEntry{Path: path, Count: count})
	}

	sort.Slice(hits, func(i, j int) bool {
		return hits[i].Count > hits[j].Count
	})

	writeJSON(w, http.StatusOK, hitStatsResponse{Hits: hits})
}

type nebulaConfigUpdateRequest struct {
	Enabled            *bool            `json:"enabled,omitempty"`
	OverlayMode        bool             `json:"overlay_mode"`
	SpaFallbackPath    string           `json:"spa_fallback_path"`
	BypassPathPrefixes []string         `json:"bypass_path_prefixes"`
	ErrorPages         map[int32]string `json:"error_pages"`
}

func (h *Handler) handleListNebulaSites(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	domains := h.store.ListDomains()
	result := make([]nebulaStatusResponse, 0, len(domains))
	for _, dom := range domains {
		if !info.CanAccessDomain(dom.Domain) {
			continue
		}
		item := nebulaStatusResponse{SiteID: dom.Domain}
		if dom.Nebula != nil {
			item.Enabled = dom.Nebula.Enabled
			item.OverlayMode = dom.Nebula.OverlayMode
			item.SpaFallbackPath = dom.Nebula.SpaFallbackPath
			item.BypassPathPrefixes = nonNilStrings(dom.Nebula.BypassPathPrefixes)
			item.CurrentManifest = dom.Nebula.CurrentManifest
			item.ErrorPages = dom.Nebula.ErrorPages
		}
		if dep, ok := h.store.GetNebulaDeployment(dom.Domain); ok {
			summary := &deploymentSummary{
				ManifestHash: dep.ManifestHash,
				FileCount:    dep.FileCount,
				TotalBytes:   dep.TotalBytes,
				DeployedBy:   dep.DeployedBy,
			}
			if dep.DeployedAt != nil {
				summary.DeployedAt = dep.DeployedAt.AsTime().UTC().Format(time.RFC3339)
			}
			item.Deployment = summary
		}
		if ret, ok := h.store.GetNebulaSiteRetention(dom.Domain); ok {
			item.Retention = &retentionSummary{
				ActiveBytes:     ret.TotalActiveBytes,
				DeprecatedBytes: ret.TotalDeprecatedBytes,
			}
		}
		result = append(result, item)
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleDeleteNebulaDeployment(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	siteID := r.PathValue("site_id")
	dom, ok := h.store.GetDomain(siteID)
	if !ok {
		writeError(w, http.StatusNotFound, "site not found")
		return
	}

	updated := proto.Clone(dom).(*pb.DomainConfig)
	if updated.Nebula != nil {
		updated.Nebula.Enabled = false
		updated.Nebula.CurrentManifest = ""
	}
	if err := h.propose(pb.EntryType_CONFIG_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Propose an empty deployment to deprecate previously active blobs so GC can reclaim them.
	if _, hasDep := h.store.GetNebulaDeployment(siteID); hasDep {
		_ = h.propose(pb.EntryType_NEBULA_DEPLOY, &pb.NebulaDeployment{
			SiteId:       siteID,
			ManifestHash: "cleared-" + fmt.Sprintf("%d", time.Now().UnixNano()),
			DeployedAt:   timestamppb.Now(),
			Files:        []*pb.NebulaFile{},
		})
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "cleared", "site_id": siteID})
}

func (h *Handler) handleGetNebulaRetention(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("site_id")
	if _, ok := h.store.GetDomain(siteID); !ok {
		writeError(w, http.StatusNotFound, "site not found")
		return
	}
	ret, ok := h.store.GetNebulaSiteRetention(siteID)
	if !ok || ret == nil {
		writeJSON(w, http.StatusOK, nebulaRetentionResponse{
			SiteID:  siteID,
			Entries: []retentionEntryItem{},
		})
		return
	}

	entries := make([]retentionEntryItem, 0, len(ret.Entries))
	for _, e := range ret.Entries {
		item := retentionEntryItem{
			ContentHash: e.ContentHash,
			Size:        e.Size,
			State:       e.State.String(),
		}
		if e.FirstSeenAt != nil {
			item.FirstSeenAt = e.FirstSeenAt.AsTime().UTC().Format(time.RFC3339)
		}
		if e.DeprecatedAt != nil {
			item.DeprecatedAt = e.DeprecatedAt.AsTime().UTC().Format(time.RFC3339)
		}
		entries = append(entries, item)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].ContentHash < entries[j].ContentHash
	})

	writeJSON(w, http.StatusOK, nebulaRetentionResponse{
		SiteID:               siteID,
		TotalActiveBytes:     ret.TotalActiveBytes,
		TotalDeprecatedBytes: ret.TotalDeprecatedBytes,
		Entries:              entries,
	})
}

func (h *Handler) handleTriggerNebulaRetentionGC(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	siteID := r.PathValue("site_id")
	if _, ok := h.store.GetDomain(siteID); !ok {
		writeError(w, http.StatusNotFound, "site not found")
		return
	}
	ret, ok := h.store.GetNebulaSiteRetention(siteID)
	if !ok || ret == nil {
		writeJSON(w, http.StatusOK, map[string]any{"status": "noop", "expired_count": 0})
		return
	}

	expired := make(map[string]*pb.NebulaRetentionEntry)
	for hash, e := range ret.Entries {
		if e.State == pb.RetentionState_DEPRECATED || e.State == pb.RetentionState_EXPIRED {
			expired[hash] = &pb.NebulaRetentionEntry{
				ContentHash: hash,
				Size:        e.Size,
				State:       pb.RetentionState_EXPIRED,
			}
		}
	}
	if len(expired) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"status": "noop", "expired_count": 0})
		return
	}

	if err := h.propose(pb.EntryType_NEBULA_RETENTION_GC, &pb.NebulaSiteRetention{
		SiteId:  siteID,
		Entries: expired,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"status": "gc_triggered", "expired_count": len(expired)})
}

func (h *Handler) handleUpdateNebulaConfig(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	siteID := r.PathValue("site_id")
	if siteID == "" {
		writeError(w, http.StatusBadRequest, "site_id required")
		return
	}

	dom, ok := h.store.GetDomain(siteID)
	if !ok {
		writeError(w, http.StatusNotFound, "site not found")
		return
	}

	var req nebulaConfigUpdateRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	updated := proto.Clone(dom).(*pb.DomainConfig)
	if updated.Nebula == nil {
		updated.Nebula = &pb.NebulaConfig{}
	}
	if req.Enabled != nil {
		updated.Nebula.Enabled = *req.Enabled
	}
	updated.Nebula.OverlayMode = req.OverlayMode
	updated.Nebula.SpaFallbackPath = req.SpaFallbackPath
	updated.Nebula.BypassPathPrefixes = req.BypassPathPrefixes
	updated.Nebula.ErrorPages = req.ErrorPages

	if err := h.propose(pb.EntryType_CONFIG_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (h *Handler) handleNebulaPurge(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	siteID := r.PathValue("site_id")
	if siteID == "" {
		writeError(w, http.StatusBadRequest, "site_id required")
		return
	}

	dom, ok := h.store.GetDomain(siteID)
	if !ok {
		writeError(w, http.StatusNotFound, "site not found")
		return
	}

	manifestHash := dom.GetNebula().GetCurrentManifest()
	if manifestHash == "" {
		dep, hasDep := h.store.GetNebulaDeployment(siteID)
		if !hasDep {
			writeError(w, http.StatusConflict, "no active deployment to purge")
			return
		}
		manifestHash = dep.ManifestHash
	}

	payload := &pb.NebulaDeployment{
		SiteId:       siteID,
		ManifestHash: manifestHash,
	}
	if err := h.propose(pb.EntryType_NEBULA_PROMOTE, payload); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "purged", "manifest_hash": manifestHash})
}

// requireDeployScope checks that the authenticated user has SCOPE_DEPLOY_SITES
// and that the API key's AllowedSites includes this site (or is empty, meaning all).
func (h *Handler) requireDeployScope(r *http.Request, siteID string) error {
	info, _ := GetAuthInfoFromRequest(r)

	if info.KeyID == "" {
		if info.Role == pb.UserRole_ADMIN || info.CanAccessDomain(siteID) {
			return nil
		}
		return fmt.Errorf("access denied for site %q", siteID)
	}

	apiKey, ok := h.store.GetAPIKey(info.KeyID)
	if !ok {
		return fmt.Errorf("api key not found")
	}

	hasScope := false
	isManagerOrAdmin := false
	for _, s := range apiKey.Scopes {
		if s == pb.APIKeyScope_SCOPE_MANAGE || s == pb.APIKeyScope_SCOPE_ADMIN {
			if info.Role == pb.UserRole_ADMIN {
				hasScope = true
				isManagerOrAdmin = true
				break
			}
		}
		if s == pb.APIKeyScope_SCOPE_DEPLOY_SITES {
			hasScope = true
		}
	}
	if !hasScope {
		return fmt.Errorf("api key missing SCOPE_DEPLOY_SITES scope")
	}

	if info.Role != pb.UserRole_ADMIN && !info.CanAccessDomain(siteID) {
		return fmt.Errorf("access denied for site %q", siteID)
	}

	if !isManagerOrAdmin && len(apiKey.AllowedSites) > 0 {
		allowed := false
		for _, s := range apiKey.AllowedSites {
			if (s == "*" && info.Role == pb.UserRole_ADMIN) || s == siteID {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("api key not authorized for site %q", siteID)
		}
	}

	return nil
}

var (
	errPathTraversal   = errors.New("path traversal")
	errTooManyFiles    = errors.New("too many files")
	errFileTooLarge    = errors.New("file too large")
	errTarballTooLarge = errors.New("tarball too large")
)

type ingestedFile struct {
	RequestPath     string
	ContentHash     string
	Size            int64
	ContentType     string
	ContentEncoding string
}

func (h *Handler) ingestTarball(body io.Reader) ([]ingestedFile, int64, int64, error) {
	lr := io.LimitReader(body, MaxTarballSize)
	tr := tar.NewReader(lr)

	var files []ingestedFile
	var totalBytes int64
	var dedupBytes int64

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, 0, 0, fmt.Errorf("reading tar header: %w", err)
		}

		if hdr.Typeflag != tar.TypeReg {
			continue
		}

		if len(files) >= maxTarFiles {
			return nil, 0, 0, errTooManyFiles
		}

		if hdr.Size > maxTarFileSize {
			return nil, 0, 0, fmt.Errorf("%w: %s is %d bytes", errFileTooLarge, hdr.Name, hdr.Size)
		}

		reqPath := cleanTarPath(hdr.Name)
		if reqPath == "" || strings.Contains(reqPath, "..") {
			return nil, 0, 0, fmt.Errorf("%w: %q", errPathTraversal, hdr.Name)
		}

		hasher := sha256.New()
		tmp, err := os.CreateTemp("", "flaron-nebula-*")
		if err != nil {
			return nil, 0, 0, fmt.Errorf("creating temp file for %q: %w", hdr.Name, err)
		}
		n, err := io.Copy(io.MultiWriter(hasher, tmp), tr)
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			return nil, 0, 0, fmt.Errorf("reading tar entry %q: %w", hdr.Name, err)
		}
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			return nil, 0, 0, fmt.Errorf("seeking temp file for %q: %w", hdr.Name, err)
		}

		contentHash := hex.EncodeToString(hasher.Sum(nil))
		totalBytes += n
		if totalBytes > MaxTarballSize {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			return nil, 0, 0, errTarballTooLarge
		}

		putErr := h.nebulaStore.Put(contentHash, tmp, n)
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		if putErr != nil {
			if errors.Is(putErr, nebulastore.ErrAlreadyExists) {
				dedupBytes += n
			} else {
				return nil, 0, 0, fmt.Errorf("storing blob %s: %w", contentHash, putErr)
			}
		}

		ct := mime.TypeByExtension(filepath.Ext(reqPath))
		if ct == "" {
			ct = "application/octet-stream"
		}

		files = append(files, ingestedFile{
			RequestPath: reqPath,
			ContentHash: contentHash,
			Size:        n,
			ContentType: ct,
		})
	}

	if len(files) == 0 {
		return nil, 0, 0, fmt.Errorf("tarball contains no files")
	}

	return files, totalBytes, dedupBytes, nil
}

func cleanTarPath(name string) string {
	name = filepath.ToSlash(name)
	name = strings.TrimPrefix(name, "./")
	name = strings.TrimPrefix(name, "/")

	if name == "" || name == "." {
		return ""
	}

	parts := strings.Split(name, "/")
	for _, p := range parts {
		if p == ".." || p == "." {
			return ""
		}
	}

	if !strings.HasPrefix(name, "/") {
		name = "/" + name
	}

	return name
}
