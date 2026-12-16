package nebula

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	nebulastore "github.com/flaron-cdn/flaron/internal/nebula/store"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// ConfigUpdate describes a partial or full update to a domain's NebulaConfig.
// Pointer fields allow callers to toggle Enabled or OverlayMode without
// accidentally wiping unspecified fields.
type ConfigUpdate struct {
	Enabled               *bool
	OverlayMode           *bool
	SpaFallbackPath       *string
	BypassPathPrefixes    []string
	BypassPathPrefixesSet bool
	ErrorPages            map[int32]string
	ErrorPagesSet         bool
}

// ApplyConfigUpdate returns a cloned DomainConfig with upd applied to Nebula.
// Cleanly preserves existing fields that are not specified in upd, and ensures
// BypassPathPrefixes round-trip accurately without silent wipes.
func ApplyConfigUpdate(dom *pb.DomainConfig, upd ConfigUpdate) *pb.DomainConfig {
	updated := proto.Clone(dom).(*pb.DomainConfig)
	if updated.Nebula == nil {
		updated.Nebula = &pb.NebulaConfig{}
	}
	if upd.Enabled != nil {
		updated.Nebula.Enabled = *upd.Enabled
	}
	if upd.OverlayMode != nil {
		updated.Nebula.OverlayMode = *upd.OverlayMode
	}
	if upd.SpaFallbackPath != nil {
		updated.Nebula.SpaFallbackPath = strings.TrimSpace(*upd.SpaFallbackPath)
	}
	if upd.BypassPathPrefixesSet {
		updated.Nebula.BypassPathPrefixes = normalizeBypassPrefixes(upd.BypassPathPrefixes)
	}
	if upd.ErrorPagesSet {
		if len(upd.ErrorPages) == 0 {
			updated.Nebula.ErrorPages = nil
		} else {
			ep := make(map[int32]string, len(upd.ErrorPages))
			for code, hash := range upd.ErrorPages {
				if hash != "" {
					ep[code] = hash
				}
			}
			updated.Nebula.ErrorPages = ep
		}
	}
	return updated
}

func normalizeBypassPrefixes(prefixes []string) []string {
	if len(prefixes) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(prefixes))
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

// DisableDeployment disables Nebula serving on siteID (setting Enabled=false
// and clearing CurrentManifest) without deprecating the deployment's blobs.
func DisableDeployment(
	ctx context.Context,
	cfgStore *config.Store,
	proposer RaftProposer,
	siteID string,
	timeout time.Duration,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if cfgStore == nil || proposer == nil {
		return errors.New("nebula: store and proposer are required")
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dom, ok := cfgStore.GetDomain(siteID)
	if !ok {
		return fmt.Errorf("nebula: site %q not found", siteID)
	}
	updated := proto.Clone(dom).(*pb.DomainConfig)
	if updated.Nebula == nil {
		updated.Nebula = &pb.NebulaConfig{}
	}
	updated.Nebula.Enabled = false
	updated.Nebula.CurrentManifest = ""

	payload, err := proto.Marshal(updated)
	if err != nil {
		return fmt.Errorf("nebula: marshal domain config: %w", err)
	}
	return proposer.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_CONFIG_UPDATE,
		Payload: payload,
	}, timeout)
}

// DeleteDeployment disables Nebula on siteID and proposes an empty
// NEBULA_DEPLOY manifest so every previously active blob for siteID transitions
// to DEPRECATED in the Raft retention table (ready for NEBULA_RETENTION_GC).
// Preserves full Raft wire compatibility without requiring a new EntryType.
func DeleteDeployment(
	ctx context.Context,
	cfgStore *config.Store,
	proposer RaftProposer,
	siteID, actor, edgeNodeID string,
	timeout time.Duration,
) error {
	if err := DisableDeployment(ctx, cfgStore, proposer, siteID, timeout); err != nil {
		return err
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	if _, hasDep := cfgStore.GetNebulaDeployment(siteID); !hasDep {
		return nil
	}

	emptyDeploy := &pb.NebulaDeployment{
		ManifestHash:     nebulastore.ComputeManifestHash(nil),
		SiteId:           siteID,
		Files:            nil,
		TotalBytes:       0,
		FileCount:        0,
		DeployedBy:       actor,
		DeployedAt:       timestamppb.Now(),
		UploadedFromEdge: edgeNodeID,
	}
	payload, err := proto.Marshal(emptyDeploy)
	if err != nil {
		return fmt.Errorf("nebula: marshal empty deployment: %w", err)
	}
	return proposer.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_NEBULA_DEPLOY,
		Payload: payload,
	}, timeout)
}

// RetentionEntryView is the API/UI-friendly representation of a single
// content-addressed blob in a site's retention table.
type RetentionEntryView struct {
	ContentHash  string     `json:"content_hash"`
	Size         int64      `json:"size"`
	State        string     `json:"state"`
	FirstSeenAt  *time.Time `json:"first_seen_at,omitempty"`
	DeprecatedAt *time.Time `json:"deprecated_at,omitempty"`
	Protected    bool       `json:"protected"`
}

// SiteRetentionView summarizes all retention entries for a single Nebula site.
type SiteRetentionView struct {
	SiteID               string               `json:"site_id"`
	TotalActiveBytes     int64                `json:"total_active_bytes"`
	TotalDeprecatedBytes int64                `json:"total_deprecated_bytes"`
	Entries              []RetentionEntryView `json:"entries"`
}

// ListRetention returns a sorted, read-only view of all retention entries for
// siteID, annotating whether each deprecated entry is still protected by
// another site's ACTIVE reference or any live manifest.
func ListRetention(cfgStore *config.Store, siteID string) *SiteRetentionView {
	view := &SiteRetentionView{
		SiteID:  siteID,
		Entries: []RetentionEntryView{},
	}
	if cfgStore == nil {
		return view
	}
	sr, ok := cfgStore.GetNebulaSiteRetention(siteID)
	if !ok || sr == nil {
		return view
	}

	view.TotalActiveBytes = sr.TotalActiveBytes
	view.TotalDeprecatedBytes = sr.TotalDeprecatedBytes

	activeHashes := cfgStore.HashesInUse()
	manifestHashes := collectManifestHashes(cfgStore)

	entries := make([]RetentionEntryView, 0, len(sr.Entries))
	for _, e := range sr.Entries {
		stateStr := retentionStateString(e.State)
		_, isActiveElsewhere := activeHashes[e.ContentHash]
		_, inManifest := manifestHashes[e.ContentHash]
		item := RetentionEntryView{
			ContentHash: e.ContentHash,
			Size:        e.Size,
			State:       stateStr,
			Protected:   isActiveElsewhere || inManifest,
		}
		if e.FirstSeenAt != nil {
			t := e.FirstSeenAt.AsTime()
			item.FirstSeenAt = &t
		}
		if e.DeprecatedAt != nil {
			t := e.DeprecatedAt.AsTime()
			item.DeprecatedAt = &t
		}
		entries = append(entries, item)
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].State != entries[j].State {
			return retentionStateRank(entries[i].State) < retentionStateRank(entries[j].State)
		}
		return entries[i].ContentHash < entries[j].ContentHash
	})
	view.Entries = entries
	return view
}

func retentionStateString(s pb.RetentionState) string {
	switch s {
	case pb.RetentionState_ACTIVE:
		return "active"
	case pb.RetentionState_DEPRECATED:
		return "deprecated"
	case pb.RetentionState_EXPIRED:
		return "expired"
	default:
		return "unspecified"
	}
}

func retentionStateRank(s string) int {
	switch s {
	case "active":
		return 0
	case "deprecated":
		return 1
	case "expired":
		return 2
	default:
		return 3
	}
}

func collectManifestHashes(cfgStore *config.Store) map[string]struct{} {
	out := make(map[string]struct{})
	for _, d := range cfgStore.ListNebulaDeployments() {
		for _, f := range d.Files {
			out[f.ContentHash] = struct{}{}
		}
	}
	return out
}
