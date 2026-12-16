package cluster

import (
	"encoding/json"
	"log/slog"
	"sync"

	"github.com/hashicorp/memberlist"
)

// Tag bytes prepended to gossip broadcast messages for demultiplexing.
// Legacy Plasma messages are untagged JSON objects (first byte '{').
const (
	TagPlasma byte = 0x01
	TagNebula byte = 0x02
)

// maxNebulaQueueLen caps the pending Nebula hint broadcast queue.
const maxNebulaQueueLen = 256

// NebulaHintHandler receives NebulaBundleReady gossip hints.
type NebulaHintHandler interface {
	HandleBundleReady(siteID, bundleHash, leaderNodeID string)
}

// nebulaBundleReady is the wire format for a Nebula deploy hint.
type nebulaBundleReady struct {
	SiteID       string `json:"s"`
	BundleHash   string `json:"b"`
	LeaderNodeID string `json:"l"`
}

// DemuxDelegate wraps an inner memberlist.Delegate (typically Plasma's)
// and demultiplexes gossip messages by tag prefix. Nebula hints are
// routed to a NebulaHintHandler; all other traffic flows to the inner
// delegate unchanged.
//
// Backward compatibility: untagged messages starting with '{' are
// treated as legacy Plasma deltas and forwarded to the inner delegate
// as-is. Old nodes that receive tagged messages will fail JSON
// unmarshal and drop them, but push/pull anti-entropy (LocalState /
// MergeRemoteState) is unaffected since it bypasses tagging.
type DemuxDelegate struct {
	inner  memberlist.Delegate
	nebula NebulaHintHandler
	logger *slog.Logger

	mu          sync.Mutex
	nebulaQueue [][]byte
}

var _ memberlist.Delegate = (*DemuxDelegate)(nil)

// NewDemuxDelegate creates a demultiplexing delegate.
// inner must not be nil. nebula may be nil (hints are logged and dropped).
func NewDemuxDelegate(inner memberlist.Delegate, nebula NebulaHintHandler, logger *slog.Logger) *DemuxDelegate {
	if logger == nil {
		logger = slog.Default()
	}
	return &DemuxDelegate{
		inner:  inner,
		nebula: nebula,
		logger: logger,
	}
}

// NotifyMsg routes an incoming gossip message by its tag byte.
func (d *DemuxDelegate) NotifyMsg(buf []byte) {
	if len(buf) == 0 {
		return
	}

	switch buf[0] {
	case TagPlasma:
		d.inner.NotifyMsg(buf[1:])

	case TagNebula:
		d.handleNebulaMsg(buf[1:])

	case '{':
		d.inner.NotifyMsg(buf)

	default:
		d.logger.Warn("cluster: unknown gossip tag", "tag", buf[0])
	}
}

// handleNebulaMsg decodes and dispatches a Nebula hint message.
func (d *DemuxDelegate) handleNebulaMsg(data []byte) {
	var hint nebulaBundleReady
	if err := json.Unmarshal(data, &hint); err != nil {
		d.logger.Warn("cluster: failed to decode nebula hint", "error", err)
		return
	}
	if d.nebula == nil {
		d.logger.Debug("cluster: nebula hint received but no handler",
			"site", hint.SiteID, "bundle", hint.BundleHash)
		return
	}
	d.nebula.HandleBundleReady(hint.SiteID, hint.BundleHash, hint.LeaderNodeID)
}

// GetBroadcasts returns pending messages from both Plasma (inner) and
// Nebula queues, tagged appropriately. Plasma messages are fetched
// first; remaining budget is filled with Nebula hints.
func (d *DemuxDelegate) GetBroadcasts(overhead, limit int) [][]byte {
	taggedOverhead := overhead + 1
	innerMsgs := d.inner.GetBroadcasts(taggedOverhead, limit)

	var out [][]byte
	used := 0

	for _, msg := range innerMsgs {
		tagged := make([]byte, 1+len(msg))
		tagged[0] = TagPlasma
		copy(tagged[1:], msg)
		cost := len(tagged) + overhead
		if used+cost > limit {
			continue
		}
		out = append(out, tagged)
		used += cost
	}

	d.mu.Lock()
	remaining := d.nebulaQueue
	d.nebulaQueue = nil
	d.mu.Unlock()

	for _, msg := range remaining {
		tagged := make([]byte, 1+len(msg))
		tagged[0] = TagNebula
		copy(tagged[1:], msg)
		cost := len(tagged) + overhead
		if used+cost > limit {
			d.mu.Lock()
			d.nebulaQueue = append(d.nebulaQueue, msg)
			d.mu.Unlock()
			continue
		}
		out = append(out, tagged)
		used += cost
	}

	return out
}

// QueueNebulaHint enqueues a NebulaBundleReady broadcast for the next
// gossip round.
func (d *DemuxDelegate) QueueNebulaHint(siteID, bundleHash, leaderNodeID string) {
	hint := nebulaBundleReady{
		SiteID:       siteID,
		BundleHash:   bundleHash,
		LeaderNodeID: leaderNodeID,
	}
	data, err := json.Marshal(hint)
	if err != nil {
		d.logger.Error("cluster: failed to encode nebula hint", "error", err)
		return
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.nebulaQueue) >= maxNebulaQueueLen {
		d.nebulaQueue = d.nebulaQueue[1:]
	}
	d.nebulaQueue = append(d.nebulaQueue, data)
}

// PendingNebulaHints returns the number of queued Nebula hints.
func (d *DemuxDelegate) PendingNebulaHints() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.nebulaQueue)
}

// NodeMeta forwards to the inner delegate.
func (d *DemuxDelegate) NodeMeta(limit int) []byte {
	return d.inner.NodeMeta(limit)
}

// LocalState forwards to the inner delegate. Push/pull anti-entropy
// bypasses the tag system entirely.
func (d *DemuxDelegate) LocalState(join bool) []byte {
	return d.inner.LocalState(join)
}

// MergeRemoteState forwards to the inner delegate.
func (d *DemuxDelegate) MergeRemoteState(buf []byte, join bool) {
	d.inner.MergeRemoteState(buf, join)
}
