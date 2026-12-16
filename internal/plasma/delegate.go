package plasma

import (
	"encoding/json"
	"log/slog"
	"sync"

	"github.com/hashicorp/memberlist"
)

// maxBroadcastQueueLen caps the in-memory pending broadcast queue. Writes
// beyond this point drop the oldest pending message to avoid unbounded
// memory growth if the gossip transport stalls.
const maxBroadcastQueueLen = 4096

// wireFullSync is the full state sync message for push/pull anti-entropy.
type wireFullSync struct {
	Namespaces map[string]map[string]*Value `json:"ns"`
}

// wireDelta is a single key mutation broadcast via gossip.
type wireDelta struct {
	SiteID string `json:"s"`
	Key    string `json:"k"`
	Value  *Value `json:"v"`
}

var _ memberlist.Delegate = (*Delegate)(nil)

// Delegate implements gossip protocol callbacks and acts as the Store's
// Broadcaster. Wire it to memberlist.Delegate (NodeMeta, NotifyMsg,
// GetBroadcasts, LocalState, MergeRemoteState).
type Delegate struct {
	store  *Store
	nodeID string
	logger *slog.Logger

	mu    sync.Mutex
	queue [][]byte
}

// NewDelegate creates a gossip delegate backed by the given store.
func NewDelegate(store *Store, nodeID string, logger *slog.Logger) *Delegate {
	if logger == nil {
		logger = slog.Default()
	}
	return &Delegate{
		store:  store,
		nodeID: nodeID,
		logger: logger,
	}
}

// NodeMeta returns empty metadata — Plasma doesn't use node meta.
func (d *Delegate) NodeMeta(limit int) []byte {
	return nil
}

// NotifyMsg handles incoming gossip delta messages.
func (d *Delegate) NotifyMsg(buf []byte) {
	var wd wireDelta
	if err := json.Unmarshal(buf, &wd); err != nil {
		d.logger.Warn("plasma: failed to decode gossip delta", "err", err)
		return
	}

	delta := &Delta{
		SiteID: wd.SiteID,
		Key:    wd.Key,
		Value:  wd.Value,
	}

	if err := d.store.MergeDelta(delta); err != nil {
		d.logger.Warn("plasma: rejected gossip delta", "site", wd.SiteID, "key", wd.Key, "err", err)
	}
}

// QueueBroadcast enqueues a pre-encoded delta message for transmission on
// the next gossip round. Implements the Store's Broadcaster interface.
func (d *Delegate) QueueBroadcast(msg []byte) {
	if len(msg) == 0 {
		return
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	// Drop the oldest message when the queue is saturated. This bounds
	// memory use if the gossip transport is stalled; newer writes are more
	// valuable than an unbounded backlog of stale ones.
	if len(d.queue) >= maxBroadcastQueueLen {
		d.queue = d.queue[1:]
	}
	d.queue = append(d.queue, msg)
}

// GetBroadcasts drains pending delta messages that fit within the transport
// budget (`limit - overhead per message`). Returned messages are removed
// from the queue. Matches the memberlist.Delegate contract.
func (d *Delegate) GetBroadcasts(overhead, limit int) [][]byte {
	d.mu.Lock()
	defer d.mu.Unlock()

	if len(d.queue) == 0 || limit <= overhead {
		return nil
	}

	var out [][]byte
	used := 0
	remaining := d.queue[:0]
	for _, msg := range d.queue {
		cost := len(msg) + overhead
		if used+cost > limit {
			remaining = append(remaining, msg)
			continue
		}
		out = append(out, msg)
		used += cost
	}
	d.queue = remaining
	return out
}

// PendingBroadcasts returns the number of messages waiting for transport.
// Intended for metrics and tests.
func (d *Delegate) PendingBroadcasts() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.queue)
}

// LocalState returns the full store state for push/pull sync.
func (d *Delegate) LocalState(join bool) []byte {
	snap := d.store.Snapshot()
	fs := wireFullSync{Namespaces: snap}
	data, err := json.Marshal(fs)
	if err != nil {
		d.logger.Warn("plasma: failed to encode full sync", "err", err)
		return nil
	}
	return data
}

// MergeRemoteState merges a remote node's full state into the local store.
func (d *Delegate) MergeRemoteState(buf []byte, join bool) {
	var fs wireFullSync
	if err := json.Unmarshal(buf, &fs); err != nil {
		d.logger.Warn("plasma: failed to decode full sync", "err", err)
		return
	}

	d.store.MergeFullState(fs.Namespaces)
}

// EncodeDelta encodes a Delta for gossip transmission.
func EncodeDelta(d *Delta) ([]byte, error) {
	wd := wireDelta{
		SiteID: d.SiteID,
		Key:    d.Key,
		Value:  d.Value,
	}
	return json.Marshal(wd)
}

// DecodeDelta decodes a gossip message into a Delta.
func DecodeDelta(data []byte) (*Delta, error) {
	var wd wireDelta
	if err := json.Unmarshal(data, &wd); err != nil {
		return nil, err
	}
	return &Delta{
		SiteID: wd.SiteID,
		Key:    wd.Key,
		Value:  wd.Value,
	}, nil
}
