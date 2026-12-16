package plasma

import (
	"fmt"
	"regexp"
)

const (
	MaxKeyLength     = 256
	MaxValueSize     = 64 * 1024       // 64KB
	MaxNamespaceSize = 2 * 1024 * 1024 // 2MB
	MaxKeysPerNode   = 100_000
)

var keyAllowlist = regexp.MustCompile(`^[a-zA-Z0-9:._\-]{1,256}$`)

// SiteRegistry checks whether a site hostname is known to the local node.
type SiteRegistry interface {
	IsSiteKnown(siteID string) bool
}

// Delta is a single key mutation for gossip broadcast/receive.
type Delta struct {
	SiteID string
	Key    string
	Value  *Value
}

// ValidateDelta checks a gossip delta before merge. Returns an error describing
// the validation failure, or nil if the delta is safe to merge.
func ValidateDelta(d *Delta, registry SiteRegistry, nsSize int64) error {
	if d.SiteID == "" {
		return fmt.Errorf("plasma: empty site ID")
	}

	if registry != nil && !registry.IsSiteKnown(d.SiteID) {
		return fmt.Errorf("plasma: unknown site ID %q", d.SiteID)
	}

	if !keyAllowlist.MatchString(d.Key) {
		return fmt.Errorf("plasma: invalid key %q", d.Key)
	}

	// Value is nil for pure tombstones arriving from remote nodes.
	var valueLen int
	if d.Value != nil {
		valueLen = len(d.Value.Base)
	}
	if valueLen > MaxValueSize {
		return fmt.Errorf("plasma: value size %d exceeds %d limit", valueLen, MaxValueSize)
	}

	// Estimate size increase from merging this delta.
	estimatedIncrease := int64(len(d.Key)) + int64(valueLen) + perEntryOverheadBytes
	if nsSize+estimatedIncrease > MaxNamespaceSize {
		return fmt.Errorf("plasma: namespace would exceed %d byte cap", MaxNamespaceSize)
	}

	return nil
}

// ValidateKey checks a key against the allowlist.
func ValidateKey(key string) error {
	if !keyAllowlist.MatchString(key) {
		return fmt.Errorf("plasma: invalid key %q: must match [a-zA-Z0-9:._-]{1,256}", key)
	}
	return nil
}
