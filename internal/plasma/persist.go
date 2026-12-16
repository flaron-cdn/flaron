package plasma

import (
	"encoding/json"
	"fmt"

	bolt "go.etcd.io/bbolt"
)

var (
	plasmaBucket = []byte("plasma_state")
	hlcBucket    = []byte("plasma_hlc")
	hlcKey       = []byte("hlc_state")
)

// persistedHLC is the on-disk format for HLC state.
type persistedHLC struct {
	PT int64 `json:"pt"`
	LC int64 `json:"lc"`
}

// FlushToDB persists all Plasma state + HLC to bbolt.
// Called on graceful shutdown.
func (s *Store) FlushToDB(db *bolt.DB) error {
	snap := s.Snapshot()
	pt, lc := s.hlc.State()

	return db.Update(func(tx *bolt.Tx) error {
		if err := tx.DeleteBucket(plasmaBucket); err != nil && err != bolt.ErrBucketNotFound {
			return fmt.Errorf("plasma: delete old state bucket: %w", err)
		}
		b, err := tx.CreateBucket(plasmaBucket)
		if err != nil {
			return fmt.Errorf("plasma: create state bucket: %w", err)
		}

		for siteID, entries := range snap {
			sb, err := b.CreateBucket([]byte(siteID))
			if err != nil {
				return fmt.Errorf("plasma: create namespace bucket %q: %w", siteID, err)
			}
			for key, val := range entries {
				data, err := json.Marshal(val)
				if err != nil {
					return fmt.Errorf("plasma: marshal value %q/%q: %w", siteID, key, err)
				}
				if err := sb.Put([]byte(key), data); err != nil {
					return fmt.Errorf("plasma: put %q/%q: %w", siteID, key, err)
				}
			}
		}

		hb, err := tx.CreateBucketIfNotExists(hlcBucket)
		if err != nil {
			return fmt.Errorf("plasma: create hlc bucket: %w", err)
		}
		hlcData, err := json.Marshal(persistedHLC{PT: pt, LC: lc})
		if err != nil {
			return fmt.Errorf("plasma: marshal hlc: %w", err)
		}
		return hb.Put(hlcKey, hlcData)
	})
}

// LoadFromDB restores Plasma state + HLC from bbolt.
// Called on startup before gossip join.
func (s *Store) LoadFromDB(db *bolt.DB) error {
	return db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(plasmaBucket)
		if b != nil {
			if err := b.ForEach(func(siteIDBytes, _ []byte) error {
				siteID := string(siteIDBytes)
				sb := b.Bucket(siteIDBytes)
				if sb == nil {
					return nil
				}
				return sb.ForEach(func(keyBytes, valBytes []byte) error {
					var v Value
					if err := json.Unmarshal(valBytes, &v); err != nil {
						return fmt.Errorf("plasma: unmarshal %q/%q: %w", siteID, string(keyBytes), err)
					}
					ns := s.getOrCreateNS(siteID)
					ns.mu.Lock()
					ns.entries[string(keyBytes)] = &v
					s.totalKeys.Add(1)
					ns.mu.Unlock()
					return nil
				})
			}); err != nil {
				return err
			}
		}

		hb := tx.Bucket(hlcBucket)
		if hb != nil {
			data := hb.Get(hlcKey)
			if data != nil {
				var h persistedHLC
				if err := json.Unmarshal(data, &h); err != nil {
					return fmt.Errorf("plasma: unmarshal hlc: %w", err)
				}
				s.hlc.Restore(h.PT, h.LC)
			}
		}

		return nil
	})
}
