package halo

import (
	"strings"
	"sync/atomic"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
)

// Store holds per-domain Halo configs using atomic.Pointer for
// zero-lock reads on the hot path. Writes happen via FSM change callback.
type Store struct {
	configs atomic.Pointer[map[string]*pb.HaloConfig]
}

func NewStore() *Store {
	s := &Store{}
	empty := make(map[string]*pb.HaloConfig)
	s.configs.Store(&empty)
	return s
}

// Get returns the HaloConfig for a domain (normalizing host case/port/trailing
// dot and falling back to single-label *.parent wildcards). Zero-lock read.
func (s *Store) Get(domain string) (*pb.HaloConfig, bool) {
	norm := myhttp.NormalizeHost(domain)
	if norm == "" {
		return nil, false
	}
	m := s.configs.Load()
	if cfg, ok := (*m)[norm]; ok {
		return cfg, true
	}
	if parts := strings.SplitN(norm, ".", 2); len(parts) == 2 && parts[0] != "*" {
		if cfg, ok := (*m)["*."+parts[1]]; ok {
			return cfg, true
		}
	}
	return nil, false
}

// Sync updates or removes a domain's HaloConfig. Called from FSM change callback.
// A nil halo removes the domain entry.
func (s *Store) Sync(domain string, halo *pb.HaloConfig) {
	norm := myhttp.NormalizeHost(domain)
	if norm == "" {
		return
	}
	for {
		old := s.configs.Load()
		var newMap map[string]*pb.HaloConfig
		if halo == nil {
			if _, ok := (*old)[norm]; !ok {
				return
			}
			newMap = make(map[string]*pb.HaloConfig, len(*old))
			for k, v := range *old {
				if k != norm {
					newMap[k] = v
				}
			}
		} else {
			newMap = make(map[string]*pb.HaloConfig, len(*old)+1)
			for k, v := range *old {
				newMap[k] = v
			}
			newMap[norm] = halo
		}
		if s.configs.CompareAndSwap(old, &newMap) {
			return
		}
	}
}
