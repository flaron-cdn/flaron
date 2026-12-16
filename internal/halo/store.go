package halo

import (
	"sync/atomic"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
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

// Get returns the HaloConfig for a domain. Zero-lock read.
func (s *Store) Get(domain string) (*pb.HaloConfig, bool) {
	m := s.configs.Load()
	cfg, ok := (*m)[domain]
	return cfg, ok
}

// Sync updates or removes a domain's HaloConfig. Called from FSM change callback.
// A nil halo removes the domain entry.
func (s *Store) Sync(domain string, halo *pb.HaloConfig) {
	for {
		old := s.configs.Load()
		var newMap map[string]*pb.HaloConfig
		if halo == nil {
			if _, ok := (*old)[domain]; !ok {
				return
			}
			newMap = make(map[string]*pb.HaloConfig, len(*old))
			for k, v := range *old {
				if k != domain {
					newMap[k] = v
				}
			}
		} else {
			newMap = make(map[string]*pb.HaloConfig, len(*old)+1)
			for k, v := range *old {
				newMap[k] = v
			}
			newMap[domain] = halo
		}
		if s.configs.CompareAndSwap(old, &newMap) {
			return
		}
	}
}
