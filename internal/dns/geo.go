package dns

import (
	"net"
	"sync"

	"github.com/oschwald/geoip2-golang"
)

// GeoLookup resolves an IP to geographic location data.
type GeoLookup interface {
	Lookup(ip net.IP) *GeoResult
}

// GeoResult holds geographic location data for an IP.
type GeoResult struct {
	CountryCode   string
	CityName      string
	Continent     string
	ContinentCode string
	Latitude      float64
	Longitude     float64
}

// GeoReader wraps a MaxMind GeoIP2 database with RWMutex-synchronized hot reload
// so Reload/Close never munmap pages while concurrent Lookup calls are active.
type GeoReader struct {
	mu sync.RWMutex
	db *geoip2.Reader
}

func NewGeoReader(path string) (*GeoReader, error) {
	db, err := geoip2.Open(path)
	if err != nil {
		return nil, err
	}
	return &GeoReader{db: db}, nil
}

func (r *GeoReader) Lookup(ip net.IP) *GeoResult {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	if r.db == nil {
		return nil
	}
	record, err := r.db.City(ip)
	if err != nil {
		return nil
	}
	return &GeoResult{
		CountryCode:   record.Country.IsoCode,
		CityName:      record.City.Names["en"],
		Continent:     record.Continent.Code,
		ContinentCode: record.Continent.Code,
		Latitude:      record.Location.Latitude,
		Longitude:     record.Location.Longitude,
	}
}

// Reload swaps the GeoIP database safely after draining concurrent readers.
func (r *GeoReader) Reload(path string) error {
	db, err := geoip2.Open(path)
	if err != nil {
		return err
	}
	r.mu.Lock()
	old := r.db
	r.db = db
	r.mu.Unlock()

	if old != nil {
		_ = old.Close()
	}
	return nil
}

func (r *GeoReader) Close() {
	r.mu.Lock()
	old := r.db
	r.db = nil
	r.mu.Unlock()

	if old != nil {
		_ = old.Close()
	}
}

// staticGeo is a test helper that returns a fixed result for any IP.
type staticGeo struct {
	results map[string]*GeoResult
}

// NewStaticGeo creates a GeoLookup that maps IP strings to fixed results.
func NewStaticGeo(results map[string]*GeoResult) GeoLookup {
	return &staticGeo{results: results}
}

func (s *staticGeo) Lookup(ip net.IP) *GeoResult {
	if r, ok := s.results[ip.String()]; ok {
		return r
	}
	return nil
}
