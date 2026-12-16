package dns

import (
	"net"
	"sync/atomic"

	"github.com/oschwald/geoip2-golang"
)

// GeoLookup resolves an IP to geographic location data.
type GeoLookup interface {
	Lookup(ip net.IP) *GeoResult
}

// GeoResult holds geographic location data for an IP.
type GeoResult struct {
	CountryCode string
	CityName    string
	Continent   string
	Latitude    float64
	Longitude   float64
}

// GeoReader wraps a MaxMind GeoIP2 database with atomic swap for hot reload.
type GeoReader struct {
	db atomic.Pointer[geoip2.Reader]
}

func NewGeoReader(path string) (*GeoReader, error) {
	db, err := geoip2.Open(path)
	if err != nil {
		return nil, err
	}
	r := &GeoReader{}
	r.db.Store(db)
	return r, nil
}

func (r *GeoReader) Lookup(ip net.IP) *GeoResult {
	db := r.db.Load()
	if db == nil {
		return nil
	}
	record, err := db.City(ip)
	if err != nil {
		return nil
	}
	return &GeoResult{
		CountryCode: record.Country.IsoCode,
		CityName:    record.City.Names["en"],
		Continent:   record.Continent.Code,
		Latitude:    record.Location.Latitude,
		Longitude:   record.Location.Longitude,
	}
}

// Reload swaps the GeoIP database atomically.
func (r *GeoReader) Reload(path string) error {
	db, err := geoip2.Open(path)
	if err != nil {
		return err
	}
	old := r.db.Swap(db)
	if old != nil {
		old.Close()
	}
	return nil
}

func (r *GeoReader) Close() {
	if db := r.db.Load(); db != nil {
		db.Close()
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
