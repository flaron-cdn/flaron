package analytics

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"github.com/oschwald/geoip2-golang"
)

// ASNInfo holds the Autonomous System Number and organization name resolved for an IP.
type ASNInfo struct {
	ASN  uint   `json:"asn"`
	Code string `json:"code"` // e.g. "AS13335", or "AS0" when unknown
	Org  string `json:"org,omitempty"`
}

// UnknownASN is the graceful fallback returned when no ASN database is loaded
// or an IP has no ASN mapping.
var UnknownASN = ASNInfo{ASN: 0, Code: "AS0"}

// ASNReader provides hot-reloadable GeoLite2-ASN.mmdb lookups with graceful
// "AS0" fallback when no database is configured or the file is absent.
type ASNReader struct {
	mu     sync.RWMutex
	reader *geoip2.Reader
	path   string
}

// NewASNReader opens a GeoLite2-ASN.mmdb file if path is non-empty. If path is
// empty, returns an empty ASNReader that gracefully yields "AS0".
func NewASNReader(path string) (*ASNReader, error) {
	r := &ASNReader{}
	if strings.TrimSpace(path) == "" {
		return r, nil
	}
	if err := r.Reload(path); err != nil {
		return r, err
	}
	return r, nil
}

// Reload hot-swaps the underlying MaxMind ASN database file. Passing an empty
// path closes the current reader and reverts to graceful "AS0" fallback.
func (r *ASNReader) Reload(path string) error {
	if r == nil {
		return nil
	}
	path = strings.TrimSpace(path)
	if path == "" {
		r.mu.Lock()
		old := r.reader
		r.reader = nil
		r.path = ""
		r.mu.Unlock()
		if old != nil {
			_ = old.Close()
		}
		return nil
	}

	next, err := geoip2.Open(path)
	if err != nil {
		return fmt.Errorf("open asn mmdb %q: %w", path, err)
	}

	r.mu.Lock()
	old := r.reader
	r.reader = next
	r.path = path
	r.mu.Unlock()

	if old != nil {
		_ = old.Close()
	}
	return nil
}

// Close releases the underlying mmdb reader.
func (r *ASNReader) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	old := r.reader
	r.reader = nil
	r.mu.Unlock()
	if old != nil {
		return old.Close()
	}
	return nil
}

// Available reports whether a GeoLite2-ASN database is currently loaded.
func (r *ASNReader) Available() bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	ok := r.reader != nil
	r.mu.RUnlock()
	return ok
}

// Lookup resolves ASNInfo for ip. Always returns a valid ASNInfo ("AS0" fallback).
func (r *ASNReader) Lookup(ip net.IP) ASNInfo {
	if r == nil || ip == nil {
		return UnknownASN
	}
	r.mu.RLock()
	reader := r.reader
	r.mu.RUnlock()
	if reader == nil {
		return UnknownASN
	}
	rec, err := reader.ASN(ip)
	if err != nil || rec == nil || rec.AutonomousSystemNumber == 0 {
		return UnknownASN
	}
	return ASNInfo{
		ASN:  rec.AutonomousSystemNumber,
		Code: fmt.Sprintf("AS%d", rec.AutonomousSystemNumber),
		Org:  rec.AutonomousSystemOrganization,
	}
}

// LookupAddr resolves ASNInfo for a netip.Addr.
func (r *ASNReader) LookupAddr(addr netip.Addr) ASNInfo {
	if !addr.IsValid() {
		return UnknownASN
	}
	addr = addr.Unmap()
	return r.Lookup(net.IP(addr.AsSlice()))
}

// LookupString parses a raw IP (with or without port) and resolves its ASNInfo.
func (r *ASNReader) LookupString(rawIP string) ASNInfo {
	addr, ok := parseNetipAddr(rawIP)
	if !ok {
		return UnknownASN
	}
	return r.LookupAddr(addr)
}

// SubnetPrefix normalizes an IP address to its canonical aggregation prefix:
// /24 for IPv4 (including IPv4-mapped IPv6) and /48 for IPv6.
func SubnetPrefix(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	ip = ip.Unmap()
	bits := 48
	if ip.Is4() {
		bits = 24
	}
	p, err := ip.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.String()
}

// SubnetPrefixFromString parses rawIP (stripping an optional :port) and returns
// its canonical /24 (IPv4) or /48 (IPv6) subnet prefix, or "" if invalid.
func SubnetPrefixFromString(rawIP string) string {
	addr, ok := parseNetipAddr(rawIP)
	if !ok {
		return ""
	}
	return SubnetPrefix(addr)
}

func parseNetipAddr(rawIP string) (netip.Addr, bool) {
	s := strings.TrimSpace(rawIP)
	if s == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}
