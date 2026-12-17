package cluster

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
)

const (
	dropLogInterval   = 30 * time.Second
	maxDropLogEntries = 4096
)

var (
	loopbackV4Prefix = netip.MustParsePrefix("127.0.0.0/8")
	loopbackV6Prefix = netip.MustParsePrefix("::1/128")
)

// PeerFilterConfig configures an in-process cluster PeerFilter.
type PeerFilterConfig struct {
	Enabled bool
	Logger  *slog.Logger
}

type peerFilterSnapshot struct {
	prefixes     []netip.Prefix
	effectiveIPs []string
}

// PeerFilter enforces a Raft-replicated in-process IP/CIDR allowlist across
// cluster ports (Raft :4647, internal :4648, Plasma gossip :4649). Unauthorized
// connections and packets are silently dropped with zero response bytes.
type PeerFilter struct {
	enabled atomic.Bool
	logger  *slog.Logger

	state atomic.Pointer[peerFilterSnapshot]

	mu              sync.Mutex
	staticPrefixes  []netip.Prefix
	voterPrefixes   []netip.Prefix
	dynamicPrefixes []netip.Prefix

	dropLogMu   sync.Mutex
	dropLogLast map[netip.Addr]time.Time
}

// NewPeerFilter creates a PeerFilter. Loopback (127.0.0.0/8 and ::1) is always allowed.
func NewPeerFilter(cfg PeerFilterConfig) *PeerFilter {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	pf := &PeerFilter{
		logger:      logger,
		dropLogLast: make(map[netip.Addr]time.Time),
	}
	pf.enabled.Store(cfg.Enabled)
	pf.rebuildLocked()
	return pf
}

// Enabled reports whether peer IP filtering is currently active.
func (pf *PeerFilter) Enabled() bool {
	if pf == nil {
		return false
	}
	return pf.enabled.Load()
}

// SetEnabled toggles peer IP filtering at runtime.
func (pf *PeerFilter) SetEnabled(enabled bool) {
	if pf == nil {
		return
	}
	pf.enabled.Store(enabled)
}

// AddStaticAddr adds a static IP, CIDR, host:port, or hostname (e.g. own public
// IPs or bootstrap FLARON_PEERS) to the permanently allowed set.
func (pf *PeerFilter) AddStaticAddr(raw string) {
	if pf == nil {
		return
	}
	prefixes := resolveAddrPrefixes(raw)
	if len(prefixes) == 0 {
		return
	}
	pf.mu.Lock()
	pf.staticPrefixes = append(pf.staticPrefixes, prefixes...)
	pf.rebuildLocked()
	pf.mu.Unlock()
}

// SetVoterAddrs replaces the Raft voter host IP set (populated from
// raft.GetConfiguration() so restarting nodes never lock out existing Raft
// peers before BoltDB FSM log replay completes).
func (pf *PeerFilter) SetVoterAddrs(addrs []string) {
	if pf == nil {
		return
	}
	var prefixes []netip.Prefix
	for _, a := range addrs {
		prefixes = append(prefixes, resolveAddrPrefixes(a)...)
	}
	pf.mu.Lock()
	pf.voterPrefixes = prefixes
	pf.rebuildLocked()
	pf.mu.Unlock()
}

// SyncFromStore atomically rebuilds the dynamic peer allowlist from all
// registered EdgeNodes (PublicIp, PublicIpv6, RaftAddress host) and explicit
// AllowedPeers in store.
func (pf *PeerFilter) SyncFromStore(store *config.Store) {
	if pf == nil || store == nil {
		return
	}
	var prefixes []netip.Prefix
	for _, n := range store.ListEdgeNodes() {
		if n == nil {
			continue
		}
		if n.PublicIp != "" {
			if _, p, err := config.NormalizePeerIP(n.PublicIp); err == nil {
				prefixes = append(prefixes, p)
			}
		}
		if n.PublicIpv6 != "" {
			if _, p, err := config.NormalizePeerIP(n.PublicIpv6); err == nil {
				prefixes = append(prefixes, p)
			}
		}
		if n.RaftAddress != "" {
			// Parse literal IP/CIDR only during store sync (never perform
			// blocking DNS lookups on FSM/store updates).
			prefixes = append(prefixes, parseLiteralAddrPrefixes(n.RaftAddress)...)
		}
	}
	for _, ap := range store.ListAllowedPeers() {
		if ap == nil || ap.Ip == "" {
			continue
		}
		if _, p, err := config.NormalizePeerIP(ap.Ip); err == nil {
			prefixes = append(prefixes, p)
		}
	}

	pf.mu.Lock()
	pf.dynamicPrefixes = prefixes
	pf.rebuildLocked()
	pf.mu.Unlock()
}

func (pf *PeerFilter) rebuildLocked() {
	seen := make(map[netip.Prefix]struct{})
	var all []netip.Prefix
	var eff []string

	add := func(p netip.Prefix, includeEffective bool) {
		p = p.Masked()
		if !p.IsValid() {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		all = append(all, p)
		if includeEffective && !p.Addr().IsLoopback() && !p.Addr().IsUnspecified() {
			if p.IsSingleIP() {
				eff = append(eff, p.Addr().String())
			} else {
				eff = append(eff, p.String())
			}
		}
	}

	add(loopbackV4Prefix, false)
	add(loopbackV6Prefix, false)

	for _, p := range pf.staticPrefixes {
		add(p, true)
	}
	for _, p := range pf.voterPrefixes {
		add(p, true)
	}
	for _, p := range pf.dynamicPrefixes {
		add(p, true)
	}

	sort.Strings(eff)
	pf.state.Store(&peerFilterSnapshot{
		prefixes:     all,
		effectiveIPs: eff,
	})
}

// EffectiveIPs returns a sorted, deduplicated slice of all non-loopback
// effective allowed peer IPs/CIDRs.
func (pf *PeerFilter) EffectiveIPs() []string {
	if pf == nil {
		return nil
	}
	snap := pf.state.Load()
	if snap == nil {
		return nil
	}
	out := make([]string, len(snap.effectiveIPs))
	copy(out, snap.effectiveIPs)
	return out
}

// AllowIP reports whether ip is permitted by the peer allowlist. Zero-lock hot path.
func (pf *PeerFilter) AllowIP(ip netip.Addr) bool {
	if pf == nil || !pf.enabled.Load() {
		return true
	}
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() {
		return true
	}
	snap := pf.state.Load()
	if snap == nil {
		return false
	}
	for _, p := range snap.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// AllowAddr reports whether a net.Addr's remote IP is permitted.
func (pf *PeerFilter) AllowAddr(addr net.Addr) bool {
	if pf == nil || !pf.enabled.Load() {
		return true
	}
	ip, ok := addrToNetip(addr)
	if !ok {
		return false
	}
	return pf.AllowIP(ip)
}

// AllowRemoteAddr reports whether a "host:port" or bare IP string is permitted.
func (pf *PeerFilter) AllowRemoteAddr(remoteAddr string) bool {
	if pf == nil || !pf.enabled.Load() {
		return true
	}
	ip, ok := parseRemoteIP(remoteAddr)
	if !ok {
		return false
	}
	return pf.AllowIP(ip)
}

func (pf *PeerFilter) logDrop(layer string, ip netip.Addr) {
	if pf == nil || pf.logger == nil {
		return
	}
	now := time.Now()
	pf.dropLogMu.Lock()
	if last, ok := pf.dropLogLast[ip]; ok && now.Sub(last) < dropLogInterval {
		pf.dropLogMu.Unlock()
		return
	}
	if len(pf.dropLogLast) >= maxDropLogEntries {
		for k, t := range pf.dropLogLast {
			if now.Sub(t) >= dropLogInterval {
				delete(pf.dropLogLast, k)
			}
		}
		if len(pf.dropLogLast) >= maxDropLogEntries {
			pf.dropLogLast = make(map[netip.Addr]time.Time)
		}
	}
	pf.dropLogLast[ip] = now
	pf.dropLogMu.Unlock()

	pf.logger.Warn("cluster peer silently dropped (IP not in allowlist)",
		"layer", layer,
		"remote_ip", ip.String(),
	)
}

// WrapListener wraps ln so incoming TCP connections from unwhitelisted remote IPs
// are immediately closed at Accept() with zero bytes written (before any TLS
// handshake or HTTP parsing).
func (pf *PeerFilter) WrapListener(ln net.Listener, layer string) net.Listener {
	if pf == nil {
		return ln
	}
	return &filteredListener{
		Listener: ln,
		filter:   pf,
		layer:    layer,
	}
}

type filteredListener struct {
	net.Listener
	filter *PeerFilter
	layer  string
}

func (l *filteredListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.filter.AllowAddr(conn.RemoteAddr()) {
			return conn, nil
		}
		if ip, ok := addrToNetip(conn.RemoteAddr()); ok {
			l.filter.logDrop(l.layer, ip)
		}
		_ = conn.Close()
	}
}

// SilentDropHTTPMiddleware provides defense-in-depth on cluster HTTP endpoints:
// if an unwhitelisted IP reaches the handler, it hijacks and silently closes the
// TCP connection with zero response bytes (never writing an HTTP 403 banner).
func (pf *PeerFilter) SilentDropHTTPMiddleware(next http.Handler) http.Handler {
	if pf == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if pf.AllowRemoteAddr(r.RemoteAddr) {
			next.ServeHTTP(w, r)
			return
		}
		if ip, ok := parseRemoteIP(r.RemoteAddr); ok {
			pf.logDrop("internal-http", ip)
		}
		rc := http.NewResponseController(w)
		if conn, _, err := rc.Hijack(); err == nil {
			_ = conn.Close()
			return
		}
		// Non-hijackable (e.g. HTTP/2 or httptest): abort without writing any bytes.
		panic(http.ErrAbortHandler)
	})
}

func addrToNetip(addr net.Addr) (netip.Addr, bool) {
	if addr == nil {
		return netip.Addr{}, false
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return ip.Unmap(), true
		}
	case *net.UDPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return ip.Unmap(), true
		}
	}
	return parseRemoteIP(addr.String())
}

func parseRemoteIP(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func parseLiteralAddrPrefixes(raw string) []netip.Prefix {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if _, p, err := config.NormalizePeerIP(s); err == nil {
		if p.Addr().IsUnspecified() {
			return nil
		}
		return []netip.Prefix{p}
	}
	host := s
	if h, _, err := net.SplitHostPort(s); err == nil {
		host = h
	}
	if _, p, err := config.NormalizePeerIP(host); err == nil {
		if p.Addr().IsUnspecified() {
			return nil
		}
		return []netip.Prefix{p}
	}
	return nil
}

func resolveAddrPrefixes(raw string) []netip.Prefix {
	if lit := parseLiteralAddrPrefixes(raw); len(lit) > 0 {
		return lit
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	host := s
	if h, _, err := net.SplitHostPort(s); err == nil {
		host = h
	}
	// Bounded-timeout DNS fallback for static bootstrap env vars only.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, ip := range ips {
		if addr, ok := netip.AddrFromSlice(ip.IP); ok {
			addr = addr.Unmap()
			if !addr.IsUnspecified() {
				out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
			}
		}
	}
	return out
}
