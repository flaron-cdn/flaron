package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
)

// EdgeIPNode describes a single edge PoP returned in the Edge IP feed.
type EdgeIPNode struct {
	ID        string `json:"id"`
	Location  string `json:"location,omitempty"`
	Country   string `json:"country,omitempty"`
	Continent string `json:"continent,omitempty"`
	IPv4      string `json:"ipv4,omitempty"`
	IPv6      string `json:"ipv6,omitempty"`
	Draining  bool   `json:"draining,omitempty"`
}

// EdgeIPFeed is the structured JSON response for GET /.edge/ips and
// GET /api/v1/edges/cidrs.
type EdgeIPFeed struct {
	Domain    string       `json:"domain,omitempty"`
	IPv4      []string     `json:"ipv4"`
	IPv6      []string     `json:"ipv6"`
	IPv4CIDRs []string     `json:"ipv4_cidrs"`
	IPv6CIDRs []string     `json:"ipv6_cidrs"`
	CIDRs     []string     `json:"cidrs"`
	Nodes     []EdgeIPNode `json:"nodes"`
	UpdatedAt string       `json:"updated_at"`
	ETag      string       `json:"-"`
}

// BuildEdgeIPFeed constructs a deterministic, sorted EdgeIPFeed from the cluster
// config store. When domain is non-empty, nodes are filtered by that domain's
// effective sovereignty policy and explicit allowed_edges list.
func BuildEdgeIPFeed(store *config.Store, domain string) EdgeIPFeed {
	feed := EdgeIPFeed{
		Domain:    strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), "."),
		IPv4:      []string{},
		IPv6:      []string{},
		IPv4CIDRs: []string{},
		IPv6CIDRs: []string{},
		CIDRs:     []string{},
		Nodes:     []EdgeIPNode{},
	}
	if store == nil {
		feed.UpdatedAt = time.Unix(0, 0).UTC().Format(time.RFC3339)
		feed.ETag = computeFeedETag(feed)
		return feed
	}

	var allowedSet map[string]struct{}
	if feed.Domain != "" {
		if dc, ok := store.LookupDomainWithWildcard(feed.Domain); ok && dc != nil && len(dc.AllowedEdges) > 0 {
			allowedSet = make(map[string]struct{}, len(dc.AllowedEdges))
			for _, id := range dc.AllowedEdges {
				if trimmed := strings.TrimSpace(id); trimmed != "" {
					allowedSet[trimmed] = struct{}{}
				}
			}
		}
	}

	seenV4 := make(map[netip.Addr]struct{})
	seenV6 := make(map[netip.Addr]struct{})
	var maxJoined int64

	nodes := store.ListEdgeNodes()
	for _, n := range nodes {
		if n == nil || n.Id == "" {
			continue
		}
		if feed.Domain != "" {
			if allowedSet != nil {
				if _, ok := allowedSet[n.Id]; !ok {
					continue
				}
			}
			if ok, _ := store.IsNodeIDCompliantForDomain(feed.Domain, n.Id); !ok {
				continue
			}
		}

		nodeEntry := EdgeIPNode{
			ID:        n.Id,
			Location:  n.Location,
			Country:   n.Country,
			Continent: n.Continent,
			Draining:  n.Draining,
		}

		if raw := strings.TrimSpace(n.PublicIp); raw != "" {
			if addr, err := netip.ParseAddr(raw); err == nil && addr.Is4() {
				canon := addr.String()
				nodeEntry.IPv4 = canon
				seenV4[addr] = struct{}{}
			}
		}
		if raw := strings.TrimSpace(n.PublicIpv6); raw != "" {
			if addr, err := netip.ParseAddr(raw); err == nil {
				if addr.Is4In6() {
					addr = addr.Unmap()
					canon := addr.String()
					nodeEntry.IPv4 = canon
					seenV4[addr] = struct{}{}
				} else if addr.Is6() {
					canon := addr.String()
					nodeEntry.IPv6 = canon
					seenV6[addr] = struct{}{}
				}
			}
		}

		if n.JoinedAt != nil && n.JoinedAt.AsTime().Unix() > maxJoined {
			maxJoined = n.JoinedAt.AsTime().Unix()
		}
		feed.Nodes = append(feed.Nodes, nodeEntry)
	}

	v4Addrs := make([]netip.Addr, 0, len(seenV4))
	for a := range seenV4 {
		v4Addrs = append(v4Addrs, a)
	}
	sort.Slice(v4Addrs, func(i, j int) bool { return v4Addrs[i].Compare(v4Addrs[j]) < 0 })
	for _, a := range v4Addrs {
		s := a.String()
		feed.IPv4 = append(feed.IPv4, s)
		feed.IPv4CIDRs = append(feed.IPv4CIDRs, s+"/32")
		feed.CIDRs = append(feed.CIDRs, s+"/32")
	}

	v6Addrs := make([]netip.Addr, 0, len(seenV6))
	for a := range seenV6 {
		v6Addrs = append(v6Addrs, a)
	}
	sort.Slice(v6Addrs, func(i, j int) bool { return v6Addrs[i].Compare(v6Addrs[j]) < 0 })
	for _, a := range v6Addrs {
		s := a.String()
		feed.IPv6 = append(feed.IPv6, s)
		feed.IPv6CIDRs = append(feed.IPv6CIDRs, s+"/128")
		feed.CIDRs = append(feed.CIDRs, s+"/128")
	}

	if maxJoined > 0 {
		feed.UpdatedAt = time.Unix(maxJoined, 0).UTC().Format(time.RFC3339)
	} else {
		feed.UpdatedAt = time.Unix(0, 0).UTC().Format(time.RFC3339)
	}
	feed.ETag = computeFeedETag(feed)
	return feed
}

func computeFeedETag(feed EdgeIPFeed) string {
	h := sha256.New()
	_, _ = h.Write([]byte(feed.Domain))
	_, _ = h.Write([]byte{0})
	for _, c := range feed.CIDRs {
		_, _ = h.Write([]byte(c))
		_, _ = h.Write([]byte{'\n'})
	}
	_, _ = h.Write([]byte{0})
	for _, n := range feed.Nodes {
		_, _ = h.Write([]byte(n.ID))
		if n.Draining {
			_, _ = h.Write([]byte(":D"))
		}
		_, _ = h.Write([]byte{','})
	}
	sum := h.Sum(nil)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

// WriteEdgeIPFeed writes feed as JSON (default) or newline-separated CIDRs
// when textFormat is true, handling ETag / If-None-Match conditional requests.
func WriteEdgeIPFeed(w http.ResponseWriter, r *http.Request, feed EdgeIPFeed, textFormat bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("ETag", feed.ETag)
	w.Header().Set("Cache-Control", "public, max-age=60")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Vary", "Accept")

	if etagMatches(r.Header.Get("If-None-Match"), feed.ETag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	if textFormat {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		if len(feed.CIDRs) > 0 {
			_, _ = w.Write([]byte(strings.Join(feed.CIDRs, "\n") + "\n"))
		}
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(feed)
}

func etagMatches(ifNoneMatch, etag string) bool {
	if ifNoneMatch == "" || etag == "" {
		return false
	}
	for _, part := range strings.Split(ifNoneMatch, ",") {
		cand := strings.TrimSpace(part)
		if cand == "*" || cand == etag || strings.TrimPrefix(cand, "W/") == etag {
			return true
		}
	}
	return false
}

// WantsTextEdgeIPFormat reports whether the request asks for plain-text CIDR
// output via ?format=text or Accept: text/plain.
func WantsTextEdgeIPFormat(r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "text") ||
		strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "txt") {
		return true
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "text/plain") && !strings.Contains(accept, "application/json") {
		return true
	}
	return false
}

// EdgeIPsMiddleware intercepts GET/HEAD /.edge/ips on any served domain before
// Shield, Halo, and WAF so origin firewalls and clients can fetch the current
// edge IP list without solving PoW or authenticating.
func EdgeIPsMiddleware(store *config.Store, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.edge/ips" {
			next.ServeHTTP(w, r)
			return
		}
		host := myhttp.NormalizeHost(r.Host)
		// Only serve for configured domains so unknown hosts cannot enumerate
		// arbitrary domain policies.
		if store != nil {
			if _, ok := store.LookupDomainWithWildcard(host); !ok {
				http.Error(w, "Not Found", http.StatusNotFound)
				return
			}
		}
		feed := BuildEdgeIPFeed(store, host)
		WriteEdgeIPFeed(w, r, feed, WantsTextEdgeIPFormat(r))
	})
}

// IsEdgeNodeCompliant helper exported for callers that check *pb.EdgeNode directly.
func IsEdgeNodeIPv4Valid(n *pb.EdgeNode) bool {
	if n == nil || strings.TrimSpace(n.PublicIp) == "" {
		return false
	}
	a, err := netip.ParseAddr(strings.TrimSpace(n.PublicIp))
	return err == nil && a.Is4()
}
