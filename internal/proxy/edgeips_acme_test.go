package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestBuildAndServeEdgeIPFeed(t *testing.T) {
	store := config.NewStore()
	store.SetEdgeNode(&pb.EdgeNode{
		Id:         "edge-de",
		Location:   "Frankfurt",
		Country:    "DE",
		Continent:  "EU",
		PublicIp:   "198.51.100.10",
		PublicIpv6: "2001:db8::10",
	})
	store.SetEdgeNode(&pb.EdgeNode{
		Id:        "edge-us",
		Location:  "New York",
		Country:   "US",
		Continent: "NA",
		PublicIp:  "198.51.100.20",
	})
	store.SetDomain(&pb.DomainConfig{
		Domain: "eu.example.com",
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:      pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
			Countries: []string{"US"},
		},
	})
	store.SetDomain(&pb.DomainConfig{
		Domain: "global.example.com",
	})

	h := EdgeIPsMiddleware(store, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))

	// Unrelated path passes through.
	reqOther := httptest.NewRequest(http.MethodGet, "https://eu.example.com/hello", nil)
	recOther := httptest.NewRecorder()
	h.ServeHTTP(recOther, reqOther)
	if recOther.Code != http.StatusTeapot {
		t.Fatalf("expected passthrough 418, got %d", recOther.Code)
	}

	// Unknown domain returns 404.
	reqUnk := httptest.NewRequest(http.MethodGet, "https://unknown.example.com/.edge/ips", nil)
	recUnk := httptest.NewRecorder()
	h.ServeHTTP(recUnk, reqUnk)
	if recUnk.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown domain, got %d", recUnk.Code)
	}

	// Sovereignty-filtered domain returns only DE PoP.
	reqEU := httptest.NewRequest(http.MethodGet, "https://eu.example.com/.edge/ips", nil)
	recEU := httptest.NewRecorder()
	h.ServeHTTP(recEU, reqEU)
	if recEU.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", recEU.Code)
	}
	var feed EdgeIPFeed
	if err := json.Unmarshal(recEU.Body.Bytes(), &feed); err != nil {
		t.Fatalf("unmarshal feed: %v", err)
	}
	if len(feed.IPv4) != 1 || feed.IPv4[0] != "198.51.100.10" {
		t.Fatalf("expected only EU edge IP, got %v", feed.IPv4)
	}
	if len(feed.IPv6CIDRs) != 1 || feed.IPv6CIDRs[0] != "2001:db8::10/128" {
		t.Fatalf("unexpected ipv6_cidrs: %v", feed.IPv6CIDRs)
	}
	etag := recEU.Header().Get("ETag")
	if etag == "" {
		t.Fatal("expected ETag header")
	}

	// If-None-Match returns 304.
	req304 := httptest.NewRequest(http.MethodGet, "https://eu.example.com/.edge/ips", nil)
	req304.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	h.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("expected 304, got %d", rec304.Code)
	}

	// ?format=text returns plain-text CIDRs.
	reqTxt := httptest.NewRequest(http.MethodGet, "https://global.example.com/.edge/ips?format=text", nil)
	recTxt := httptest.NewRecorder()
	h.ServeHTTP(recTxt, reqTxt)
	if recTxt.Code != http.StatusOK || !strings.HasPrefix(recTxt.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("unexpected text response: code=%d ct=%q", recTxt.Code, recTxt.Header().Get("Content-Type"))
	}
	lines := strings.Split(strings.TrimSpace(recTxt.Body.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 CIDRs for global.example.com, got %v", lines)
	}
}

func TestHandleACMEHTTP01(t *testing.T) {
	const validToken = "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
	const validThumb = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"

	var upstreamStatus = http.StatusOK
	var upstreamBody = validToken + "." + validThumb
	var gotCookie string
	var gotAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(upstreamStatus)
		_, _ = w.Write([]byte(upstreamBody))
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	port, _ := strconv.Atoi(u.Port())

	store := &acmeTestDomainStore{domains: map[string]*DomainInfo{
		"enabled.example.com": {
			Domain:                "enabled.example.com",
			OriginAddr:            u.Hostname(),
			ACMEHTTP01Passthrough: true,
			ACMEHTTP01Port:        int32(port),
		},
		"disabled.example.com": {
			Domain:                "disabled.example.com",
			OriginAddr:            u.Hostname(),
			ACMEHTTP01Passthrough: false,
			ACMEHTTP01Port:        int32(port),
		},
	}}
	srv, err := New(Config{Store: store})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}

	// 1. Valid request succeeds, strips Cookie/Authorization, forces nosniff + text/plain.
	req := httptest.NewRequest(http.MethodGet, "http://enabled.example.com/.well-known/acme-challenge/"+validToken, nil)
	req.Header.Set("Cookie", "session=secret")
	req.Header.Set("Authorization", "Bearer secret")
	rec := httptest.NewRecorder()
	srv.HTTPHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != validToken+"."+validThumb {
		t.Fatalf("expected valid ACME key auth, got code=%d body=%q", rec.Code, rec.Body.String())
	}
	if gotCookie != "" || gotAuth != "" {
		t.Fatalf("expected Cookie/Authorization stripped, got cookie=%q auth=%q", gotCookie, gotAuth)
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unexpected headers: %v", rec.Header())
	}

	// 2. Disabled domain redirects to HTTPS as usual.
	reqDis := httptest.NewRequest(http.MethodGet, "http://disabled.example.com/.well-known/acme-challenge/"+validToken, nil)
	recDis := httptest.NewRecorder()
	srv.HTTPHandler().ServeHTTP(recDis, reqDis)
	if recDis.Code != http.StatusMovedPermanently {
		t.Fatalf("expected 301 redirect for disabled domain, got %d", recDis.Code)
	}

	// 3. Query string rejected from passthrough (falls through to 301).
	reqQ := httptest.NewRequest(http.MethodGet, "http://enabled.example.com/.well-known/acme-challenge/"+validToken+"?foo=bar", nil)
	recQ := httptest.NewRecorder()
	srv.HTTPHandler().ServeHTTP(recQ, reqQ)
	if recQ.Code != http.StatusMovedPermanently {
		t.Fatalf("expected query-string challenge not passed through, got %d", recQ.Code)
	}

	// 4. Upstream HTML / wrong token prefix / oversized body rejected with 502.
	for name, body := range map[string]string{
		"html":         "<html><body>hello</body></html>",
		"wrong_prefix": "other_token." + validThumb,
		"oversized":    validToken + "." + strings.Repeat("a", 600),
	} {
		upstreamBody = body
		r := httptest.NewRequest(http.MethodGet, "http://enabled.example.com/.well-known/acme-challenge/"+validToken, nil)
		w := httptest.NewRecorder()
		srv.HTTPHandler().ServeHTTP(w, r)
		if w.Code != http.StatusBadGateway {
			t.Fatalf("%s: expected 502, got %d", name, w.Code)
		}
	}

	// 5. Upstream 404 is propagated cleanly.
	upstreamStatus = http.StatusNotFound
	upstreamBody = "not found"
	r404 := httptest.NewRequest(http.MethodGet, "http://enabled.example.com/.well-known/acme-challenge/"+validToken, nil)
	w404 := httptest.NewRecorder()
	srv.HTTPHandler().ServeHTTP(w404, r404)
	if w404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 passthrough, got %d", w404.Code)
	}
}

type acmeTestDomainStore struct {
	domains map[string]*DomainInfo
}

func (s *acmeTestDomainStore) LookupDomain(host string) (*DomainInfo, bool) {
	d, ok := s.domains[strings.ToLower(host)]
	return d, ok
}
