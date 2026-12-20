package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/flaron-cdn/flaron/internal/routectx"
)

type mockOriginResolver struct {
	origins map[string]*OriginInfo
}

func (m *mockOriginResolver) LookupOrigin(name string) (*OriginInfo, bool) {
	o, ok := m.origins[name]
	return o, ok
}

func TestAuroraOriginDirectiveOverridesDefault(t *testing.T) {
	defaultOrigin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "default")
	}))
	defer defaultOrigin.Close()

	namedOrigin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "named")
	}))
	defer namedOrigin.Close()

	defaultAddr, defaultPort := parseHostPort(t, defaultOrigin.URL)
	namedAddr, namedPort := parseHostPort(t, namedOrigin.URL)

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"example.com": {
				originAddr: defaultAddr,
				originPort: defaultPort,
			},
		},
	}
	resolver := &mockOriginResolver{
		origins: map[string]*OriginInfo{
			"api": {Addr: namedAddr, Port: namedPort},
		},
	}

	srv, err := New(Config{
		Store:          store,
		Geo:            &mockGeo{},
		OriginResolver: resolver,
		NodeID:         "edge-syd",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	cases := []struct {
		name      string
		directive *routectx.Directive
		wantBody  string
	}{
		{"no directive", nil, "default"},
		{"origin default", &routectx.Directive{HasOrigin: true}, "default"},
		{"origin named", &routectx.Directive{HasOrigin: true, OriginName: "api"}, "named"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://example.com/x", nil)
			req.Host = "example.com"
			if tc.directive != nil {
				req = req.WithContext(routectx.WithDirective(context.Background(), tc.directive))
			}
			rec := httptest.NewRecorder()
			srv.ServeHTTPS(rec, req)
			resp := rec.Result()
			defer func() { _ = resp.Body.Close() }()
			body, _ := io.ReadAll(resp.Body)
			if string(body) != tc.wantBody {
				t.Errorf("body = %q, want %q", string(body), tc.wantBody)
			}
		})
	}
}

func TestAuroraOriginDirectiveUnknownName(t *testing.T) {
	defaultOrigin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "default")
	}))
	defer defaultOrigin.Close()

	defaultAddr, defaultPort := parseHostPort(t, defaultOrigin.URL)

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"example.com": {
				originAddr: defaultAddr,
				originPort: defaultPort,
			},
		},
	}
	resolver := &mockOriginResolver{origins: map[string]*OriginInfo{}}

	srv, err := New(Config{
		Store:          store,
		Geo:            &mockGeo{},
		OriginResolver: resolver,
		NodeID:         "edge-syd",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	d := &routectx.Directive{HasOrigin: true, OriginName: "nope"}
	req := httptest.NewRequest(http.MethodGet, "https://example.com/x", nil)
	req.Host = "example.com"
	req = req.WithContext(routectx.WithDirective(context.Background(), d))
	rec := httptest.NewRecorder()
	srv.ServeHTTPS(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502 for unknown origin name", rec.Code)
	}
}

func TestAuroraOriginDirectiveNoResolver(t *testing.T) {
	defaultOrigin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "default")
	}))
	defer defaultOrigin.Close()

	defaultAddr, defaultPort := parseHostPort(t, defaultOrigin.URL)

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"example.com": {
				originAddr: defaultAddr,
				originPort: defaultPort,
			},
		},
	}

	srv, err := New(Config{
		Store:  store,
		Geo:    &mockGeo{},
		NodeID: "edge-syd",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	d := &routectx.Directive{HasOrigin: true, OriginName: "api"}
	req := httptest.NewRequest(http.MethodGet, "https://example.com/x", nil)
	req.Host = "example.com"
	req = req.WithContext(routectx.WithDirective(context.Background(), d))
	rec := httptest.NewRecorder()
	srv.ServeHTTPS(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502 when directive used but no resolver configured", rec.Code)
	}
}
