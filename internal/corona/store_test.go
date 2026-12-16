package corona

import "testing"

func TestMatchPath(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		path    string
		want    int
	}{
		{"exact match", "/api/users", "/api/users", 10},
		{"no match", "/api/users", "/api/posts", -1},
		{"wildcard", "/api/*", "/api/users", 4},
		{"wildcard nested", "/api/*", "/api/users/123", 4},
		{"wildcard root", "/*", "/anything", 1},
		{"catch-all", "/**", "/anything/at/all", 1},
		{"prefix trailing slash", "/api/", "/api/users", 5},
		{"exact no match prefix", "/api/users", "/api/users/123", -1},
		{"root wildcard", "/*", "/", 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := matchPath(tc.pattern, tc.path)
			if got != tc.want {
				t.Errorf("matchPath(%q, %q) = %d, want %d", tc.pattern, tc.path, got, tc.want)
			}
		})
	}
}

func TestFlareStore_MatchRoute(t *testing.T) {
	store := NewFlareStore()

	store.SetFlare(&FlareConfig{
		Name:    "user-api",
		Domain:  "api.example.com",
		Enabled: true,
		Routes: []FlareRoute{
			{Path: "/users/*", Method: "*", Priority: 10},
		},
	})
	store.SetFlare(&FlareConfig{
		Name:    "health",
		Domain:  "api.example.com",
		Enabled: true,
		Routes: []FlareRoute{
			{Path: "/health", Method: "GET", Priority: 5},
		},
	})
	store.SetFlare(&FlareConfig{
		Name:    "catch-all",
		Domain:  "api.example.com",
		Enabled: true,
		Routes: []FlareRoute{
			{Path: "/*", Method: "*", Priority: 100},
		},
	})
	store.SetFlare(&FlareConfig{
		Name:    "other-domain",
		Domain:  "other.example.com",
		Enabled: true,
		Routes: []FlareRoute{
			{Path: "/*", Method: "*", Priority: 1},
		},
	})

	tests := []struct {
		name     string
		domain   string
		path     string
		method   string
		wantName string
	}{
		{"exact match", "api.example.com", "/health", "GET", "health"},
		{"health wrong method", "api.example.com", "/health", "POST", "catch-all"},
		{"wildcard match", "api.example.com", "/users/123", "GET", "user-api"},
		{"catch-all", "api.example.com", "/random/path", "DELETE", "catch-all"},
		{"different domain", "other.example.com", "/anything", "GET", "other-domain"},
		{"no domain match", "unknown.com", "/anything", "GET", ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := store.MatchRoute(tc.domain, tc.path, tc.method)
			gotName := ""
			if cfg != nil {
				gotName = cfg.Name
			}
			if gotName != tc.wantName {
				t.Errorf("MatchRoute(%q, %q, %q) = %q, want %q",
					tc.domain, tc.path, tc.method, gotName, tc.wantName)
			}
		})
	}
}

func TestFlareStore_DisabledFlare(t *testing.T) {
	store := NewFlareStore()
	store.SetFlare(&FlareConfig{
		Name:    "disabled-flare",
		Domain:  "example.com",
		Enabled: false,
		Routes: []FlareRoute{
			{Path: "/*", Method: "*", Priority: 1},
		},
	})

	cfg := store.MatchRoute("example.com", "/test", "GET")
	if cfg != nil {
		t.Errorf("expected nil for disabled flare, got %q", cfg.Name)
	}
}

func TestFlareStore_DeleteFlare(t *testing.T) {
	store := NewFlareStore()
	store.SetFlare(&FlareConfig{
		Name:    "temp",
		Domain:  "example.com",
		Enabled: true,
		Routes: []FlareRoute{
			{Path: "/*", Method: "*", Priority: 1},
		},
	})

	cfg := store.MatchRoute("example.com", "/test", "GET")
	if cfg == nil {
		t.Fatal("expected match before delete")
	}

	store.DeleteFlare("temp")

	cfg = store.MatchRoute("example.com", "/test", "GET")
	if cfg != nil {
		t.Errorf("expected nil after delete, got %q", cfg.Name)
	}
}

func TestFlareStore_ListFlaresForDomain(t *testing.T) {
	store := NewFlareStore()
	store.SetFlare(&FlareConfig{Name: "a", Domain: "d1.com", Enabled: true})
	store.SetFlare(&FlareConfig{Name: "b", Domain: "d1.com", Enabled: true})
	store.SetFlare(&FlareConfig{Name: "c", Domain: "d2.com", Enabled: true})

	d1 := store.ListFlaresForDomain("d1.com")
	if len(d1) != 2 {
		t.Errorf("expected 2 flares for d1.com, got %d", len(d1))
	}

	d2 := store.ListFlaresForDomain("d2.com")
	if len(d2) != 1 {
		t.Errorf("expected 1 flare for d2.com, got %d", len(d2))
	}

	d3 := store.ListFlaresForDomain("d3.com")
	if len(d3) != 0 {
		t.Errorf("expected 0 flares for d3.com, got %d", len(d3))
	}
}

func TestSortRouteEntries(t *testing.T) {
	entries := []routeEntry{
		{route: FlareRoute{Priority: 10}, flareName: "a"},
		{route: FlareRoute{Priority: 1}, flareName: "b"},
		{route: FlareRoute{Priority: 5}, flareName: "c"},
	}
	sortRouteEntries(entries)

	if entries[0].flareName != "b" || entries[1].flareName != "c" || entries[2].flareName != "a" {
		t.Errorf("sort order wrong: %v", entries)
	}
}
