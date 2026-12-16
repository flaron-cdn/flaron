package coronatest_test

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/flaron-cdn/flaron/internal/corona"
	"github.com/flaron-cdn/flaron/pkg/coronatest"
)

// loadFixtureWasm reads the compiled test fixture from the internal corona
// testdata directory. This keeps the coronatest package independent of any
// hardcoded paths — callers always pass bytes.
func loadFixtureWasm(t *testing.T) []byte {
	t.Helper()
	path := filepath.Join("..", "..", "internal", "corona", "testdata", "test_flare.wasm")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read test_flare.wasm: %v", err)
	}
	return data
}

func TestNewFixture_Defaults(t *testing.T) {
	f := coronatest.NewFixture(t, coronatest.WithWasm(loadFixtureWasm(t)))
	if f.Runtime == nil {
		t.Fatal("Runtime is nil")
	}
	if f.Config == nil {
		t.Fatal("Config is nil")
	}
	if f.SparkStore == nil {
		t.Fatal("SparkStore is nil")
	}
	if f.PlasmaStore == nil {
		t.Fatal("PlasmaStore is nil")
	}
}

func TestFixture_Invoke(t *testing.T) {
	f := coronatest.NewFixture(t, coronatest.WithWasm(loadFixtureWasm(t)))
	res := f.Invoke(t, "GET", "/respond", "")
	if res.Action != corona.FlareActionRespond {
		t.Errorf("action: got %v, want Respond", res.Action)
	}
	if string(res.Body) != "ok" {
		t.Errorf("body: got %q, want ok", res.Body)
	}
	if res.Headers["X-Test"] != "hello" {
		t.Errorf("X-Test: got %q, want hello", res.Headers["X-Test"])
	}
}

func TestFixture_InvokeActions(t *testing.T) {
	f := coronatest.NewFixture(t, coronatest.WithWasm(loadFixtureWasm(t)))
	cases := []struct {
		path string
		want corona.FlareAction
	}{
		{"/respond", corona.FlareActionRespond},
		{"/passthrough", corona.FlareActionPassThrough},
		{"/transform", corona.FlareActionTransform},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			res := f.Invoke(t, "GET", tc.path, "")
			if res.Action != tc.want {
				t.Errorf("action: got %v, want %v", res.Action, tc.want)
			}
		})
	}
}

func TestFixture_SparkCRUD(t *testing.T) {
	f := coronatest.NewFixture(t,
		coronatest.WithWasm(loadFixtureWasm(t)),
	)

	res := f.Invoke(t, "GET", "/spark-set", "")
	if string(res.Body) != "set-ok" {
		t.Fatalf("set body: %q", res.Body)
	}
	f.AssertSparkValue(t, "sk1", "sv1")

	res = f.Invoke(t, "GET", "/spark-get", "")
	if string(res.Body) != "sv1" {
		t.Fatalf("get body: %q", res.Body)
	}

	res = f.Invoke(t, "GET", "/spark-delete", "")
	if string(res.Body) != "deleted" {
		t.Fatalf("delete body: %q", res.Body)
	}
	f.AssertSparkMissing(t, "sk1")
}

func TestFixture_PlasmaCRUD(t *testing.T) {
	f := coronatest.NewFixture(t,
		coronatest.WithWasm(loadFixtureWasm(t)),
	)

	res := f.Invoke(t, "GET", "/plasma-set", "")
	if string(res.Body) != "set-ok" {
		t.Fatalf("set body: %q", res.Body)
	}
	f.AssertPlasmaValue(t, "pk1", "pv1")

	res = f.Invoke(t, "GET", "/plasma-delete", "")
	if string(res.Body) != "del-ok" {
		t.Fatalf("delete body: %q", res.Body)
	}
	f.AssertPlasmaMissing(t, "pk1")
}

func TestFixture_WithSecrets(t *testing.T) {
	f := coronatest.NewFixture(t,
		coronatest.WithWasm(loadFixtureWasm(t)),
		coronatest.WithSecrets(map[string]string{"api-key": "my-secret"}),
	)
	res := f.Invoke(t, "GET", "/secret-get", "")
	if string(res.Body) != "my-secret" {
		t.Errorf("body: %q, want my-secret", res.Body)
	}
}

func TestFixture_WithDomain(t *testing.T) {
	f := coronatest.NewFixture(t,
		coronatest.WithWasm(loadFixtureWasm(t)),
		coronatest.WithDomain("custom.example.com"),
	)
	if f.Config.Domain != "custom.example.com" {
		t.Errorf("domain: %q", f.Config.Domain)
	}
}

func TestFixture_SeedHelpers(t *testing.T) {
	f := coronatest.NewFixture(t,
		coronatest.WithWasm(loadFixtureWasm(t)),
	)
	f.SeedSpark(t, "pre-seeded", []byte("hello"), 60)
	f.AssertSparkValue(t, "pre-seeded", "hello")

	f.SeedPlasma(t, "pre-seeded", []byte("world"))
	f.AssertPlasmaValue(t, "pre-seeded", "world")
}

func TestFixture_WSDispatch(t *testing.T) {
	f := coronatest.NewFixture(t,
		coronatest.WithWasm(loadFixtureWasm(t)),
	)

	var sent atomic.Value
	err := f.DispatchWSEvent(t, corona.WSEvent{
		ConnID: "conn-1",
		Type:   corona.WSEventOpen,
		SendFunc: func(data []byte) error {
			buf := make([]byte, len(data))
			copy(buf, data)
			sent.Store(buf)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("dispatch ws_open: %v", err)
	}
	got, _ := sent.Load().([]byte)
	if !strings.HasPrefix(string(got), "open:") {
		t.Errorf("ws send: got %q, want open: prefix", got)
	}
}

func TestFixture_WithFlareConfig(t *testing.T) {
	cfg := corona.FlareConfig{
		Name:          "custom-flare",
		Enabled:       true,
		WritesSparkKV: true,
		RequiresBody:  true,
	}
	f := coronatest.NewFixture(t,
		coronatest.WithWasm(loadFixtureWasm(t)),
		coronatest.WithFlareConfig(cfg),
	)
	if f.Config.Name != "custom-flare" {
		t.Errorf("name: %q", f.Config.Name)
	}
	if f.Config.Domain != "flare.test" {
		t.Errorf("domain should default to flare.test: %q", f.Config.Domain)
	}
}

func TestFixture_WithEdgeRegistry(t *testing.T) {
	reg := &coronatest.MockEdgeRegistry{
		Addrs: map[string]string{"peer-1": "10.0.0.1:443"},
	}
	f := coronatest.NewFixture(t,
		coronatest.WithWasm(loadFixtureWasm(t)),
		coronatest.WithEdgeRegistry(reg),
	)
	if f.Registry == nil {
		t.Fatal("Registry is nil")
	}
}

func TestMockSecrets(t *testing.T) {
	m := coronatest.NewMockSecrets(map[string]map[string]string{
		"a.test": {"key1": "val1"},
		"b.test": {"key2": "val2"},
	})
	v, ok := m.GetSecret("a.test", "key1")
	if !ok || v != "val1" {
		t.Errorf("got %q/%v", v, ok)
	}
	_, ok = m.GetSecret("a.test", "missing")
	if ok {
		t.Error("expected miss")
	}
	_, ok = m.GetSecret("unknown.test", "key1")
	if ok {
		t.Error("expected miss for unknown domain")
	}
	keys := m.ListSecretKeys("a.test")
	if len(keys) != 1 || keys[0] != "key1" {
		t.Errorf("ListSecretKeys: %v", keys)
	}
}

func TestMockEdgeRegistry_Nil(t *testing.T) {
	m := &coronatest.MockEdgeRegistry{}
	_, ok := m.GetEdgeNodeAddr("any")
	if ok {
		t.Error("expected miss with nil addrs")
	}
}

func TestNewServerRequest(t *testing.T) {
	req := coronatest.NewServerRequest("POST", "/api/v1/foo", "example.com", nil)
	if req.Method != "POST" {
		t.Errorf("Method: %q", req.Method)
	}
	if req.URL.Path != "/api/v1/foo" {
		t.Errorf("Path: %q", req.URL.Path)
	}
	if req.Host != "example.com" {
		t.Errorf("Host: %q", req.Host)
	}
	if req.URL.Scheme != "" {
		t.Errorf("Scheme should be empty: %q", req.URL.Scheme)
	}
}
