package corona

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/flaron-cdn/flaron/internal/beam"
	"github.com/flaron-cdn/flaron/internal/edgeops"
	"github.com/flaron-cdn/flaron/internal/plasma"
	"github.com/flaron-cdn/flaron/internal/spark"
)

// --- Test fixture loading ---------------------------------------------------

// loadTestFlare reads the precompiled Rust→Wasm test fixture from testdata/.
// The fixture exposes a URL-path dispatcher and ws_open/message/close exports
// that exercise every host function. See testdata/test_flare.rs for source
// and testdata/build.sh for the regeneration script.
func loadTestFlare(t *testing.T) []byte {
	t.Helper()
	path := filepath.Join("testdata", "test_flare.wasm")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read test_flare.wasm: %v", err)
	}
	if len(data) < 8 || string(data[:4]) != "\x00asm" {
		t.Fatalf("test_flare.wasm has invalid magic header")
	}
	return data
}

// --- Mock host dependencies -------------------------------------------------

// mockEdgeRegistry returns a constant addr for any node ID lookup. The
// integration tests don't actually drive a TLS migrate handshake; they only
// verify the host function reaches the registry and the Pull machinery.
type mockEdgeRegistry struct {
	addrs map[string]string
}

func (m *mockEdgeRegistry) GetEdgeNodeAddr(id string) (string, bool) {
	addr, ok := m.addrs[id]
	return addr, ok
}

// --- Runtime fixture --------------------------------------------------------

// integrationFixture bundles a Runtime, FlareConfig and supporting stores so
// each subtest can reset state cheaply by reusing the same compiled module.
type integrationFixture struct {
	rt          *Runtime
	cfg         *FlareConfig
	sparkStore  *spark.Store
	plasmaStore *plasma.Store
	secrets     *mockSecretsReader
	registry    *mockEdgeRegistry
	snowflake   *edgeops.SnowflakeGenerator
}

func newIntegrationFixture(t *testing.T) *integrationFixture {
	t.Helper()

	dir := t.TempDir()
	sparkStore, err := spark.Open(filepath.Join(dir, "spark.db"), spark.WithMinTTL(1))
	if err != nil {
		t.Fatalf("open spark: %v", err)
	}
	t.Cleanup(func() { sparkStore.Close() })

	plasmaStore := plasma.NewStore(plasma.StoreConfig{NodeID: "edge-test"})

	snowflake, err := edgeops.NewSnowflakeGenerator(1)
	if err != nil {
		t.Fatalf("snowflake: %v", err)
	}

	secrets := &mockSecretsReader{
		data: map[string]map[string]string{
			"flare.test": {
				"api-key":     "supersecret",
				"hmac-secret": "hmac-key-bytes",
				"jwt-secret":  "jwt-signing-bytes",
				// AES-256 requires a 32-byte key.
				"aes-key": "0123456789abcdef0123456789abcdef",
			},
		},
	}

	registry := &mockEdgeRegistry{
		addrs: map[string]string{
			"other-node": "127.0.0.1:1", // unreachable; pull will return internal error
		},
	}

	rt, err := NewRuntime(RuntimeConfig{})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	rt.SetHostAPIConfig(HostAPIConfig{
		BeamClient:   beam.NewClient(beam.Config{}),
		Secrets:      secrets,
		Snowflake:    snowflake,
		SparkStore:   sparkStore,
		PlasmaStore:  plasmaStore,
		EdgeRegistry: registry,
		NodeID:       "edge-test",
	})

	wasmBytes := loadTestFlare(t)

	limits := DefaultResourceLimits()
	// Allow longer execution; rust panic-handler loops are bounded but the
	// fixture does many host calls and 50ms is tight on slow CI machines.
	limits.MaxDurationMS = 5000
	limits.MaxSparkWritesPer = 5
	limits.MaxPlasmaWritesPer = 5
	limits.MaxSnowflakePer = 3
	// Cap KV value bytes low so the /spark-too-big and /plasma-too-big
	// fixtures (4 KiB payloads) trip the limit branch.
	limits.MaxKVValueBytes = 64

	cfg := &FlareConfig{
		Name:              "test-flare",
		Domain:            "flare.test",
		Mode:              FlareModeIntercept,
		Enabled:           true,
		WasmBytes:         wasmBytes,
		RequiresBody:      true,
		RequiresWebSocket: true,
		MaxWSConnections:  10,
		WritesSparkKV:     true,
		WritesPlasmaKV:    true,
		AllowedSecrets:    []string{"api-key", "hmac-secret", "jwt-secret", "aes-key"},
		Limits:            limits,
		Routes: []FlareRoute{
			{Path: "/*", Method: "*"},
		},
	}

	if err := rt.LoadModule(context.Background(), cfg); err != nil {
		t.Fatalf("LoadModule: %v", err)
	}

	return &integrationFixture{
		rt:          rt,
		cfg:         cfg,
		sparkStore:  sparkStore,
		plasmaStore: plasmaStore,
		secrets:     secrets,
		registry:    registry,
		snowflake:   snowflake,
	}
}

// newServerRequest builds a request whose URL only carries the path, matching
// what the production HTTP server hands the middleware. httptest.NewRequest
// with an absolute URL fills in Scheme/Host which makes URL.String() emit the
// full absolute URL — production handlers see only the request URI.
func newServerRequest(method, path, host string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, "http://"+host+path, body)
	req.URL.Scheme = ""
	req.URL.Host = ""
	req.Host = host
	return req
}

// invokeRoute constructs a request, runs the test flare, and returns the body.
func (f *integrationFixture) invokeRoute(t *testing.T, method, path, body string) *ExecutionResult {
	t.Helper()
	return f.invokeWithCfg(t, f.cfg, method, path, body)
}

// invokeWithCfg lets a test override the FlareConfig (e.g. to flip a capability
// flag) without rebuilding the runtime.
func (f *integrationFixture) invokeWithCfg(t *testing.T, cfg *FlareConfig, method, path, body string) *ExecutionResult {
	t.Helper()

	var br io.Reader
	if body != "" {
		br = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, "http://flare.test"+path, br)
	// httptest.NewRequest fills Scheme/Host from the full URL, but real HTTP
	// server requests only carry the request URI. Strip them so the flare
	// dispatcher sees the same shape it would in production.
	req.URL.Scheme = ""
	req.URL.Host = ""

	cf, ok := f.rt.GetModule(cfg.Name)
	if !ok {
		t.Fatalf("module %q not loaded", cfg.Name)
	}

	ic, err := NewInvocationContext(req, cfg)
	if err != nil {
		t.Fatalf("NewInvocationContext: %v", err)
	}

	ctx := WithInvocationContext(context.Background(), ic)
	result, err := cf.Invoke(ctx, req, ic)
	if err != nil {
		t.Fatalf("invoke %s: %v", path, err)
	}
	return result
}

// --- Smoke test --------------------------------------------------------------

func TestIntegration_LoadAndRespond(t *testing.T) {
	f := newIntegrationFixture(t)

	res := f.invokeRoute(t, "GET", "/respond", "")
	if res.Action != FlareActionRespond {
		t.Errorf("action: got %v, want Respond", res.Action)
	}
	if res.Status != 200 {
		t.Errorf("status: got %d, want 200", res.Status)
	}
	if string(res.Body) != "ok" {
		t.Errorf("body: got %q, want %q", res.Body, "ok")
	}
	if res.Headers["X-Test"] != "hello" {
		t.Errorf("X-Test header: got %q, want %q", res.Headers["X-Test"], "hello")
	}
}

// --- Action variants ---------------------------------------------------------

func TestIntegration_FlareActions(t *testing.T) {
	f := newIntegrationFixture(t)

	cases := []struct {
		path string
		want FlareAction
	}{
		{"/respond", FlareActionRespond},
		{"/passthrough", FlareActionPassThrough},
		{"/transform", FlareActionTransform},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			res := f.invokeRoute(t, "GET", tc.path, "")
			if res.Action != tc.want {
				t.Errorf("action %s: got %v, want %v", tc.path, res.Action, tc.want)
			}
		})
	}
}

// --- Request introspection ---------------------------------------------------

func TestIntegration_RequestMethod(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "PATCH", "/method", "")
	if string(res.Body) != "PATCH" {
		t.Errorf("body: got %q, want PATCH", res.Body)
	}
}

func TestIntegration_RequestURL(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/url?a=1", "")
	// URL is the request URI as seen by the server.
	if !strings.Contains(string(res.Body), "/url") {
		t.Errorf("body: got %q, want to contain /url", res.Body)
	}
}

func TestIntegration_RequestHeader(t *testing.T) {
	f := newIntegrationFixture(t)

	req := httptest.NewRequest("GET", "http://flare.test/header", nil)
	req.URL.Scheme = ""
	req.URL.Host = ""
	req.Header.Set("X-Echo", "echoed-value")

	cf, _ := f.rt.GetModule(f.cfg.Name)
	ic, err := NewInvocationContext(req, f.cfg)
	if err != nil {
		t.Fatalf("NewInvocationContext: %v", err)
	}
	ctx := WithInvocationContext(context.Background(), ic)
	res, err := cf.Invoke(ctx, req, ic)
	if err != nil {
		t.Fatalf("invoke: %v", err)
	}
	if string(res.Body) != "echoed-value" {
		t.Errorf("body: got %q, want echoed-value", res.Body)
	}
}

func TestIntegration_RequestBody(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "POST", "/body", "request-body-bytes")
	if string(res.Body) != "request-body-bytes" {
		t.Errorf("body: got %q, want request-body-bytes", res.Body)
	}
}

// --- Logging ----------------------------------------------------------------

func TestIntegration_Log(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/log", "")
	if string(res.Body) != "logged" {
		t.Errorf("body: got %q, want logged", res.Body)
	}
}

// --- Spark ------------------------------------------------------------------

func TestIntegration_SparkSetGet(t *testing.T) {
	f := newIntegrationFixture(t)

	res := f.invokeRoute(t, "GET", "/spark-set", "")
	if string(res.Body) != "set-ok" {
		t.Errorf("set body: got %q, want set-ok", res.Body)
	}

	// Verify host store has the value.
	val, _, ok := f.sparkStore.GetWithTTL("flare.test", "sk1")
	if !ok {
		t.Fatal("host store: key sk1 missing after spark_set")
	}
	if string(val) != "sv1" {
		t.Errorf("host store: value=%q, want sv1", val)
	}

	// Round-trip via spark_get.
	res = f.invokeRoute(t, "GET", "/spark-get", "")
	if string(res.Body) != "sv1" {
		t.Errorf("get body: got %q, want sv1", res.Body)
	}
}

func TestIntegration_SparkDelete(t *testing.T) {
	f := newIntegrationFixture(t)

	if err := f.sparkStore.Set("flare.test", "sk1", []byte("sv1"), 60); err != nil {
		t.Fatalf("seed: %v", err)
	}

	res := f.invokeRoute(t, "GET", "/spark-delete", "")
	if string(res.Body) != "deleted" {
		t.Errorf("body: got %q, want deleted", res.Body)
	}
	if _, ok := f.sparkStore.Get("flare.test", "sk1"); ok {
		t.Error("expected key to be removed from host store")
	}
}

func TestIntegration_SparkList(t *testing.T) {
	f := newIntegrationFixture(t)

	if err := f.sparkStore.Set("flare.test", "alpha", []byte("a"), 60); err != nil {
		t.Fatalf("seed alpha: %v", err)
	}
	if err := f.sparkStore.Set("flare.test", "bravo", []byte("b"), 60); err != nil {
		t.Fatalf("seed bravo: %v", err)
	}

	res := f.invokeRoute(t, "GET", "/spark-list", "")
	var keys []string
	if err := json.Unmarshal(res.Body, &keys); err != nil {
		t.Fatalf("unmarshal keys: %v body=%q", err, res.Body)
	}
	if len(keys) != 2 {
		t.Errorf("keys: got %v, want 2 entries", keys)
	}
}

func TestIntegration_SparkBadKey(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/spark-bad-key", "")
	// '8' = sparkErrBadKey (8) encoded as ascii.
	if string(res.Body) != "8" {
		t.Errorf("body: got %q, want 8 (sparkErrBadKey)", res.Body)
	}
}

func TestIntegration_SparkNoCapability(t *testing.T) {
	f := newIntegrationFixture(t)

	// Override the cap flag for this invocation.
	cfgNoCap := *f.cfg
	cfgNoCap.WritesSparkKV = false

	res := f.invokeWithCfg(t, &cfgNoCap, "GET", "/spark-no-cap", "")
	// '9' = sparkErrNoCapab.
	if string(res.Body) != "9" {
		t.Errorf("body: got %q, want 9 (sparkErrNoCapab)", res.Body)
	}
}

func TestIntegration_SparkWriteFlood(t *testing.T) {
	f := newIntegrationFixture(t)

	// Limits.MaxSparkWritesPer = 5 in the fixture; flood should rate-limit.
	res := f.invokeRoute(t, "GET", "/spark-write-flood", "")
	// '3' = sparkErrWriteLimit.
	if string(res.Body) != "3" {
		t.Errorf("body: got %q, want 3 (sparkErrWriteLimit)", res.Body)
	}
}

func TestIntegration_SparkPull(t *testing.T) {
	f := newIntegrationFixture(t)

	// The fixture is wired with an unreachable mock addr; spark_pull will
	// fail at the HTTPS dial step, which exercises the full host-function
	// branch including registry lookup, capability check, and Pull invocation.
	// Sign convention: errors return negative; -6 == sparkErrInternal.
	res := f.invokeRoute(t, "GET", "/spark-pull", "")
	if string(res.Body) != "-6" {
		t.Errorf("body: got %q, want -6 (sparkErrInternal)", res.Body)
	}
}

func TestIntegration_SparkPullNoCapability(t *testing.T) {
	f := newIntegrationFixture(t)
	cfgNoCap := *f.cfg
	cfgNoCap.WritesSparkKV = false
	res := f.invokeWithCfg(t, &cfgNoCap, "GET", "/spark-pull", "")
	// -9 == sparkErrNoCapab.
	if string(res.Body) != "-9" {
		t.Errorf("body: got %q, want -9 (sparkErrNoCapab)", res.Body)
	}
}

// --- Plasma -----------------------------------------------------------------

func TestIntegration_PlasmaSetGet(t *testing.T) {
	f := newIntegrationFixture(t)

	res := f.invokeRoute(t, "GET", "/plasma-set", "")
	if string(res.Body) != "set-ok" {
		t.Errorf("set body: got %q, want set-ok", res.Body)
	}

	val, ok := f.plasmaStore.Get("flare.test", "pk1")
	if !ok || string(val) != "pv1" {
		t.Errorf("plasma store: ok=%v val=%q", ok, val)
	}

	res = f.invokeRoute(t, "GET", "/plasma-get", "")
	if string(res.Body) != "pv1" {
		t.Errorf("get body: got %q, want pv1", res.Body)
	}
}

func TestIntegration_PlasmaDelete(t *testing.T) {
	f := newIntegrationFixture(t)
	if err := f.plasmaStore.Set("flare.test", "pk1", []byte("pv1")); err != nil {
		t.Fatalf("seed: %v", err)
	}

	res := f.invokeRoute(t, "GET", "/plasma-delete", "")
	if string(res.Body) != "del-ok" {
		t.Errorf("body: got %q, want del-ok", res.Body)
	}
	if _, ok := f.plasmaStore.Get("flare.test", "pk1"); ok {
		t.Error("expected key removed")
	}
}

func TestIntegration_PlasmaList(t *testing.T) {
	f := newIntegrationFixture(t)
	_ = f.plasmaStore.Set("flare.test", "k1", []byte("v"))
	_ = f.plasmaStore.Set("flare.test", "k2", []byte("v"))

	res := f.invokeRoute(t, "GET", "/plasma-list", "")
	var keys []string
	if err := json.Unmarshal(res.Body, &keys); err != nil {
		t.Fatalf("unmarshal: %v body=%q", err, res.Body)
	}
	if len(keys) != 2 {
		t.Errorf("got %d keys, want 2", len(keys))
	}
}

func TestIntegration_PlasmaListEmpty(t *testing.T) {
	// Fresh fixture, no plasma writes — ListKeys returns nil and the host
	// function normalises it to an empty slice.
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/plasma-list", "")
	if string(res.Body) != "[]" {
		t.Errorf("body: got %q, want []", res.Body)
	}
}

func TestIntegration_SparkListEmpty(t *testing.T) {
	// Fresh fixture, no spark writes — ListKeys returns nil, normalised.
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/spark-list", "")
	if string(res.Body) != "[]" {
		t.Errorf("body: got %q, want []", res.Body)
	}
}

func TestIntegration_PlasmaIncrement(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/plasma-inc", "")
	if string(res.Body) != "7" {
		t.Errorf("body: got %q, want 7", res.Body)
	}
}

func TestIntegration_PlasmaDecrement(t *testing.T) {
	f := newIntegrationFixture(t)
	if _, err := f.plasmaStore.Increment("flare.test", "counter", 10); err != nil {
		t.Fatalf("seed: %v", err)
	}

	res := f.invokeRoute(t, "GET", "/plasma-dec", "")
	if string(res.Body) != "7" {
		t.Errorf("body: got %q, want 7", res.Body)
	}
}

func TestIntegration_PlasmaNoCapability(t *testing.T) {
	f := newIntegrationFixture(t)
	cfgNoCap := *f.cfg
	cfgNoCap.WritesPlasmaKV = false

	res := f.invokeWithCfg(t, &cfgNoCap, "GET", "/plasma-no-cap", "")
	// '5' = plasmaErrNoCapab.
	if string(res.Body) != "5" {
		t.Errorf("body: got %q, want 5 (plasmaErrNoCapab)", res.Body)
	}
}

// --- Secrets ----------------------------------------------------------------

func TestIntegration_SecretAllowed(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/secret-get", "")
	if string(res.Body) != "supersecret" {
		t.Errorf("body: got %q, want supersecret", res.Body)
	}
}

func TestIntegration_SecretDenied(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/secret-denied", "")
	if string(res.Body) != "DENIED" {
		t.Errorf("body: got %q, want DENIED", res.Body)
	}
}

// --- Snowflake --------------------------------------------------------------

func TestIntegration_SnowflakeID(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/snowflake", "")
	// Snowflake IDs are non-empty numeric strings.
	if len(res.Body) < 4 {
		t.Errorf("body too short: %q", res.Body)
	}
}

// --- Edge ops: crypto -------------------------------------------------------

func TestIntegration_CryptoHash(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/crypto-hash", "")
	// SHA-256 of "hello" hex-encoded should appear in body.
	want := "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
	if !strings.Contains(strings.ToLower(string(res.Body)), want) {
		t.Errorf("body: got %q, want to contain sha256 of 'hello'", res.Body)
	}
}

func TestIntegration_CryptoHMAC(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/crypto-hmac", "")
	if len(res.Body) < 16 {
		t.Errorf("body too short: %q", res.Body)
	}
}

func TestIntegration_CryptoJWT(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/crypto-jwt", "")
	// JWT format: three base64url segments separated by dots.
	if strings.Count(string(res.Body), ".") != 2 {
		t.Errorf("body: got %q, want JWT-formatted token", res.Body)
	}
}

func TestIntegration_CryptoEncryptAES(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/crypto-aes-encrypt", "")
	if len(res.Body) < 8 {
		t.Errorf("body too short: %q", res.Body)
	}
}

func TestIntegration_CryptoRandomBytes(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/crypto-random", "")
	// 16 bytes hex-encoded → 32 chars (or raw 16 bytes — depends on impl).
	if len(res.Body) < 16 {
		t.Errorf("body too short: %q", res.Body)
	}
}

// --- Edge ops: encoding -----------------------------------------------------

func TestIntegration_EncodingBase64(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/enc-base64", "")
	if string(res.Body) != "aGVsbG8=" {
		t.Errorf("body: got %q, want aGVsbG8=", res.Body)
	}
}

func TestIntegration_EncodingBase64Decode(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/enc-base64-decode", "")
	if string(res.Body) != "hello" {
		t.Errorf("body: got %q, want hello", res.Body)
	}
}

func TestIntegration_EncodingHex(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/enc-hex", "")
	if string(res.Body) != "616263" {
		t.Errorf("body: got %q, want 616263", res.Body)
	}
}

func TestIntegration_EncodingHexDecode(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/enc-hex-decode", "")
	if string(res.Body) != "abc" {
		t.Errorf("body: got %q, want abc", res.Body)
	}
}

func TestIntegration_EncodingURL(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/enc-url", "")
	if !strings.Contains(string(res.Body), "hello") {
		t.Errorf("body: got %q, want to contain hello", res.Body)
	}
}

func TestIntegration_EncodingURLDecode(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/enc-url-decode", "")
	if string(res.Body) != "hello world" {
		t.Errorf("body: got %q, want hello world", res.Body)
	}
}

// --- Edge ops: IDs ----------------------------------------------------------

func TestIntegration_IDUUID(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/id-uuid", "")
	// UUID v4: 36 chars including hyphens.
	if len(res.Body) < 32 {
		t.Errorf("body too short for UUID: %q", res.Body)
	}
}

func TestIntegration_IDULID(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/id-ulid", "")
	if len(res.Body) < 16 {
		t.Errorf("body too short for ULID: %q", res.Body)
	}
}

func TestIntegration_IDNanoid(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/id-nanoid", "")
	if len(res.Body) < 16 {
		t.Errorf("body too short for nanoid: %q", res.Body)
	}
}

func TestIntegration_IDKSUID(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/id-ksuid", "")
	if len(res.Body) < 16 {
		t.Errorf("body too short for KSUID: %q", res.Body)
	}
}

func TestIntegration_IDSnowflake(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/id-snowflake", "")
	if len(res.Body) < 4 {
		t.Errorf("body too short for snowflake: %q", res.Body)
	}
}

// --- Edge ops: timestamp ----------------------------------------------------

func TestIntegration_Timestamp(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/timestamp", "")
	if len(res.Body) < 4 {
		t.Errorf("body too short: %q", res.Body)
	}
}

// --- Beam fetch (expects error response from host) --------------------------

func TestIntegration_BeamFetch(t *testing.T) {
	f := newIntegrationFixture(t)
	// The fixture URL is http:// which beam rejects (HTTPS only). The host
	// function returns 0 (no ptr/len) on error — fixture writes a default
	// empty body. The point is exercising registerBeamFetch's error path.
	res := f.invokeRoute(t, "GET", "/beam-fetch", "")
	// No assertion on body — the host function explicitly returns 0 on error
	// so the guest sees an empty result. This test exists for coverage of
	// the error branch.
	_ = res
}

// --- Spark noop (read miss) -------------------------------------------------

func TestIntegration_SparkNoop(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/spark-noop", "")
	if string(res.Body) != "noop" {
		t.Errorf("body: got %q, want noop", res.Body)
	}
}

// --- WebSocket dispatch -----------------------------------------------------

func TestIntegration_WSOpenDispatch(t *testing.T) {
	f := newIntegrationFixture(t)

	var sent atomic.Value
	sendFn := func(data []byte) error {
		buf := make([]byte, len(data))
		copy(buf, data)
		sent.Store(buf)
		return nil
	}

	err := DispatchEvent(context.Background(), f.rt, f.cfg.Name, WSEvent{
		ConnID:   "conn-42",
		Type:     WSEventOpen,
		SendFunc: sendFn,
	})
	if err != nil {
		t.Fatalf("dispatch ws_open: %v", err)
	}

	got, ok := sent.Load().([]byte)
	if !ok {
		t.Fatal("expected ws_send to be called")
	}
	if !strings.HasPrefix(string(got), "open:") {
		t.Errorf("ws send: got %q, want prefix open:", got)
	}
}

func TestIntegration_WSMessageEcho(t *testing.T) {
	f := newIntegrationFixture(t)

	var sent atomic.Value
	sendFn := func(data []byte) error {
		buf := make([]byte, len(data))
		copy(buf, data)
		sent.Store(buf)
		return nil
	}

	err := DispatchEvent(context.Background(), f.rt, f.cfg.Name, WSEvent{
		ConnID:   "conn-1",
		Type:     WSEventMessage,
		Data:     []byte("ping"),
		SendFunc: sendFn,
	})
	if err != nil {
		t.Fatalf("dispatch ws_message: %v", err)
	}

	got, _ := sent.Load().([]byte)
	if string(got) != "echo:ping" {
		t.Errorf("ws send: got %q, want echo:ping", got)
	}
}

// TestIntegration_WSDispatchPropagatesUpgradeRequest is the regression test
// for Bug 1: when a WS Flare calls req_method/req_url/req_header_get from
// inside ws_open/ws_message/ws_close, the host must serve values from the
// original HTTP upgrade request — not empty strings.
//
// The test_flare fixture's ws_open captures these values and embeds them in
// its ws_send buffer; we assert the buffer round-trips them faithfully.
func TestIntegration_WSDispatchPropagatesUpgradeRequest(t *testing.T) {
	f := newIntegrationFixture(t)

	var sent atomic.Value
	sendFn := func(data []byte) error {
		buf := make([]byte, len(data))
		copy(buf, data)
		sent.Store(buf)
		return nil
	}

	hdr := http.Header{}
	hdr.Set("X-Test", "card-001-token")

	err := DispatchEvent(context.Background(), f.rt, f.cfg.Name, WSEvent{
		ConnID:   "conn-ws-1",
		Type:     WSEventOpen,
		Method:   "GET",
		URL:      "/ws/CARD-001",
		Headers:  hdr,
		SendFunc: sendFn,
	})
	if err != nil {
		t.Fatalf("dispatch ws_open: %v", err)
	}

	got, ok := sent.Load().([]byte)
	if !ok {
		t.Fatal("expected ws_send to be called")
	}

	s := string(got)
	wantSubs := []string{
		"open:conn-ws-1",
		"|m=GET",
		"|u=/ws/CARD-001",
		"|h=card-001-token",
	}
	for _, sub := range wantSubs {
		if !strings.Contains(s, sub) {
			t.Errorf("ws_send buffer missing %q\n  got: %q", sub, s)
		}
	}
}

// TestIntegration_WSSessionPropagatesUpgradeRequest verifies the WSSession
// path: HandleEvent should fill in Method/URL/Headers from the session's
// captured upgrade-request fields when the caller doesn't supply them. This
// is the path the production WSRouter takes (serveFlare → NewWSSession →
// HandleEvent with bare-minimum WSEvent).
func TestIntegration_WSSessionPropagatesUpgradeRequest(t *testing.T) {
	f := newIntegrationFixture(t)

	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 100})
	hdr := http.Header{}
	hdr.Set("X-Test", "session-token")

	sess, err := NewWSSession(WSSessionConfig{
		ConnID:      "conn-sess-1",
		Domain:      f.cfg.Domain,
		FlareName:   f.cfg.Name,
		Runtime:     f.rt,
		ConnMgr:     mgr,
		FlareConfig: f.cfg,
		Method:      "GET",
		URL:         "/ws/CARD-002",
		Headers:     hdr,
	})
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer sess.Close()

	var sent atomic.Value
	sendFn := func(data []byte) error {
		buf := make([]byte, len(data))
		copy(buf, data)
		sent.Store(buf)
		return nil
	}

	// Bare event — Method/URL/Headers must be populated from the session.
	err = sess.HandleEvent(context.Background(), WSEvent{
		Type:     WSEventOpen,
		SendFunc: sendFn,
	})
	if err != nil {
		t.Fatalf("HandleEvent: %v", err)
	}

	got, ok := sent.Load().([]byte)
	if !ok {
		t.Fatal("expected ws_send to be called")
	}

	s := string(got)
	wantSubs := []string{
		"open:conn-sess-1",
		"|m=GET",
		"|u=/ws/CARD-002",
		"|h=session-token",
	}
	for _, sub := range wantSubs {
		if !strings.Contains(s, sub) {
			t.Errorf("ws_send buffer missing %q\n  got: %q", sub, s)
		}
	}
}

func TestIntegration_WSCloseDispatch(t *testing.T) {
	f := newIntegrationFixture(t)

	err := DispatchEvent(context.Background(), f.rt, f.cfg.Name, WSEvent{
		ConnID:    "conn-1",
		Type:      WSEventClose,
		CloseCode: 1000,
	})
	if err != nil {
		t.Fatalf("dispatch ws_close: %v", err)
	}
}

func TestIntegration_WSDispatchNonWSFlare(t *testing.T) {
	f := newIntegrationFixture(t)

	// Build a sibling flare with WS disabled.
	limits := DefaultResourceLimits()
	limits.MaxDurationMS = 5000
	cfg := &FlareConfig{
		Name:              "non-ws-flare",
		Domain:            "flare.test",
		Enabled:           true,
		WasmBytes:         loadTestFlare(t),
		Limits:            limits,
		Routes:            []FlareRoute{{Path: "/*", Method: "*"}},
		RequiresWebSocket: false,
	}
	if err := f.rt.LoadModule(context.Background(), cfg); err != nil {
		t.Fatalf("load: %v", err)
	}

	err := DispatchEvent(context.Background(), f.rt, "non-ws-flare", WSEvent{Type: WSEventOpen})
	if err != ErrWSNotSupported {
		t.Fatalf("expected ErrWSNotSupported, got %v", err)
	}
}

// --- Middleware integration -------------------------------------------------

func TestIntegration_MiddlewareRespond(t *testing.T) {
	f := newIntegrationFixture(t)

	store := NewFlareStore()
	store.SetFlare(f.cfg)

	mw := NewMiddleware(f.rt, store, "edge-test", nil)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("next should not be called for Respond action")
	})
	handler := mw.Handler(next)

	req := newServerRequest("GET", "/respond", "flare.test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Errorf("status: got %d, want 200", rec.Code)
	}
	if rec.Body.String() != "ok" {
		t.Errorf("body: got %q, want ok", rec.Body.String())
	}
	if rec.Header().Get("X-Test") != "hello" {
		t.Errorf("X-Test header: got %q, want hello", rec.Header().Get("X-Test"))
	}
}

func TestIntegration_MiddlewarePassThrough(t *testing.T) {
	f := newIntegrationFixture(t)

	store := NewFlareStore()
	store.SetFlare(f.cfg)

	called := false
	mw := NewMiddleware(f.rt, store, "edge-test", nil)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusTeapot)
	})
	handler := mw.Handler(next)

	req := newServerRequest("GET", "/passthrough", "flare.test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !called {
		t.Error("expected next to be called for PassThrough action")
	}
	if rec.Code != http.StatusTeapot {
		t.Errorf("status: got %d, want 418", rec.Code)
	}
}

func TestIntegration_MiddlewareNoMatch(t *testing.T) {
	store := NewFlareStore()
	rt, err := NewRuntime(RuntimeConfig{})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	mw := NewMiddleware(rt, store, "edge-test", nil)
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	})
	handler := mw.Handler(next)

	req := newServerRequest("GET", "/anything", "other.test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !called {
		t.Error("expected next to be called when no flare matches")
	}
}

func TestIntegration_MiddlewareDisabledFlare(t *testing.T) {
	f := newIntegrationFixture(t)

	disabled := *f.cfg
	disabled.Enabled = false
	store := NewFlareStore()
	store.SetFlare(&disabled)

	mw := NewMiddleware(f.rt, store, "edge-test", nil)
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	})
	handler := mw.Handler(next)

	req := newServerRequest("GET", "/respond", "flare.test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !called {
		t.Error("expected next to be called for disabled flare")
	}
}

// --- Edge-case host-function branches ---------------------------------------

func TestIntegration_SparkTooBig(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/spark-too-big", "")
	// '2' = sparkErrTooLarge.
	if string(res.Body) != "2" {
		t.Errorf("body: got %q, want 2 (sparkErrTooLarge)", res.Body)
	}
}

func TestIntegration_SparkInvalidTTL(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/spark-invalid-ttl", "")
	// '1' = sparkErrInvalidTTL.
	if string(res.Body) != "1" {
		t.Errorf("body: got %q, want 1 (sparkErrInvalidTTL)", res.Body)
	}
}

func TestIntegration_SparkGetBadKey(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/spark-get-bad-key", "")
	if string(res.Body) != "miss" {
		t.Errorf("body: got %q, want miss", res.Body)
	}
}

func TestIntegration_SparkDeleteBadKey(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/spark-delete-bad-key", "")
	if string(res.Body) != "deleted" {
		t.Errorf("body: got %q, want deleted", res.Body)
	}
}

func TestIntegration_SparkDeleteNoCapability(t *testing.T) {
	f := newIntegrationFixture(t)
	cfgNoCap := *f.cfg
	cfgNoCap.WritesSparkKV = false
	res := f.invokeWithCfg(t, &cfgNoCap, "GET", "/spark-delete-no-cap", "")
	if string(res.Body) != "deleted" {
		t.Errorf("body: got %q, want deleted", res.Body)
	}
}

func TestIntegration_SparkPullBadKeys(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/spark-pull-bad-keys", "")
	// -8 == sparkErrBadKey.
	if string(res.Body) != "-8" {
		t.Errorf("body: got %q, want -8 (sparkErrBadKey)", res.Body)
	}
}

func TestIntegration_SparkPullEmpty(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/spark-pull-empty", "")
	// Empty key list is a success (0 keys migrated), not an error.
	if string(res.Body) != "0" {
		t.Errorf("body: got %q, want 0", res.Body)
	}
}

func TestIntegration_SparkPullSelf(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/spark-pull-self", "")
	// -8 == sparkErrBadKey (origin == self node id).
	if string(res.Body) != "-8" {
		t.Errorf("body: got %q, want -8 (sparkErrBadKey)", res.Body)
	}
}

func TestIntegration_SparkPullUnknown(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/spark-pull-unknown", "")
	// -5 == sparkErrNotAvail (registry returns no addr).
	if string(res.Body) != "-5" {
		t.Errorf("body: got %q, want -5 (sparkErrNotAvail)", res.Body)
	}
}

// TestIntegration_SparkPullSuccess verifies the sign convention's success
// path: a working remote node returns a positive non-zero count of migrated
// keys. Pairs with the negative-return error tests above to lock down the
// "non-negative = count, negative = error" contract end-to-end through the
// host function and Rust dispatcher.
func TestIntegration_SparkPullSuccess(t *testing.T) {
	mockRemote := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := spark.MigrateResponse{
			SourceNode: "remote-node",
			Entries: map[string]spark.MigrateEntryResponse{
				"sk1": {
					Value:            "cmVtb3RlLXZhbHVl", // base64("remote-value")
					ExpiresAt:        9_999_999_999,
					TTLRemainingSecs: 3600,
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	ts := httptest.NewTLSServer(mockRemote)
	defer ts.Close()

	addr := strings.TrimPrefix(ts.URL, "https://")
	clientTLS := ts.Client().Transport.(*http.Transport).TLSClientConfig

	dir := t.TempDir()
	sparkStore, err := spark.Open(filepath.Join(dir, "spark.db"), spark.WithMinTTL(1))
	if err != nil {
		t.Fatalf("open spark: %v", err)
	}
	t.Cleanup(func() { sparkStore.Close() })

	plasmaStore := plasma.NewStore(plasma.StoreConfig{NodeID: "edge-test"})

	snowflake, err := edgeops.NewSnowflakeGenerator(1)
	if err != nil {
		t.Fatalf("snowflake: %v", err)
	}

	registry := &mockEdgeRegistry{
		addrs: map[string]string{"other-node": addr},
	}

	rt, err := NewRuntime(RuntimeConfig{})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	rt.SetHostAPIConfig(HostAPIConfig{
		BeamClient:    beam.NewClient(beam.Config{}),
		Snowflake:     snowflake,
		SparkStore:    sparkStore,
		PlasmaStore:   plasmaStore,
		EdgeRegistry:  registry,
		NodeID:        "edge-test",
		PullTLSConfig: clientTLS,
	})

	limits := DefaultResourceLimits()
	limits.MaxDurationMS = 5000
	cfg := &FlareConfig{
		Name:          "test-flare-pull-success",
		Domain:        "flare.test",
		Mode:          FlareModeIntercept,
		Enabled:       true,
		WasmBytes:     loadTestFlare(t),
		WritesSparkKV: true,
		Limits:        limits,
		Routes:        []FlareRoute{{Path: "/*", Method: "*"}},
	}
	if err := rt.LoadModule(context.Background(), cfg); err != nil {
		t.Fatalf("LoadModule: %v", err)
	}

	f := &integrationFixture{rt: rt, cfg: cfg}
	res := f.invokeRoute(t, "GET", "/spark-pull", "")

	// Sign convention: positive non-zero return is the count of migrated keys.
	if string(res.Body) != "1" {
		t.Errorf("body: got %q, want 1 (one key migrated)", res.Body)
	}

	// Confirm the value actually landed in the local store.
	val, _, found := sparkStore.GetWithTTL("flare.test", "sk1")
	if !found {
		t.Fatal("sk1 not found in local spark store after pull")
	}
	if string(val) != "remote-value" {
		t.Errorf("local sk1 value: got %q, want remote-value", val)
	}
}

func TestIntegration_PlasmaTooBig(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/plasma-too-big", "")
	// '3' = plasmaErrTooLarge.
	if string(res.Body) != "3" {
		t.Errorf("body: got %q, want 3 (plasmaErrTooLarge)", res.Body)
	}
}

func TestIntegration_PlasmaBadKey(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/plasma-bad-key", "")
	// '4' = plasmaErrBadKey.
	if string(res.Body) != "4" {
		t.Errorf("body: got %q, want 4 (plasmaErrBadKey)", res.Body)
	}
}

func TestIntegration_PlasmaDeleteBadKey(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/plasma-delete-bad-key", "")
	// '4' = plasmaErrBadKey.
	if string(res.Body) != "4" {
		t.Errorf("body: got %q, want 4 (plasmaErrBadKey)", res.Body)
	}
}

func TestIntegration_PlasmaDeleteNoCapability(t *testing.T) {
	f := newIntegrationFixture(t)
	cfgNoCap := *f.cfg
	cfgNoCap.WritesPlasmaKV = false
	res := f.invokeWithCfg(t, &cfgNoCap, "GET", "/plasma-delete-no-cap", "")
	// '5' = plasmaErrNoCapab.
	if string(res.Body) != "5" {
		t.Errorf("body: got %q, want 5 (plasmaErrNoCapab)", res.Body)
	}
}

func TestIntegration_PlasmaIncBadKey(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/plasma-inc-bad-key", "")
	if string(res.Body) != "miss" {
		t.Errorf("body: got %q, want miss", res.Body)
	}
}

func TestIntegration_PlasmaDecNoCap(t *testing.T) {
	f := newIntegrationFixture(t)
	cfgNoCap := *f.cfg
	cfgNoCap.WritesPlasmaKV = false
	res := f.invokeWithCfg(t, &cfgNoCap, "GET", "/plasma-dec-no-cap", "")
	if string(res.Body) != "miss" {
		t.Errorf("body: got %q, want miss", res.Body)
	}
}

func TestIntegration_PlasmaGetBadKey(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/plasma-get-bad-key", "")
	if string(res.Body) != "miss" {
		t.Errorf("body: got %q, want miss", res.Body)
	}
}

func TestIntegration_CryptoRandomDefaultLength(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/crypto-random-default", "")
	if string(res.Body) != "got" {
		t.Errorf("body: got %q, want got", res.Body)
	}
}

func TestIntegration_CryptoRandomCappedLength(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/crypto-random-cap", "")
	if string(res.Body) != "got" {
		t.Errorf("body: got %q, want got", res.Body)
	}
}

func TestIntegration_CryptoAESDecryptBad(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/crypto-aes-decrypt-bad", "")
	if string(res.Body) != "empty" {
		t.Errorf("body: got %q, want empty", res.Body)
	}
}

func TestIntegration_IDNanoidExplicitLength(t *testing.T) {
	f := newIntegrationFixture(t)
	res := f.invokeRoute(t, "GET", "/id-nanoid-len", "")
	if len(res.Body) < 4 {
		t.Errorf("body too short: %q", res.Body)
	}
}

// --- Minimal runtime: nil host stores ---------------------------------------

// minimalFixture loads the same wasm module against a runtime with no
// SparkStore / PlasmaStore / Secrets / Snowflake / EdgeRegistry wired. Each
// host function should hit its early-return branch and respond with empty.
func newMinimalFixture(t *testing.T) *integrationFixture {
	t.Helper()

	rt, err := NewRuntime(RuntimeConfig{})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	// No stores, no snowflake, no secrets, no registry — every host fn
	// hits its `cfg.X == nil` branch.
	rt.SetHostAPIConfig(HostAPIConfig{NodeID: "minimal"})

	limits := DefaultResourceLimits()
	limits.MaxDurationMS = 5000

	cfg := &FlareConfig{
		Name:           "minimal-flare",
		Domain:         "min.test",
		Enabled:        true,
		WasmBytes:      loadTestFlare(t),
		WritesSparkKV:  true,
		WritesPlasmaKV: true,
		AllowedSecrets: []string{"api-key"},
		Limits:         limits,
		Routes:         []FlareRoute{{Path: "/*", Method: "*"}},
	}
	if err := rt.LoadModule(context.Background(), cfg); err != nil {
		t.Fatalf("LoadModule: %v", err)
	}

	return &integrationFixture{
		rt:  rt,
		cfg: cfg,
	}
}

func TestMinimal_SparkNoStore(t *testing.T) {
	f := newMinimalFixture(t)
	// '5' = sparkErrNotAvail (cfg.SparkStore == nil).
	res := f.invokeRoute(t, "GET", "/spark-set", "")
	if string(res.Body) != "set-err" {
		t.Errorf("body: got %q, want set-err", res.Body)
	}
}

func TestMinimal_SparkGetNoStore(t *testing.T) {
	f := newMinimalFixture(t)
	res := f.invokeRoute(t, "GET", "/spark-get", "")
	if string(res.Body) != "miss" {
		t.Errorf("body: got %q, want miss", res.Body)
	}
}

func TestMinimal_SparkListNoStore(t *testing.T) {
	f := newMinimalFixture(t)
	res := f.invokeRoute(t, "GET", "/spark-list", "")
	if len(res.Body) != 0 {
		t.Errorf("body: got %q, want empty", res.Body)
	}
}

func TestMinimal_SparkPullNoStore(t *testing.T) {
	f := newMinimalFixture(t)
	// Without EdgeRegistry, pull returns -sparkErrNotAvail (-5).
	res := f.invokeRoute(t, "GET", "/spark-pull", "")
	if string(res.Body) != "-5" {
		t.Errorf("body: got %q, want -5 (sparkErrNotAvail)", res.Body)
	}
}

func TestMinimal_SparkDeleteNoStore(t *testing.T) {
	f := newMinimalFixture(t)
	res := f.invokeRoute(t, "GET", "/spark-delete", "")
	if string(res.Body) != "deleted" {
		t.Errorf("body: got %q, want deleted", res.Body)
	}
}

func TestMinimal_PlasmaNoStore(t *testing.T) {
	f := newMinimalFixture(t)
	res := f.invokeRoute(t, "GET", "/plasma-set", "")
	if string(res.Body) != "set-err" {
		t.Errorf("body: got %q, want set-err", res.Body)
	}
}

func TestMinimal_PlasmaGetNoStore(t *testing.T) {
	f := newMinimalFixture(t)
	res := f.invokeRoute(t, "GET", "/plasma-get", "")
	if len(res.Body) != 0 {
		t.Errorf("body: got %q, want empty", res.Body)
	}
}

func TestMinimal_PlasmaIncrementNoStore(t *testing.T) {
	f := newMinimalFixture(t)
	res := f.invokeRoute(t, "GET", "/plasma-inc", "")
	if string(res.Body) != "empty" {
		t.Errorf("body: got %q, want empty", res.Body)
	}
}

func TestMinimal_PlasmaDecrementNoStore(t *testing.T) {
	f := newMinimalFixture(t)
	res := f.invokeRoute(t, "GET", "/plasma-dec", "")
	if string(res.Body) != "empty" {
		t.Errorf("body: got %q, want empty", res.Body)
	}
}

func TestMinimal_PlasmaListNoStore(t *testing.T) {
	f := newMinimalFixture(t)
	res := f.invokeRoute(t, "GET", "/plasma-list", "")
	if len(res.Body) != 0 {
		t.Errorf("body: got %q, want empty", res.Body)
	}
}

func TestMinimal_PlasmaDeleteNoStore(t *testing.T) {
	f := newMinimalFixture(t)
	res := f.invokeRoute(t, "GET", "/plasma-delete", "")
	if string(res.Body) != "del-err" {
		t.Errorf("body: got %q, want del-err", res.Body)
	}
}

func TestMinimal_SecretNoSecretsConfigured(t *testing.T) {
	f := newMinimalFixture(t)
	res := f.invokeRoute(t, "GET", "/secret-get", "")
	if string(res.Body) != "DENIED" {
		t.Errorf("body: got %q, want DENIED", res.Body)
	}
}

func TestMinimal_SnowflakeNoGenerator(t *testing.T) {
	f := newMinimalFixture(t)
	res := f.invokeRoute(t, "GET", "/snowflake", "")
	if len(res.Body) != 0 {
		t.Errorf("body: got %q, want empty", res.Body)
	}
}

func TestMinimal_BeamNoClient(t *testing.T) {
	f := newMinimalFixture(t)
	res := f.invokeRoute(t, "GET", "/beam-fetch", "")
	// Beam not configured returns 0 ptr/len; Rust falls back to empty.
	_ = res
}

func TestMinimal_CryptoHMACNoSecrets(t *testing.T) {
	f := newMinimalFixture(t)
	res := f.invokeRoute(t, "GET", "/crypto-hmac", "")
	if len(res.Body) != 0 {
		t.Errorf("body: got %q, want empty", res.Body)
	}
}

func TestMinimal_CryptoJWTNoSecrets(t *testing.T) {
	f := newMinimalFixture(t)
	res := f.invokeRoute(t, "GET", "/crypto-jwt", "")
	if len(res.Body) != 0 {
		t.Errorf("body: got %q, want empty", res.Body)
	}
}

func TestMinimal_CryptoEncryptAESNoSecrets(t *testing.T) {
	f := newMinimalFixture(t)
	res := f.invokeRoute(t, "GET", "/crypto-aes-encrypt", "")
	if len(res.Body) != 0 {
		t.Errorf("body: got %q, want empty", res.Body)
	}
}

func TestMinimal_IDSnowflakeNoGenerator(t *testing.T) {
	f := newMinimalFixture(t)
	res := f.invokeRoute(t, "GET", "/id-snowflake", "")
	if len(res.Body) != 0 {
		t.Errorf("body: got %q, want empty", res.Body)
	}
}

func TestIntegration_MiddlewareSparkNodeHeader(t *testing.T) {
	f := newIntegrationFixture(t)

	store := NewFlareStore()
	store.SetFlare(f.cfg)

	mw := NewMiddleware(f.rt, store, "edge-test", nil)
	handler := mw.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	req := newServerRequest("GET", "/spark-set", "flare.test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Header().Get("X-Spark-Node") != "edge-test" {
		t.Errorf("X-Spark-Node: got %q, want edge-test", rec.Header().Get("X-Spark-Node"))
	}
}
