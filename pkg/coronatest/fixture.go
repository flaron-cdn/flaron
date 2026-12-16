package coronatest

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/beam"
	"github.com/flaron-cdn/flaron/internal/corona"
	"github.com/flaron-cdn/flaron/internal/edgeops"
	"github.com/flaron-cdn/flaron/internal/plasma"
	"github.com/flaron-cdn/flaron/internal/secrets"
	"github.com/flaron-cdn/flaron/internal/spark"
)

// Fixture is a self-contained Corona test environment. It owns a Runtime,
// compiled FlareConfig, and supporting stores. All resources are cleaned up
// via t.Cleanup — callers never need manual teardown.
type Fixture struct {
	Runtime     *corona.Runtime
	Config      *corona.FlareConfig
	SparkStore  *spark.Store
	PlasmaStore *plasma.Store
	Secrets     secrets.Reader
	Registry    corona.EdgeRegistry
	Snowflake   *edgeops.SnowflakeGenerator
}

// FixtureOption configures a Fixture via functional options.
type FixtureOption func(*fixtureConfig)

type fixtureConfig struct {
	wasmBytes   []byte
	flareCfg    *corona.FlareConfig
	secrets     secrets.Reader
	registry    corona.EdgeRegistry
	sparkStore  *spark.Store
	plasmaStore *plasma.Store
	beamClient  beam.Fetcher
	nodeID      string
	domain      string
}

// WithWasm supplies the compiled Wasm bytes to load. Required unless
// WithFlareConfig provides a config that already has WasmBytes set.
func WithWasm(wasmBytes []byte) FixtureOption {
	return func(c *fixtureConfig) { c.wasmBytes = wasmBytes }
}

// WithFlareConfig supplies the full FlareConfig. Any field set here
// overrides the defaults (Enabled, Routes, Limits, etc.). WasmBytes from
// this config take precedence over WithWasm when both are provided.
func WithFlareConfig(cfg corona.FlareConfig) FixtureOption {
	return func(c *fixtureConfig) { c.flareCfg = &cfg }
}

// WithSecrets provides a flat per-domain secrets map scoped to the
// fixture's domain. For multi-domain scenarios use WithSecretsReader.
func WithSecrets(secrets map[string]string) FixtureOption {
	return func(c *fixtureConfig) {
		c.secrets = NewMockSecretsFlat(c.domain, secrets)
	}
}

// WithSecretsReader provides a fully custom secrets.Reader.
func WithSecretsReader(r secrets.Reader) FixtureOption {
	return func(c *fixtureConfig) { c.secrets = r }
}

// WithEdgeRegistry provides a mock edge-node registry for spark_pull tests.
func WithEdgeRegistry(reg corona.EdgeRegistry) FixtureOption {
	return func(c *fixtureConfig) { c.registry = reg }
}

// WithSparkStore injects an existing Spark store instead of creating a
// temp one. The caller owns its lifecycle.
func WithSparkStore(store *spark.Store) FixtureOption {
	return func(c *fixtureConfig) { c.sparkStore = store }
}

// WithPlasmaStore injects an existing Plasma store instead of creating one.
func WithPlasmaStore(store *plasma.Store) FixtureOption {
	return func(c *fixtureConfig) { c.plasmaStore = store }
}

// WithNodeID sets the node identifier stamped on spark/plasma writes and
// the X-Spark-Node response header. Defaults to "test-node".
func WithNodeID(id string) FixtureOption {
	return func(c *fixtureConfig) { c.nodeID = id }
}

// WithDomain sets the flare's domain for route matching and secret
// scoping. Defaults to "flare.test".
func WithDomain(d string) FixtureOption {
	return func(c *fixtureConfig) { c.domain = d }
}

// WithBeamClient provides a custom beam.Fetcher for tests that exercise
// beam_fetch. Accepts *beam.Client (production) or *coronatest.MockBeamClient
// (test) — anything implementing beam.Fetcher.
func WithBeamClient(bc beam.Fetcher) FixtureOption {
	return func(c *fixtureConfig) { c.beamClient = bc }
}

// NewFixture creates a ready-to-use Corona test environment. All temporary
// resources (spark DB, wazero cache) are cleaned up via t.Cleanup.
//
// At minimum, callers must provide Wasm bytes via WithWasm or WithFlareConfig:
//
//	f := coronatest.NewFixture(t, coronatest.WithWasm(myWasmBytes))
func NewFixture(t *testing.T, opts ...FixtureOption) *Fixture {
	t.Helper()

	cfg := &fixtureConfig{
		nodeID: "test-node",
		domain: "flare.test",
	}

	// Apply options in two passes: first set domain/nodeID so WithSecrets
	// can reference them, then apply the rest.
	for _, o := range opts {
		o(cfg)
	}
	// Re-apply WithSecrets-style options that read cfg.domain. This ensures
	// that WithDomain + WithSecrets order doesn't matter.
	for _, o := range opts {
		o(cfg)
	}

	// --- Spark ---
	if cfg.sparkStore == nil {
		dir := t.TempDir()
		s, err := spark.Open(filepath.Join(dir, "spark.db"), spark.WithMinTTL(1))
		if err != nil {
			t.Fatalf("coronatest: open spark: %v", err)
		}
		t.Cleanup(func() { s.Close() })
		cfg.sparkStore = s
	}

	// --- Plasma ---
	if cfg.plasmaStore == nil {
		cfg.plasmaStore = plasma.NewStore(plasma.StoreConfig{NodeID: cfg.nodeID})
	}

	// --- Snowflake ---
	snowflake, err := edgeops.NewSnowflakeGenerator(1)
	if err != nil {
		t.Fatalf("coronatest: snowflake: %v", err)
	}

	// --- Secrets ---
	if cfg.secrets == nil {
		cfg.secrets = NewMockSecretsFlat(cfg.domain, nil)
	}

	// --- Registry ---
	if cfg.registry == nil {
		cfg.registry = &MockEdgeRegistry{}
	}

	// --- Beam ---
	if cfg.beamClient == nil {
		cfg.beamClient = NewMockBeamClient()
	}

	// --- Runtime ---
	rt, err := corona.NewRuntime(corona.RuntimeConfig{})
	if err != nil {
		t.Fatalf("coronatest: NewRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	rt.SetHostAPIConfig(corona.HostAPIConfig{
		BeamClient:   cfg.beamClient,
		Secrets:      cfg.secrets,
		Snowflake:    snowflake,
		SparkStore:   cfg.sparkStore,
		PlasmaStore:  cfg.plasmaStore,
		EdgeRegistry: cfg.registry,
		NodeID:       cfg.nodeID,
	})

	// --- FlareConfig ---
	flareCfg := defaultFlareConfig(cfg)

	if err := rt.LoadModule(context.Background(), flareCfg); err != nil {
		t.Fatalf("coronatest: LoadModule: %v", err)
	}

	return &Fixture{
		Runtime:     rt,
		Config:      flareCfg,
		SparkStore:  cfg.sparkStore,
		PlasmaStore: cfg.plasmaStore,
		Secrets:     cfg.secrets,
		Registry:    cfg.registry,
		Snowflake:   snowflake,
	}
}

func defaultFlareConfig(cfg *fixtureConfig) *corona.FlareConfig {
	if cfg.flareCfg != nil {
		fc := *cfg.flareCfg
		if len(fc.WasmBytes) == 0 && len(cfg.wasmBytes) > 0 {
			fc.WasmBytes = cfg.wasmBytes
		}
		if fc.Name == "" {
			fc.Name = "test-flare"
		}
		if fc.Domain == "" {
			fc.Domain = cfg.domain
		}
		if fc.Limits == (corona.ResourceLimits{}) {
			fc.Limits = defaultLimits()
		}
		if len(fc.Routes) == 0 {
			fc.Routes = []corona.FlareRoute{{Path: "/*", Method: "*"}}
		}
		return &fc
	}

	limits := defaultLimits()
	return &corona.FlareConfig{
		Name:              "test-flare",
		Domain:            cfg.domain,
		Mode:              corona.FlareModeIntercept,
		Enabled:           true,
		WasmBytes:         cfg.wasmBytes,
		RequiresBody:      true,
		RequiresWebSocket: true,
		MaxWSConnections:  10,
		WritesSparkKV:     true,
		WritesPlasmaKV:    true,
		AllowedSecrets:    allSecretKeys(cfg.secrets, cfg.domain),
		Limits:            limits,
		Routes: []corona.FlareRoute{
			{Path: "/*", Method: "*"},
		},
	}
}

func defaultLimits() corona.ResourceLimits {
	l := corona.DefaultResourceLimits()
	l.MaxDurationMS = 5000
	return l
}

// allSecretKeys extracts the keys from a MockSecretsReader so the default
// FlareConfig's AllowedSecrets allowlist lets them through.
func allSecretKeys(r secrets.Reader, domain string) []string {
	if m, ok := r.(*MockSecretsReader); ok {
		return m.ListSecretKeys(domain)
	}
	return nil
}

// --- Invocation helpers -----------------------------------------------------

// Invoke runs the loaded Flare against a synthesised HTTP request and returns
// the ExecutionResult. The request is shaped to match what the production HTTP
// server delivers: relative URL, Host header set from the fixture's domain.
func (f *Fixture) Invoke(t *testing.T, method, path, body string) *corona.ExecutionResult {
	t.Helper()
	return f.InvokeWithConfig(t, f.Config, method, path, body)
}

// InvokeWithConfig is like Invoke but uses a caller-supplied FlareConfig.
// Useful for testing with a flipped capability flag without rebuilding the
// whole fixture.
func (f *Fixture) InvokeWithConfig(t *testing.T, cfg *corona.FlareConfig, method, path, body string) *corona.ExecutionResult {
	t.Helper()

	var br io.Reader
	if body != "" {
		br = strings.NewReader(body)
	}
	req := NewServerRequest(method, path, cfg.Domain, br)

	cf, ok := f.Runtime.GetModule(cfg.Name)
	if !ok {
		t.Fatalf("coronatest: module %q not loaded", cfg.Name)
	}

	ic, err := corona.NewInvocationContext(req, cfg)
	if err != nil {
		t.Fatalf("coronatest: NewInvocationContext: %v", err)
	}

	ctx := corona.WithInvocationContext(context.Background(), ic)
	result, err := cf.Invoke(ctx, req, ic)
	if err != nil {
		t.Fatalf("coronatest: invoke %s: %v", path, err)
	}
	return result
}

// InvokeRequest runs the loaded Flare against a caller-supplied *http.Request.
// Use this when you need to attach custom headers or otherwise shape the
// request beyond what Invoke / InvokeWithConfig allow (e.g. inbound HMAC
// signing). The request's Host should match the fixture's domain.
func (f *Fixture) InvokeRequest(t *testing.T, req *http.Request) *corona.ExecutionResult {
	t.Helper()
	return f.InvokeRequestWithConfig(t, f.Config, req)
}

// InvokeRequestWithConfig is like InvokeRequest but uses a caller-supplied
// FlareConfig.
func (f *Fixture) InvokeRequestWithConfig(t *testing.T, cfg *corona.FlareConfig, req *http.Request) *corona.ExecutionResult {
	t.Helper()

	cf, ok := f.Runtime.GetModule(cfg.Name)
	if !ok {
		t.Fatalf("coronatest: module %q not loaded", cfg.Name)
	}

	ic, err := corona.NewInvocationContext(req, cfg)
	if err != nil {
		t.Fatalf("coronatest: NewInvocationContext: %v", err)
	}

	ctx := corona.WithInvocationContext(context.Background(), ic)
	result, err := cf.Invoke(ctx, req, ic)
	if err != nil {
		t.Fatalf("coronatest: invoke %s: %v", req.URL.Path, err)
	}
	return result
}

// DispatchWSEvent dispatches a single WebSocket event (open / message / close)
// through the Corona runtime's event dispatcher.
func (f *Fixture) DispatchWSEvent(t *testing.T, event corona.WSEvent) error {
	t.Helper()
	return corona.DispatchEvent(context.Background(), f.Runtime, f.Config.Name, event)
}

// OriginResponse describes a synthetic upstream origin response. Passed to
// InvokeTransform so the helper can merge the flare's transform-mode output
// on top of a known baseline.
//
// Headers may be nil; the helper treats it as an empty map.
type OriginResponse struct {
	Status  int
	Headers http.Header
	Body    []byte
}

// TransformedResponse is the merged outcome of applying a flare's
// transform-mode output to an OriginResponse. Returned by InvokeTransform.
//
// The flare's raw ExecutionResult is preserved on Result so callers can
// assert on the un-merged action, status, headers, and body.
type TransformedResponse struct {
	// Status is the status the client should observe after the merge.
	Status int
	// Headers is the merged header map. Owned by the helper — safe to
	// mutate from tests without affecting the caller's origin.Headers.
	Headers http.Header
	// Body is the merged response body bytes.
	Body []byte
	// Result is the raw ExecutionResult returned by the flare. Use this
	// to assert on Action (e.g. that the flare returned Transform and
	// not Respond) or to inspect the un-merged Headers/Body/Status.
	Result *corona.ExecutionResult
	// StatusOverridden reports whether the flare explicitly called
	// resp_set_status during the invocation. When false the origin
	// status was preserved on Status.
	StatusOverridden bool
	// BodyReplaced reports whether the flare explicitly called
	// resp_body_set during the invocation. When false the origin body
	// was preserved on Body.
	BodyReplaced bool
}

// InvokeTransform runs the loaded flare against a synthesised HTTP request
// in transform mode and merges its output on top of the supplied origin
// response.
//
// This helper is the source of truth for the transform-mode merge contract
// the production middleware will eventually implement (see TODO at
// internal/corona/middleware.go where transform mode currently returns 501).
// The contract:
//
//  1. Status — if the flare called resp_set_status, the flare's status
//     overrides the origin status. If the flare did not call
//     resp_set_status, the origin status is preserved unchanged.
//
//  2. Headers — the helper clones origin.Headers, then for each entry in
//     the flare's response headers, calls Set() on the clone (replacing
//     any same-name origin header). Origin headers the flare did not
//     touch are preserved unchanged.
//
//  3. Body — if the flare called resp_body_set, the flare's body replaces
//     the origin body (even when the supplied body is empty — explicit
//     empty replaces). If the flare did not call resp_body_set, the origin
//     body is preserved unchanged.
//
// The flare's action is not enforced. Callers may assert on
// result.Result.Action to confirm the flare returned Transform; the helper
// does not fail if the flare returns Respond or PassThrough so that
// negative tests are possible.
func (f *Fixture) InvokeTransform(t *testing.T, method, path, body string, origin OriginResponse) *TransformedResponse {
	t.Helper()
	return f.InvokeTransformWithConfig(t, f.Config, method, path, body, origin)
}

// InvokeTransformWithConfig is like InvokeTransform but uses a caller-supplied
// FlareConfig. Useful for testing transform behaviour with a flipped
// capability flag without rebuilding the whole fixture.
func (f *Fixture) InvokeTransformWithConfig(t *testing.T, cfg *corona.FlareConfig, method, path, body string, origin OriginResponse) *TransformedResponse {
	t.Helper()

	var br io.Reader
	if body != "" {
		br = strings.NewReader(body)
	}
	req := NewServerRequest(method, path, cfg.Domain, br)

	cf, ok := f.Runtime.GetModule(cfg.Name)
	if !ok {
		t.Fatalf("coronatest: module %q not loaded", cfg.Name)
	}

	ic, err := corona.NewInvocationContext(req, cfg)
	if err != nil {
		t.Fatalf("coronatest: NewInvocationContext: %v", err)
	}

	ctx := corona.WithInvocationContext(context.Background(), ic)
	result, err := cf.Invoke(ctx, req, ic)
	if err != nil {
		t.Fatalf("coronatest: invoke transform %s: %v", path, err)
	}

	return mergeTransform(origin, ic, result)
}

// mergeTransform applies the documented transform-mode merge contract.
// Pure function — easy to unit test in isolation.
func mergeTransform(origin OriginResponse, ic *corona.InvocationContext, result *corona.ExecutionResult) *TransformedResponse {
	merged := &TransformedResponse{
		Result:           result,
		StatusOverridden: ic.RespStatusSet,
		BodyReplaced:     ic.RespBodySet,
	}

	if ic.RespStatusSet {
		merged.Status = result.Status
	} else {
		merged.Status = origin.Status
	}

	mergedHeaders := http.Header{}
	for k, vs := range origin.Headers {
		copied := make([]string, len(vs))
		copy(copied, vs)
		mergedHeaders[k] = copied
	}
	for k, v := range result.Headers {
		mergedHeaders.Set(k, v)
	}
	merged.Headers = mergedHeaders

	if ic.RespBodySet {
		merged.Body = result.Body
	} else {
		merged.Body = origin.Body
	}

	return merged
}

// NewServerRequest builds an *http.Request shaped like what the production HTTP
// server delivers to middleware: relative URL (no scheme/host), Host header set.
func NewServerRequest(method, path, host string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, "http://"+host+path, body)
	req.URL.Scheme = ""
	req.URL.Host = ""
	req.Host = host
	return req
}

// SeedSpark writes a key/value pair into the fixture's Spark store with the
// given TTL. Panics on error — intended for test setup, not production code.
func (f *Fixture) SeedSpark(t *testing.T, key string, value []byte, ttlSecs int64) {
	t.Helper()
	if err := f.SparkStore.Set(f.Config.Domain, key, value, ttlSecs); err != nil {
		t.Fatalf("coronatest: SeedSpark(%q): %v", key, err)
	}
}

// SeedPlasma writes a key/value pair into the fixture's Plasma store.
func (f *Fixture) SeedPlasma(t *testing.T, key string, value []byte) {
	t.Helper()
	if err := f.PlasmaStore.Set(f.Config.Domain, key, value); err != nil {
		t.Fatalf("coronatest: SeedPlasma(%q): %v", key, err)
	}
}

// AssertSparkValue reads a key from Spark and asserts the value matches.
func (f *Fixture) AssertSparkValue(t *testing.T, key, wantValue string) {
	t.Helper()
	val, ok := f.SparkStore.Get(f.Config.Domain, key)
	if !ok {
		t.Errorf("coronatest: spark key %q not found", key)
		return
	}
	if string(val) != wantValue {
		t.Errorf("coronatest: spark key %q: got %q, want %q", key, val, wantValue)
	}
}

// AssertSparkMissing asserts a key does NOT exist in Spark.
func (f *Fixture) AssertSparkMissing(t *testing.T, key string) {
	t.Helper()
	if _, ok := f.SparkStore.Get(f.Config.Domain, key); ok {
		t.Errorf("coronatest: spark key %q should not exist", key)
	}
}

// AssertPlasmaValue reads a key from Plasma and asserts the value matches.
func (f *Fixture) AssertPlasmaValue(t *testing.T, key, wantValue string) {
	t.Helper()
	val, ok := f.PlasmaStore.Get(f.Config.Domain, key)
	if !ok {
		t.Errorf("coronatest: plasma key %q not found", key)
		return
	}
	if string(val) != wantValue {
		t.Errorf("coronatest: plasma key %q: got %q, want %q", key, val, wantValue)
	}
}

// AssertPlasmaMissing asserts a key does NOT exist in Plasma.
func (f *Fixture) AssertPlasmaMissing(t *testing.T, key string) {
	t.Helper()
	if _, ok := f.PlasmaStore.Get(f.Config.Domain, key); ok {
		t.Errorf("coronatest: plasma key %q should not exist", key)
	}
}
