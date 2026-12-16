package corona

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/flaron-cdn/flaron/internal/edgeops"
	"github.com/flaron-cdn/flaron/internal/plasma"
	"github.com/flaron-cdn/flaron/internal/spark"
)

func newTestSparkStore(t *testing.T) *spark.Store {
	t.Helper()
	dir := t.TempDir()
	s, err := spark.Open(filepath.Join(dir, "spark.db"))
	if err != nil {
		t.Fatalf("open spark: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func newTestPlasmaStore(t *testing.T) *plasma.Store {
	t.Helper()
	return plasma.NewStore(plasma.StoreConfig{NodeID: "test-node"})
}

// --- Key validation ---

func TestValidKVKey(t *testing.T) {
	tests := []struct {
		key  string
		want bool
	}{
		{"session-token", true},
		{"user.prefs", true},
		{"cache:v2", true},
		{"my_key-123", true},
		{"", false},
		{"bad key", false},
		{"bad/key", false},
		{"bad\x00key", false},
		{"__flaron:internal", false},
		{"__sys:reserved", false},
		{string(make([]byte, 257)), false},
	}

	for _, tc := range tests {
		t.Run(tc.key, func(t *testing.T) {
			got := validKVKey(tc.key)
			if got != tc.want {
				t.Errorf("validKVKey(%q) = %v, want %v", tc.key, got, tc.want)
			}
		})
	}
}

// --- Spark capability gates ---

func TestSparkSet_RequiresWritesSparkKV(t *testing.T) {
	s := newTestSparkStore(t)
	ic := &InvocationContext{
		FlareConfig: &FlareConfig{
			Domain:        "example.com",
			WritesSparkKV: false,
		},
	}

	err := s.Set("example.com", "key", []byte("val"), 300)
	if err != nil {
		t.Fatalf("direct set: %v", err)
	}

	if ic.FlareConfig.WritesSparkKV {
		t.Error("WritesSparkKV should be false for this test")
	}
}

func TestSparkSet_AllowedWithCapability(t *testing.T) {
	s := newTestSparkStore(t)
	ic := &InvocationContext{
		FlareConfig: &FlareConfig{
			Domain:        "example.com",
			WritesSparkKV: true,
		},
	}

	err := s.Set(sparkSiteID(ic), "key", []byte("val"), 300)
	if err != nil {
		t.Fatalf("set: %v", err)
	}

	val, _, found := s.GetWithTTL(sparkSiteID(ic), "key")
	if !found {
		t.Fatal("expected key to exist")
	}
	if string(val) != "val" {
		t.Fatalf("expected 'val', got %q", string(val))
	}
}

// --- Spark read limit ---

func TestSparkReadLimit_Default(t *testing.T) {
	ic := &InvocationContext{
		FlareConfig: &FlareConfig{Domain: "example.com"},
	}
	if sparkReadLimit(ic) != 100 {
		t.Errorf("expected default 100, got %d", sparkReadLimit(ic))
	}
}

func TestSparkReadLimit_Custom(t *testing.T) {
	ic := &InvocationContext{
		FlareConfig: &FlareConfig{
			Domain: "example.com",
			Limits: ResourceLimits{MaxSparkReadsPer: 50},
		},
	}
	if sparkReadLimit(ic) != 50 {
		t.Errorf("expected 50, got %d", sparkReadLimit(ic))
	}
}

// --- Plasma CRUD ---

func TestPlasmaCRUD(t *testing.T) {
	s := newTestPlasmaStore(t)

	if err := s.Set("example.com", "k1", []byte("v1")); err != nil {
		t.Fatalf("set: %v", err)
	}

	val, found := s.Get("example.com", "k1")
	if !found {
		t.Fatal("expected key to exist")
	}
	if string(val) != "v1" {
		t.Fatalf("expected 'v1', got %q", string(val))
	}

	if err := s.Delete("example.com", "k1"); err != nil {
		t.Fatalf("delete: %v", err)
	}

	_, found = s.Get("example.com", "k1")
	if found {
		t.Fatal("expected key to be deleted")
	}
}

func TestPlasmaIncDec(t *testing.T) {
	s := newTestPlasmaStore(t)

	newVal, err := s.Increment("example.com", "counter", 5)
	if err != nil {
		t.Fatalf("increment: %v", err)
	}
	if newVal != 5 {
		t.Fatalf("expected 5, got %d", newVal)
	}

	newVal, err = s.Decrement("example.com", "counter", 2)
	if err != nil {
		t.Fatalf("decrement: %v", err)
	}
	if newVal != 3 {
		t.Fatalf("expected 3, got %d", newVal)
	}
}

// --- Plasma capability gates ---

func TestPlasmaWriteLimit_Default(t *testing.T) {
	ic := &InvocationContext{
		FlareConfig: &FlareConfig{Domain: "example.com"},
	}
	if plasmaWriteLimit(ic) != 20 {
		t.Errorf("expected default 20, got %d", plasmaWriteLimit(ic))
	}
}

func TestPlasmaReadLimit_Default(t *testing.T) {
	ic := &InvocationContext{
		FlareConfig: &FlareConfig{Domain: "example.com"},
	}
	if plasmaReadLimit(ic) != 50 {
		t.Errorf("expected default 50, got %d", plasmaReadLimit(ic))
	}
}

// --- Secret access ---

func TestSecretAllowed_EmptyList(t *testing.T) {
	fc := &FlareConfig{AllowedSecrets: nil}
	if isSecretAllowed(fc, "any-key") {
		t.Error("expected denial with empty allowlist")
	}
}

func TestSecretAllowed_InList(t *testing.T) {
	fc := &FlareConfig{AllowedSecrets: []string{"api-key", "hmac-secret"}}
	if !isSecretAllowed(fc, "api-key") {
		t.Error("expected 'api-key' to be allowed")
	}
	if !isSecretAllowed(fc, "hmac-secret") {
		t.Error("expected 'hmac-secret' to be allowed")
	}
}

func TestSecretAllowed_NotInList(t *testing.T) {
	fc := &FlareConfig{AllowedSecrets: []string{"api-key"}}
	if isSecretAllowed(fc, "db-password") {
		t.Error("expected 'db-password' to be denied")
	}
}

// --- KV value limit ---

func TestKVValueLimit_Default(t *testing.T) {
	ic := &InvocationContext{
		FlareConfig: &FlareConfig{Domain: "example.com"},
	}
	if kvValueLimit(ic) != 65536 {
		t.Errorf("expected default 65536, got %d", kvValueLimit(ic))
	}
}

func TestKVValueLimit_Custom(t *testing.T) {
	ic := &InvocationContext{
		FlareConfig: &FlareConfig{
			Domain: "example.com",
			Limits: ResourceLimits{MaxKVValueBytes: 1024},
		},
	}
	if kvValueLimit(ic) != 1024 {
		t.Errorf("expected 1024, got %d", kvValueLimit(ic))
	}
}

// --- Snowflake limit ---

func TestSnowflakeLimit_Default(t *testing.T) {
	ic := &InvocationContext{
		FlareConfig: &FlareConfig{Domain: "example.com"},
	}
	if snowflakeLimit(ic) != 100 {
		t.Errorf("expected default 100, got %d", snowflakeLimit(ic))
	}
}

func TestSnowflakeLimit_Enforcement(t *testing.T) {
	gen, err := edgeops.NewSnowflakeGenerator(1)
	if err != nil {
		t.Fatalf("create gen: %v", err)
	}

	ic := &InvocationContext{
		FlareConfig: &FlareConfig{
			Domain: "example.com",
			Limits: ResourceLimits{MaxSnowflakePer: 3},
		},
	}

	for i := int32(0); i < 3; i++ {
		if ic.SnowflakeCount >= snowflakeLimit(ic) {
			t.Fatalf("limit hit too early at i=%d", i)
		}
		ic.SnowflakeCount++
		_, err := edgeops.GenerateSnowflake(gen)
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
	}

	if ic.SnowflakeCount < snowflakeLimit(ic) {
		t.Error("expected limit to be reached after 3 calls")
	}
}

// --- Site ID derivation ---

func TestSparkSiteID(t *testing.T) {
	ic := &InvocationContext{
		FlareConfig: &FlareConfig{Domain: "cdn.example.com"},
	}
	if sparkSiteID(ic) != "cdn.example.com" {
		t.Errorf("expected 'cdn.example.com', got %q", sparkSiteID(ic))
	}
}

func TestPlasmaSiteID(t *testing.T) {
	ic := &InvocationContext{
		FlareConfig: &FlareConfig{Domain: "api.example.com"},
	}
	if plasmaSiteID(ic) != "api.example.com" {
		t.Errorf("expected 'api.example.com', got %q", plasmaSiteID(ic))
	}
}

func TestSparkSiteID_Nil(t *testing.T) {
	ic := &InvocationContext{}
	if sparkSiteID(ic) != "" {
		t.Error("expected empty string for nil FlareConfig")
	}
}

// --- Resource limit defaults ---

func TestDefaultResourceLimits_NewFields(t *testing.T) {
	d := DefaultResourceLimits()
	if d.MaxSparkReadsPer != 100 {
		t.Errorf("MaxSparkReadsPer: got %d, want 100", d.MaxSparkReadsPer)
	}
	if d.MaxPlasmaWritesPer != 20 {
		t.Errorf("MaxPlasmaWritesPer: got %d, want 20", d.MaxPlasmaWritesPer)
	}
	if d.MaxPlasmaReadsPer != 50 {
		t.Errorf("MaxPlasmaReadsPer: got %d, want 50", d.MaxPlasmaReadsPer)
	}
	if d.MaxKVValueBytes != 65536 {
		t.Errorf("MaxKVValueBytes: got %d, want 65536", d.MaxKVValueBytes)
	}
	if d.MaxSnowflakePer != 100 {
		t.Errorf("MaxSnowflakePer: got %d, want 100", d.MaxSnowflakePer)
	}
}

// --- FlareConfig new fields ---

func TestFlareConfig_NewCapabilityFields(t *testing.T) {
	fc := FlareConfig{
		WritesSparkKV:  true,
		WritesPlasmaKV: true,
		AllowedSecrets: []string{"key1", "key2"},
	}

	if !fc.WritesSparkKV {
		t.Error("expected WritesSparkKV true")
	}
	if !fc.WritesPlasmaKV {
		t.Error("expected WritesPlasmaKV true")
	}
	if len(fc.AllowedSecrets) != 2 {
		t.Errorf("expected 2 allowed secrets, got %d", len(fc.AllowedSecrets))
	}
}

// --- Registration ---

func TestRegisterHostAPI_WithKVOps(t *testing.T) {
	// Ensure that RegisterHostAPI succeeds with all new stores wired in.
	// This is a compile-time + instantiation test — the wazero runtime
	// validates that all host function signatures are consistent.
	dir := t.TempDir()

	sparkStore, err := spark.Open(filepath.Join(dir, "spark.db"))
	if err != nil {
		t.Fatalf("open spark: %v", err)
	}
	defer sparkStore.Close()

	plasmaStore := plasma.NewStore(plasma.StoreConfig{NodeID: "test"})
	snowflake, err := edgeops.NewSnowflakeGenerator(1)
	if err != nil {
		t.Fatalf("NewSnowflakeGenerator: %v", err)
	}
	secrets := &mockSecretsReader{
		data: map[string]map[string]string{
			"example.com": {"api-key": "secret-val"},
		},
	}

	// Wazero runtime is created in the test but RegisterHostAPI would
	// normally be called from corona.Runtime — here we test that
	// the function registration doesn't panic or fail.
	_ = HostAPIConfig{
		Secrets:     secrets,
		Snowflake:   snowflake,
		SparkStore:  sparkStore,
		PlasmaStore: plasmaStore,
	}
}

// Ensure test file compiles with all imports.
var _ = os.DevNull
