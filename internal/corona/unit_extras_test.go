package corona

import (
	"context"
	"encoding/binary"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

// --- convert.go: FlareConfigFromProto -------------------------------------------------

func TestFlareConfigFromProto(t *testing.T) {
	p := &pb.FlareConfig{
		Name:              "p-flare",
		Domain:            "p.example.com",
		WasmBytes:         []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00},
		DeployedBy:        "alice",
		DeployedAt:        time.Now().Unix(),
		Enabled:           true,
		RequiresBody:      true,
		RequiresRawAuth:   true,
		RequiresWebSocket: true,
		MaxWsConnections:  42,
		WritesAuroraKv:    true,
		WritesSparkKv:     true,
		WritesPlasmaKv:    true,
		AllowedSecrets:    []string{"api-key", "hmac-secret"},
		Routes: []*pb.FlareRoute{
			{Path: "/api/*", Method: "GET", Priority: 5},
			{Path: "/health", Method: "*", Priority: 1},
		},
		Env: map[string]string{
			"LOG_LEVEL": "info",
			"REGION":    "syd",
		},
		Limits: &pb.FlareResourceLimits{
			MaxMemoryBytes:     32 << 20,
			MaxDurationMs:      250,
			MaxFetchRequests:   8,
			MaxTtlSecs:         3600,
			MaxSparkWritesPer:  11,
			MaxSparkReadsPer:   12,
			MaxPlasmaWritesPer: 13,
			MaxPlasmaReadsPer:  14,
			MaxKvValueBytes:    128,
			MaxSnowflakePer:    15,
			MaxConcurrent:      16,
			PoolMin:            1,
			PoolMax:            17,
		},
	}

	cfg := FlareConfigFromProto(p)
	if cfg.Name != "p-flare" {
		t.Errorf("Name: got %q", cfg.Name)
	}
	if cfg.Domain != "p.example.com" {
		t.Errorf("Domain: got %q", cfg.Domain)
	}
	if !cfg.Enabled {
		t.Error("Enabled false")
	}
	if !cfg.RequiresBody {
		t.Error("RequiresBody false")
	}
	if !cfg.RequiresRawAuth {
		t.Error("RequiresRawAuth false")
	}
	if !cfg.RequiresWebSocket {
		t.Error("RequiresWebSocket false")
	}
	if cfg.MaxWSConnections != 42 {
		t.Errorf("MaxWSConnections: got %d, want 42", cfg.MaxWSConnections)
	}
	if !cfg.WritesAuroraKV {
		t.Error("WritesAuroraKV false")
	}
	if !cfg.WritesSparkKV {
		t.Error("WritesSparkKV false")
	}
	if !cfg.WritesPlasmaKV {
		t.Error("WritesPlasmaKV false")
	}
	if len(cfg.AllowedSecrets) != 2 || cfg.AllowedSecrets[0] != "api-key" {
		t.Errorf("AllowedSecrets: got %v", cfg.AllowedSecrets)
	}
	if len(cfg.Routes) != 2 {
		t.Errorf("Routes: got %d, want 2", len(cfg.Routes))
	}
	if cfg.Limits.MaxMemoryBytes != 32<<20 {
		t.Errorf("MaxMemoryBytes: got %d", cfg.Limits.MaxMemoryBytes)
	}
	if cfg.Limits.MaxDurationMS != 250 {
		t.Errorf("MaxDurationMS: got %d", cfg.Limits.MaxDurationMS)
	}
	if cfg.Limits.MaxFetchRequests != 8 {
		t.Errorf("MaxFetchRequests: got %d", cfg.Limits.MaxFetchRequests)
	}
	if cfg.Limits.MaxTTLSecs != 3600 {
		t.Errorf("MaxTTLSecs: got %d", cfg.Limits.MaxTTLSecs)
	}
	if cfg.Limits.MaxSparkWritesPer != 11 {
		t.Errorf("MaxSparkWritesPer: got %d", cfg.Limits.MaxSparkWritesPer)
	}
	if cfg.Limits.MaxSparkReadsPer != 12 {
		t.Errorf("MaxSparkReadsPer: got %d", cfg.Limits.MaxSparkReadsPer)
	}
	if cfg.Limits.MaxPlasmaWritesPer != 13 {
		t.Errorf("MaxPlasmaWritesPer: got %d", cfg.Limits.MaxPlasmaWritesPer)
	}
	if cfg.Limits.MaxPlasmaReadsPer != 14 {
		t.Errorf("MaxPlasmaReadsPer: got %d", cfg.Limits.MaxPlasmaReadsPer)
	}
	if cfg.Limits.MaxKVValueBytes != 128 {
		t.Errorf("MaxKVValueBytes: got %d", cfg.Limits.MaxKVValueBytes)
	}
	if cfg.Limits.MaxSnowflakePer != 15 {
		t.Errorf("MaxSnowflakePer: got %d", cfg.Limits.MaxSnowflakePer)
	}
	if cfg.Limits.MaxConcurrent != 16 {
		t.Errorf("MaxConcurrent: got %d", cfg.Limits.MaxConcurrent)
	}
	if cfg.Limits.PoolMin != 1 {
		t.Errorf("PoolMin: got %d", cfg.Limits.PoolMin)
	}
	if cfg.Limits.PoolMax != 17 {
		t.Errorf("PoolMax: got %d", cfg.Limits.PoolMax)
	}
	if cfg.Env["LOG_LEVEL"] != "info" {
		t.Errorf("Env LOG_LEVEL: got %q", cfg.Env["LOG_LEVEL"])
	}
	if cfg.Checksum == [32]byte{} {
		t.Error("Checksum should be non-zero")
	}
}

func TestFlareConfigFromProto_NilLimits(t *testing.T) {
	p := &pb.FlareConfig{
		Name:      "minimal",
		Domain:    "m.test",
		WasmBytes: []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00},
	}
	cfg := FlareConfigFromProto(p)
	defaults := DefaultResourceLimits()
	if !reflect.DeepEqual(cfg.Limits, defaults) {
		t.Errorf("expected defaults when proto Limits is nil, got %+v", cfg.Limits)
	}
}

// --- store.go: GetFlare, ListFlares ---------------------------------------------------

func TestFlareStore_GetFlare(t *testing.T) {
	s := NewFlareStore()
	cfg := &FlareConfig{Name: "g", Domain: "g.test", Enabled: true}
	s.SetFlare(cfg)

	got, ok := s.GetFlare("g")
	if !ok || got.Name != "g" {
		t.Errorf("GetFlare: got=%v ok=%v", got, ok)
	}

	_, ok = s.GetFlare("missing")
	if ok {
		t.Error("expected miss for unknown name")
	}
}

func TestFlareStore_ListFlares(t *testing.T) {
	s := NewFlareStore()
	s.SetFlare(&FlareConfig{Name: "a", Domain: "a.test"})
	s.SetFlare(&FlareConfig{Name: "b", Domain: "b.test"})
	s.SetFlare(&FlareConfig{Name: "c", Domain: "c.test"})

	all := s.ListFlares()
	if len(all) != 3 {
		t.Errorf("ListFlares: got %d, want 3", len(all))
	}
}

// --- types.go: FlareMode.String -------------------------------------------------------

func TestFlareMode_String(t *testing.T) {
	cases := map[FlareMode]string{
		FlareModeIntercept: "intercept",
		FlareModeTransform: "transform",
		FlareModeObserver:  "observer",
		FlareMode(99):      "unknown",
	}
	for m, want := range cases {
		if got := m.String(); got != want {
			t.Errorf("FlareMode(%d).String() = %q, want %q", m, got, want)
		}
	}
}

// --- websocket.go: IsExpired, IsIdle --------------------------------------------------

func TestWSSession_IsExpired_False(t *testing.T) {
	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 100})
	fc := &FlareConfig{Domain: "x.test", MaxWSConnections: 10}
	sess, err := NewWSSession(WSSessionConfig{
		ConnID:      "c1",
		Domain:      "x.test",
		FlareName:   "f1",
		ConnMgr:     mgr,
		FlareConfig: fc,
	})
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()
	if sess.IsExpired() {
		t.Error("fresh session should not be expired")
	}
}

func TestWSSession_IsExpired_True(t *testing.T) {
	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 100})
	fc := &FlareConfig{Domain: "x.test", MaxWSConnections: 10}
	sess, err := NewWSSession(WSSessionConfig{
		ConnID:      "c2",
		Domain:      "x.test",
		FlareName:   "f1",
		ConnMgr:     mgr,
		FlareConfig: fc,
	})
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()

	// Backdate startedAt past the session-max threshold.
	sess.startedAt = time.Now().Add(-2 * defaultWSSessionMax)
	if !sess.IsExpired() {
		t.Error("backdated session should be expired")
	}
}

func TestWSSession_IsIdle_False(t *testing.T) {
	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 100})
	fc := &FlareConfig{Domain: "x.test", MaxWSConnections: 10}
	sess, err := NewWSSession(WSSessionConfig{
		ConnID:      "c3",
		Domain:      "x.test",
		FlareName:   "f1",
		ConnMgr:     mgr,
		FlareConfig: fc,
	})
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()
	if sess.IsIdle() {
		t.Error("fresh session should not be idle")
	}
}

func TestWSSession_IsIdle_True(t *testing.T) {
	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 100})
	fc := &FlareConfig{Domain: "x.test", MaxWSConnections: 10}
	sess, err := NewWSSession(WSSessionConfig{
		ConnID:      "c4",
		Domain:      "x.test",
		FlareName:   "f1",
		ConnMgr:     mgr,
		FlareConfig: fc,
	})
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()

	// Move lastMessage past the idle threshold.
	old := time.Now().Add(-2 * defaultWSIdleTimeout).Unix()
	sess.lastMessage.Store(old)
	if !sess.IsIdle() {
		t.Error("backdated session should be idle")
	}
}

func TestWSSession_HandleEvent_Expired(t *testing.T) {
	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 100})
	fc := &FlareConfig{Domain: "x.test", MaxWSConnections: 10}
	sess, err := NewWSSession(WSSessionConfig{
		ConnID:      "c5",
		Domain:      "x.test",
		FlareName:   "f1",
		ConnMgr:     mgr,
		FlareConfig: fc,
	})
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()

	sess.startedAt = time.Now().Add(-2 * defaultWSSessionMax)

	err = sess.HandleEvent(context.Background(), WSEvent{Type: WSEventMessage, Data: []byte("hi")})
	if err != ErrWSSessionExpiry {
		t.Fatalf("expected ErrWSSessionExpiry, got %v", err)
	}
}

func TestWSSession_HandleEvent_Idle(t *testing.T) {
	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 100})
	fc := &FlareConfig{Domain: "x.test", MaxWSConnections: 10}
	sess, err := NewWSSession(WSSessionConfig{
		ConnID:      "c6",
		Domain:      "x.test",
		FlareName:   "f1",
		ConnMgr:     mgr,
		FlareConfig: fc,
	})
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()

	old := time.Now().Add(-2 * defaultWSIdleTimeout).Unix()
	sess.lastMessage.Store(old)

	err = sess.HandleEvent(context.Background(), WSEvent{Type: WSEventMessage, Data: []byte("hi")})
	if err != ErrWSIdleTimeout {
		t.Fatalf("expected ErrWSIdleTimeout, got %v", err)
	}
}

// --- module.go: ActiveCount -----------------------------------------------------------

func TestCompiledFlare_ActiveCount(t *testing.T) {
	cf := &CompiledFlare{}
	if got := cf.ActiveCount(); got != 0 {
		t.Errorf("ActiveCount initial: got %d", got)
	}
	cf.active.Add(3)
	if got := cf.ActiveCount(); got != 3 {
		t.Errorf("ActiveCount after add: got %d", got)
	}
}

// --- runtime.go: SetHostAPIConfig -----------------------------------------------------

func TestRuntime_SetHostAPIConfig(t *testing.T) {
	rt, err := NewRuntime(RuntimeConfig{})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	cfg := HostAPIConfig{NodeID: "test-node"}
	rt.SetHostAPIConfig(cfg)

	if rt.hostAPICfg == nil {
		t.Fatal("hostAPICfg should be set")
	}
	if rt.hostAPICfg.NodeID != "test-node" {
		t.Errorf("NodeID: got %q", rt.hostAPICfg.NodeID)
	}
}

func TestRuntime_NewWithCacheDir(t *testing.T) {
	dir := t.TempDir()
	rt, err := NewRuntime(RuntimeConfig{CacheDir: dir})
	if err != nil {
		t.Fatalf("NewRuntime with cache: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()
	if rt.cache == nil {
		t.Error("cache should be initialised")
	}
}

// --- invocation.go: encodeI32, writePtrLen, decodePtrLen ------------------------------

func TestEncodeI32(t *testing.T) {
	cases := []struct {
		v    int32
		want []byte
	}{
		{0, []byte{0, 0, 0, 0}},
		{1, []byte{1, 0, 0, 0}},
		{-1, []byte{0xff, 0xff, 0xff, 0xff}},
		{0x01020304, []byte{0x04, 0x03, 0x02, 0x01}},
	}
	for _, tc := range cases {
		got := encodeI32(tc.v)
		if len(got) != 4 {
			t.Errorf("encodeI32(%d) length=%d", tc.v, len(got))
		}
		for i := range tc.want {
			if got[i] != tc.want[i] {
				t.Errorf("encodeI32(%d) byte %d: got %02x, want %02x", tc.v, i, got[i], tc.want[i])
			}
		}
	}
}

func TestWritePtrLen(t *testing.T) {
	got := writePtrLen(0x1234, 0x5678)
	want := uint64(0x1234)<<32 | uint64(0x5678)
	if got != want {
		t.Errorf("writePtrLen: got %x, want %x", got, want)
	}
}

func TestDecodePtrLen(t *testing.T) {
	stack := []uint64{0xdead, 0xbeef}
	ptr, size := decodePtrLen(stack)
	if ptr != 0xdead {
		t.Errorf("ptr: got %x", ptr)
	}
	if size != 0xbeef {
		t.Errorf("size: got %x", size)
	}
}

func TestNewInvocationContext_StripsAuthHeaders(t *testing.T) {
	cfg := &FlareConfig{RequiresBody: false, RequiresRawAuth: false}
	req := newServerRequest("GET", "/", "x.test", nil)
	req.Header.Set("Authorization", "Bearer secret")
	req.Header.Set("Cookie", "session=abc")
	req.Header.Set("X-Flaron-User", "user1")
	req.Header.Set("X-Custom", "kept")

	ic, err := NewInvocationContext(req, cfg)
	if err != nil {
		t.Fatalf("NewInvocationContext: %v", err)
	}
	if ic.Headers.Get("Authorization") != "" {
		t.Error("Authorization should be stripped")
	}
	if ic.Headers.Get("Cookie") != "" {
		t.Error("Cookie should be stripped")
	}
	if ic.Headers.Get("X-Flaron-User") != "" {
		t.Error("X-Flaron-* should be stripped")
	}
	if ic.Headers.Get("X-Custom") != "kept" {
		t.Error("non-auth headers should be retained")
	}
}

func TestNewInvocationContext_RawAuthKeepsHeaders(t *testing.T) {
	cfg := &FlareConfig{RequiresBody: false, RequiresRawAuth: true}
	req := newServerRequest("GET", "/", "x.test", nil)
	req.Header.Set("Authorization", "Bearer secret")
	req.Header.Set("Cookie", "session=abc")

	ic, err := NewInvocationContext(req, cfg)
	if err != nil {
		t.Fatalf("NewInvocationContext: %v", err)
	}
	if ic.Headers.Get("Authorization") != "Bearer secret" {
		t.Error("Authorization should be retained with RequiresRawAuth")
	}
	if ic.Headers.Get("Cookie") != "session=abc" {
		t.Error("Cookie should be retained with RequiresRawAuth")
	}
}

// --- hostapi.go: WithInvocationContext / invCtxFromContext ----------------------------

func TestWithInvocationContext(t *testing.T) {
	ic := &InvocationContext{Method: "GET"}
	ctx := WithInvocationContext(context.Background(), ic)
	got := invCtxFromContext(ctx)
	if got != ic {
		t.Error("expected same pointer back from context")
	}
}

func TestInvCtxFromContext_Empty(t *testing.T) {
	if invCtxFromContext(context.Background()) != nil {
		t.Error("empty context should return nil")
	}
}

// --- hostapi_kv.go: flareName ---------------------------------------------------------

func TestFlareName(t *testing.T) {
	ic := &InvocationContext{FlareConfig: &FlareConfig{Name: "named"}}
	if got := flareName(ic); got != "named" {
		t.Errorf("flareName: got %q", got)
	}
	if got := flareName(&InvocationContext{}); got != "" {
		t.Errorf("flareName empty: got %q", got)
	}
}

// --- ws_handler.go: connSeq is unused fixture flag ------------------------------------

func TestWSRouter_ConnSeqUniqueness(t *testing.T) {
	r := &WSRouter{}
	var ids [4]string
	for i := range ids {
		ids[i] = r.newConnID()
	}
	for i := 0; i < len(ids); i++ {
		for j := i + 1; j < len(ids); j++ {
			if ids[i] == ids[j] {
				t.Errorf("duplicate conn id: %q", ids[i])
			}
		}
	}
	// Verify the seq actually advanced atomically.
	cur := r.connSeq.Load()
	if cur != uint64(len(ids)) {
		t.Errorf("connSeq: got %d, want %d", cur, len(ids))
	}
}

// --- Nil-FlareConfig branches on helper accessors -----------------------------------

func TestPlasmaSiteID_Nil(t *testing.T) {
	ic := &InvocationContext{}
	if got := plasmaSiteID(ic); got != "" {
		t.Errorf("plasmaSiteID nil: got %q", got)
	}
}

func TestSparkWriteLimit_Nil(t *testing.T) {
	ic := &InvocationContext{}
	if got := sparkWriteLimit(ic); got != 100 {
		t.Errorf("sparkWriteLimit nil: got %d, want 100", got)
	}
}

func TestSparkReadLimit_Nil(t *testing.T) {
	ic := &InvocationContext{}
	if got := sparkReadLimit(ic); got != 100 {
		t.Errorf("sparkReadLimit nil: got %d, want 100", got)
	}
}

func TestKVValueLimit_Nil(t *testing.T) {
	ic := &InvocationContext{}
	if got := kvValueLimit(ic); got != 65536 {
		t.Errorf("kvValueLimit nil: got %d", got)
	}
}

func TestPlasmaWriteLimit_Nil(t *testing.T) {
	ic := &InvocationContext{}
	if got := plasmaWriteLimit(ic); got != 20 {
		t.Errorf("plasmaWriteLimit nil: got %d, want 20", got)
	}
}

func TestPlasmaReadLimit_Nil(t *testing.T) {
	ic := &InvocationContext{}
	if got := plasmaReadLimit(ic); got != 50 {
		t.Errorf("plasmaReadLimit nil: got %d, want 50", got)
	}
}

func TestSnowflakeLimit_Nil(t *testing.T) {
	ic := &InvocationContext{}
	if got := snowflakeLimit(ic); got != 100 {
		t.Errorf("snowflakeLimit nil: got %d, want 100", got)
	}
}

// --- atomic helper sanity check (silences unused-import lint) -------------------------

func TestAtomicInt64SizeSanity(t *testing.T) {
	var x atomic.Int64
	x.Store(42)
	if x.Load() != 42 {
		t.Fatal("atomic.Int64 misbehaving")
	}
	// Use binary to silence unused-import.
	buf := make([]byte, 8)
	binary.LittleEndian.PutUint64(buf, uint64(x.Load()))
	if buf[0] != 42 {
		t.Errorf("byte 0: got %d", buf[0])
	}
}
