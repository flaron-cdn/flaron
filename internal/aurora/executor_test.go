package aurora

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/edgeops"
)

type mockSecrets struct {
	data map[string]map[string]string
}

func (m *mockSecrets) GetSecret(domain, key string) (string, bool) {
	if d, ok := m.data[domain]; ok {
		v, found := d[key]
		return v, found
	}
	return "", false
}

func (m *mockSecrets) ListSecretKeys(domain string) []string {
	d, ok := m.data[domain]
	if !ok {
		return nil
	}
	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	return keys
}

func newTestEvalContext(r *http.Request) *EvalContext {
	return &EvalContext{
		Request: r,
		Vars:    make(map[string]string),
		Domain:  "test.com",
	}
}

func TestExecuteHash(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := newTestEvalContext(r)

	a := &Action{
		Type:      ActionHash,
		Input:     "hello world",
		Output:    "hash_result",
		Algorithm: "sha256",
	}

	w := httptest.NewRecorder()
	executeNonTerminal(w, r, a, ctx, nil)

	if ctx.Vars["hash_result"] == "" {
		t.Fatal("expected hash result in ctx.Vars")
	}
	if len(ctx.Vars["hash_result"]) != 64 {
		t.Errorf("sha256 hex length = %d, want 64", len(ctx.Vars["hash_result"]))
	}
}

func TestExecuteHMAC(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := newTestEvalContext(r)
	ctx.Secrets = &mockSecrets{data: map[string]map[string]string{
		"test.com": {"hmac_key": "my-secret-key"},
	}}

	a := &Action{
		Type:      ActionComputeHMAC,
		Input:     "message-data",
		Output:    "hmac_result",
		SecretKey: "hmac_key",
	}

	w := httptest.NewRecorder()
	executeNonTerminal(w, r, a, ctx, nil)

	if ctx.Vars["hmac_result"] == "" {
		t.Fatal("expected hmac result")
	}
	if len(ctx.Vars["hmac_result"]) != 64 {
		t.Errorf("hmac hex length = %d, want 64", len(ctx.Vars["hmac_result"]))
	}
}

func TestExecuteSignJWT(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := newTestEvalContext(r)
	ctx.Secrets = &mockSecrets{data: map[string]map[string]string{
		"test.com": {"jwt_secret": "a]veryGood-secret-key-32bytes!"},
	}}

	a := &Action{
		Type:      ActionSignJWT,
		Output:    "token",
		SecretKey: "jwt_secret",
		Algorithm: "HS256",
		Claims:    map[string]string{"sub": "user-123", "role": "admin"},
	}

	w := httptest.NewRecorder()
	executeNonTerminal(w, r, a, ctx, nil)

	token := ctx.Vars["token"]
	if token == "" {
		t.Fatal("expected JWT token")
	}
	if !strings.HasPrefix(token, "eyJ") {
		t.Errorf("expected JWT format, got %q", token[:10])
	}
}

func TestExecuteRandomBytes(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := newTestEvalContext(r)

	a := &Action{
		Type:   ActionRandomBytes,
		Output: "rand",
		Length: 16,
	}

	w := httptest.NewRecorder()
	executeNonTerminal(w, r, a, ctx, nil)

	if len(ctx.Vars["rand"]) != 32 {
		t.Errorf("16 random bytes hex = %d chars, want 32", len(ctx.Vars["rand"]))
	}
}

func TestExecuteBase64Roundtrip(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := newTestEvalContext(r)

	encode := &Action{
		Type:   ActionBase64Encode,
		Input:  "hello aurora",
		Output: "encoded",
	}
	w := httptest.NewRecorder()
	executeNonTerminal(w, r, encode, ctx, nil)

	if ctx.Vars["encoded"] == "" {
		t.Fatal("expected encoded value")
	}

	decode := &Action{
		Type:   ActionBase64Decode,
		Input:  "ctx.encoded",
		Output: "decoded",
	}
	executeNonTerminal(w, r, decode, ctx, nil)

	if ctx.Vars["decoded"] != "hello aurora" {
		t.Errorf("roundtrip got %q, want %q", ctx.Vars["decoded"], "hello aurora")
	}
}

func TestExecuteHexRoundtrip(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := newTestEvalContext(r)

	encode := &Action{Type: ActionHexEncode, Input: "test", Output: "hex"}
	w := httptest.NewRecorder()
	executeNonTerminal(w, r, encode, ctx, nil)

	decode := &Action{Type: ActionHexDecode, Input: "ctx.hex", Output: "plain"}
	executeNonTerminal(w, r, decode, ctx, nil)

	if ctx.Vars["plain"] != "test" {
		t.Errorf("got %q, want %q", ctx.Vars["plain"], "test")
	}
}

func TestExecuteURLRoundtrip(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := newTestEvalContext(r)

	encode := &Action{Type: ActionURLEncode, Input: "hello world", Output: "encoded"}
	w := httptest.NewRecorder()
	executeNonTerminal(w, r, encode, ctx, nil)

	if ctx.Vars["encoded"] != "hello+world" {
		t.Errorf("encoded = %q", ctx.Vars["encoded"])
	}

	decode := &Action{Type: ActionURLDecode, Input: "ctx.encoded", Output: "decoded"}
	executeNonTerminal(w, r, decode, ctx, nil)

	if ctx.Vars["decoded"] != "hello world" {
		t.Errorf("decoded = %q", ctx.Vars["decoded"])
	}
}

func TestExecuteUUID(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := newTestEvalContext(r)

	tests := []struct {
		version     string
		wantVersion byte
	}{
		{"v4", '4'},
		{"v7", '7'},
	}

	for _, tc := range tests {
		t.Run(tc.version, func(t *testing.T) {
			a := &Action{Type: ActionUUID, Output: "id", Config: map[string]string{"version": tc.version}}
			w := httptest.NewRecorder()
			executeNonTerminal(w, r, a, ctx, nil)
			if ctx.Vars["id"] == "" {
				t.Fatal("expected UUID")
			}
			if ctx.Vars["id"][14] != tc.wantVersion {
				t.Errorf("version = %c, want %c", ctx.Vars["id"][14], tc.wantVersion)
			}
		})
	}
}

func TestExecuteULID(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := newTestEvalContext(r)

	a := &Action{Type: ActionULID, Output: "id"}
	w := httptest.NewRecorder()
	executeNonTerminal(w, r, a, ctx, nil)

	if len(ctx.Vars["id"]) != 26 {
		t.Errorf("ULID length = %d, want 26", len(ctx.Vars["id"]))
	}
}

func TestExecuteNanoid(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := newTestEvalContext(r)

	a := &Action{Type: ActionNanoid, Output: "id", Length: 12}
	w := httptest.NewRecorder()
	executeNonTerminal(w, r, a, ctx, nil)

	if len(ctx.Vars["id"]) != 12 {
		t.Errorf("nanoid length = %d, want 12", len(ctx.Vars["id"]))
	}
}

func TestExecuteKSUID(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := newTestEvalContext(r)

	a := &Action{Type: ActionKSUID, Output: "id"}
	w := httptest.NewRecorder()
	executeNonTerminal(w, r, a, ctx, nil)

	if len(ctx.Vars["id"]) != 27 {
		t.Errorf("KSUID length = %d, want 27", len(ctx.Vars["id"]))
	}
}

func TestExecuteSnowflake(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := newTestEvalContext(r)

	gen, _ := newSnowflakeGen(1)
	cfg := &ExecutorConfig{Snowflake: gen}

	a := &Action{Type: ActionSnowflake, Output: "id"}
	w := httptest.NewRecorder()
	executeNonTerminal(w, r, a, ctx, cfg)

	if ctx.Vars["id"] == "" {
		t.Fatal("expected snowflake ID")
	}
}

func TestExecuteSnowflake_NoGenerator(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := newTestEvalContext(r)

	a := &Action{Type: ActionSnowflake, Output: "id"}
	w := httptest.NewRecorder()
	executeNonTerminal(w, r, a, ctx, nil)

	if ctx.Vars["id"] != "" {
		t.Error("expected empty result without generator")
	}
}

func TestExecuteTimestamp(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := newTestEvalContext(r)

	a := &Action{Type: ActionTimestamp, Output: "ts", Config: map[string]string{"format": "unix"}}
	w := httptest.NewRecorder()
	executeNonTerminal(w, r, a, ctx, nil)

	if ctx.Vars["ts"] == "" {
		t.Fatal("expected timestamp")
	}
	if len(ctx.Vars["ts"]) < 10 {
		t.Errorf("unix timestamp too short: %q", ctx.Vars["ts"])
	}
}

func TestExecuteSetCookie(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := newTestEvalContext(r)

	a := &Action{
		Type:  ActionSetCookie,
		Input: "session-value",
		Config: map[string]string{
			"name":     "session",
			"path":     "/",
			"secure":   "true",
			"httponly": "true",
			"samesite": "Strict",
		},
	}
	w := httptest.NewRecorder()
	executeNonTerminal(w, r, a, ctx, nil)

	cookie := w.Header().Get("Set-Cookie")
	if cookie == "" {
		t.Fatal("expected Set-Cookie header")
	}
	for _, want := range []string{"session=session-value", "Path=/", "HttpOnly", "Secure", "SameSite=Strict"} {
		if !strings.Contains(cookie, want) {
			t.Errorf("cookie %q missing %q", cookie, want)
		}
	}
}

func TestExecuteDecodeJSON_FromInput(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := newTestEvalContext(r)

	a := &Action{
		Type:  ActionDecodeJSON,
		Input: `{"user":{"email":"alice@test.com","age":30}}`,
	}
	w := httptest.NewRecorder()
	executeNonTerminal(w, r, a, ctx, nil)

	if ctx.BodyJSON == nil {
		t.Fatal("expected BodyJSON to be populated")
	}

	email := resolveBodyJSONField(ctx, "user.email")
	if email != "alice@test.com" {
		t.Errorf("user.email = %q, want alice@test.com", email)
	}

	age := resolveBodyJSONField(ctx, "user.age")
	if age != "30" {
		t.Errorf("user.age = %q, want 30", age)
	}
}

func TestExecuteDecodeJSON_FromBody(t *testing.T) {
	body := `{"action":"login","user":"bob"}`
	r := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(body))
	ctx := newTestEvalContext(r)

	a := &Action{Type: ActionDecodeJSON}
	w := httptest.NewRecorder()
	executeNonTerminal(w, r, a, ctx, nil)

	if ctx.BodyJSON == nil {
		t.Fatal("expected BodyJSON from body")
	}
	if resolveBodyJSONField(ctx, "user") != "bob" {
		t.Errorf("user = %q, want bob", resolveBodyJSONField(ctx, "user"))
	}

	// Verify body is still readable for upstream
	restored, _ := io.ReadAll(r.Body)
	if string(restored) != body {
		t.Errorf("body not restored: %q", restored)
	}
}

func TestExecuteActionChaining(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := newTestEvalContext(r)
	ctx.Secrets = &mockSecrets{data: map[string]map[string]string{
		"test.com": {"signing_key": "test-key-for-hmac-signing!!"},
	}}

	// Step 1: Generate a UUID
	a1 := &Action{Type: ActionUUID, Output: "request_id", Config: map[string]string{"version": "v4"}}
	w := httptest.NewRecorder()
	executeNonTerminal(w, r, a1, ctx, nil)

	// Step 2: Hash the UUID
	a2 := &Action{Type: ActionHash, Input: "ctx.request_id", Output: "id_hash", Algorithm: "sha256"}
	executeNonTerminal(w, r, a2, ctx, nil)

	// Step 3: HMAC the hash with a secret
	a3 := &Action{Type: ActionComputeHMAC, Input: "ctx.id_hash", Output: "signature", SecretKey: "signing_key"}
	executeNonTerminal(w, r, a3, ctx, nil)

	if ctx.Vars["request_id"] == "" {
		t.Error("missing request_id")
	}
	if ctx.Vars["id_hash"] == "" {
		t.Error("missing id_hash")
	}
	if ctx.Vars["signature"] == "" {
		t.Error("missing signature")
	}
	if len(ctx.Vars["signature"]) != 64 {
		t.Errorf("signature hex length = %d, want 64", len(ctx.Vars["signature"]))
	}
}

func TestExecuteInputFromHeader(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("X-Data", "header-value")
	ctx := newTestEvalContext(r)

	a := &Action{Type: ActionHash, Input: "header.X-Data", Output: "result", Algorithm: "sha256"}
	w := httptest.NewRecorder()
	executeNonTerminal(w, r, a, ctx, nil)

	if ctx.Vars["result"] == "" {
		t.Fatal("expected hash of header value")
	}
}

func TestMiddlewareWithEdgeOpsActions(t *testing.T) {
	store := NewStore()
	if err := store.SetRuleSet(&RuleSet{
		Domain: "example.com",
		Rules: []*Rule{{
			ID: "add-ids", Position: 1, Enabled: true,
			Conditions: []Condition{{Field: FieldPath, Operator: OpStartWith, Value: "/"}},
			Actions: []Action{
				{Type: ActionUUID, Output: "req_id", Config: map[string]string{"version": "v4"}},
				{Type: ActionTimestamp, Output: "ts", Config: map[string]string{"format": "unix"}},
				{Type: ActionSetRequestHeader, Headers: map[string]string{"X-Request-ID": "generated"}},
			},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	dr := &mockDomainResolver{domains: map[string]string{"example.com": "example.com"}}
	mw := NewMiddleware(store, dr, nil)

	var capturedHeader string
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		capturedHeader = r.Header.Get("X-Request-ID")
	})

	req := httptest.NewRequest(http.MethodGet, "https://example.com/page", nil)
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if capturedHeader != "generated" {
		t.Errorf("X-Request-ID = %q, want generated", capturedHeader)
	}
}

// newSnowflakeGen is a test helper.
func newSnowflakeGen(nodeID int64) (*edgeops.SnowflakeGenerator, error) {
	return edgeops.NewSnowflakeGenerator(nodeID)
}

func BenchmarkExecuteHash(b *testing.B) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := newTestEvalContext(r)
	a := &Action{Type: ActionHash, Input: "benchmark data", Output: "h", Algorithm: "sha256"}
	w := httptest.NewRecorder()

	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		executeNonTerminal(w, r, a, ctx, nil)
	}
}

func BenchmarkExecuteUUID(b *testing.B) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := newTestEvalContext(r)
	a := &Action{Type: ActionUUID, Output: "id", Config: map[string]string{"version": "v4"}}
	w := httptest.NewRecorder()

	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		executeNonTerminal(w, r, a, ctx, nil)
	}
}
