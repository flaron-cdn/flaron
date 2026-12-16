package admin_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

type mockWAFReloader struct {
	reloadCalled bool
	reloadErr    error
}

func (m *mockWAFReloader) Reload() error {
	m.reloadCalled = true
	return m.reloadErr
}

func TestWAFReload_Success(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	waf := &mockWAFReloader{}
	h := admin.NewHandler(store, proposer, admin.WithWAFReloader(waf))

	w := doRequest(t, h.Routes(), "POST", "/api/v1/waf/reload", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if !waf.reloadCalled {
		t.Fatal("expected WAF reload to be called")
	}
}

func TestWAFReload_Error(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	waf := &mockWAFReloader{reloadErr: fmt.Errorf("CRS parse failed")}
	h := admin.NewHandler(store, proposer, admin.WithWAFReloader(waf))

	w := doRequest(t, h.Routes(), "POST", "/api/v1/waf/reload", "", adminAuth())
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", w.Code)
	}
}

func TestWAFReload_NotConfigured_Returns501(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "POST", "/api/v1/waf/reload", "", adminAuth())
	if w.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501, got %d", w.Code)
	}
}

func TestWAFReload_TypedNilReloader_Returns501(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	var nilReloader *mockWAFReloader // typed nil
	h := admin.NewHandler(store, proposer, admin.WithWAFReloader(nilReloader))

	w := doRequest(t, h.Routes(), "POST", "/api/v1/waf/reload", "", adminAuth())
	if w.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501 for typed-nil reloader, got %d: %s", w.Code, w.Body.String())
	}
}

func TestGetWAFConfig_Empty(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/waf", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.WAFConfigResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.GlobalEnabled {
		t.Error("global_enabled should be false by default")
	}
	if len(resp.Exclusions) != 0 {
		t.Errorf("exclusions should be empty, got %d", len(resp.Exclusions))
	}
}

func TestGetWAFConfig_Populated(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetWAFConfig(&pb.WAFConfig{
		GlobalEnabled:        true,
		DefaultParanoiaLevel: 2,
		Exclusions: []*pb.WAFExclusion{
			{Domain: "example.com", RuleIds: []int32{942100, 942200}, Reason: "false positives"},
		},
		CustomRules: []string{"SecRule REQUEST_URI ..."},
	})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/waf", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var resp admin.WAFConfigResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !resp.GlobalEnabled {
		t.Error("global_enabled should be true")
	}
	if resp.DefaultParanoiaLevel != 2 {
		t.Errorf("default_paranoia_level = %d", resp.DefaultParanoiaLevel)
	}
	if len(resp.Exclusions) != 1 {
		t.Fatalf("expected 1 exclusion, got %d", len(resp.Exclusions))
	}
	if resp.Exclusions[0].Domain != "example.com" || len(resp.Exclusions[0].RuleIDs) != 2 {
		t.Errorf("exclusion = %+v", resp.Exclusions[0])
	}
	if len(resp.CustomRules) != 1 {
		t.Fatalf("expected 1 custom rule, got %d", len(resp.CustomRules))
	}
}

func TestUpdateWAFConfig_Success(t *testing.T) {
	h, _, proposer := newTestAPIHandler(true)

	body := `{
		"global_enabled": true,
		"default_paranoia_level": 3,
		"exclusions": [{"domain":"test.com","rule_ids":[942100],"reason":"FP"}],
		"custom_rules": ["SecRule ..."]
	}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/waf", body, adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.WAFConfigResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !resp.GlobalEnabled || resp.DefaultParanoiaLevel != 3 {
		t.Errorf("response = %+v", resp)
	}
	if len(resp.Exclusions) != 1 || resp.Exclusions[0].Domain != "test.com" {
		t.Errorf("exclusions = %+v", resp.Exclusions)
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 || entries[0].Type != pb.EntryType_WAF_RULE_UPDATE {
		t.Fatalf("expected 1 WAF_RULE_UPDATE entry, got %d", len(entries))
	}

	var applied pb.WAFConfig
	if err := proto.Unmarshal(entries[0].Payload, &applied); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if !applied.GlobalEnabled || applied.DefaultParanoiaLevel != 3 {
		t.Errorf("raft payload: enabled=%v paranoia=%d", applied.GlobalEnabled, applied.DefaultParanoiaLevel)
	}
	if len(applied.Exclusions) != 1 || applied.Exclusions[0].Domain != "test.com" {
		t.Errorf("raft payload exclusions = %+v", applied.Exclusions)
	}
}

func TestUpdateWAFConfig_OperatorDenied(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	body := `{"global_enabled":true}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/waf", body, operatorAuth("*"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
}

func TestUpdateWAFConfig_NonLeader(t *testing.T) {
	h, _, _ := newTestAPIHandler(false)

	body := `{"global_enabled":true}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/waf", body, adminAuth())

	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307, got %d", w.Code)
	}
}

func TestGetWAFConfig_OperatorDenied(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)
	w := doRequest(t, h.Routes(), "GET", "/api/v1/waf", "", operatorAuth("*"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
}

func TestWAFReload_OperatorDenied(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	waf := &mockWAFReloader{}
	h := admin.NewHandler(store, proposer, admin.WithWAFReloader(waf))

	w := doRequest(t, h.Routes(), "POST", "/api/v1/waf/reload", "", operatorAuth("*"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
}
