package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

type fakeEdgeACMEStore struct {
	challenges map[string]string
}

func (f *fakeEdgeACMEStore) GetACMEHTTP01Challenge(domain, token string) (string, bool) {
	v, ok := f.challenges[strings.ToLower(domain)+"/"+token]
	return v, ok
}

func TestHandleEdgeACMEHTTP01_PrecedenceAndValidation(t *testing.T) {
	const (
		edgeToken   = "edge_valid_token_01234567"
		edgeKeyAuth = edgeToken + ".abcdefghijklmnopqrstuvwxyz0123456789ABCDEF"
		origToken   = "orig_valid_token_01234567"
		origKeyAuth = origToken + ".0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"
	)

	// Origin serving its own ACME challenge (for passthrough comparison).
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/acme-challenge/"+origToken {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(origKeyAuth))
			return
		}
		if r.URL.Path == "/.well-known/acme-challenge/"+edgeToken {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(edgeToken + ".WRONGORIGINTHUMBPRINT01234567890123456789"))
			return
		}
		http.NotFound(w, r)
	}))
	defer origin.Close()

	_, portStr, _ := strings.Cut(strings.TrimPrefix(origin.URL, "http://"), ":")
	port, _ := strconv.Atoi(portStr)

	store := &acmeTestDomainStore{domains: map[string]*DomainInfo{
		"site.example.org": {
			OriginAddr:            "127.0.0.1",
			ACMEHTTP01Passthrough: true,
			ACMEHTTP01Port:        int32(port),
		},
	}}
	edgeChallenges := &fakeEdgeACMEStore{challenges: map[string]string{
		"site.example.org/" + edgeToken: edgeKeyAuth,
		"san.example.org/" + edgeToken:  edgeKeyAuth,
	}}

	srv, err := New(Config{
		Store:              store,
		EdgeACMEChallenges: edgeChallenges,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}

	httpH := srv.HTTPHandler()

	// 1. Edge challenge takes precedence over origin passthrough and 301 redirect on port 80.
	req := httptest.NewRequest(http.MethodGet, "http://site.example.org/.well-known/acme-challenge/"+edgeToken, nil)
	rec := httptest.NewRecorder()
	httpH.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("port 80 edge challenge status = %d, want 200", rec.Code)
	}
	if body := rec.Body.String(); body != edgeKeyAuth {
		t.Fatalf("port 80 edge challenge body = %q, want %q", body, edgeKeyAuth)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}

	// 2. HEAD returns 200 with Content-Length and empty body.
	reqHead := httptest.NewRequest(http.MethodHead, "http://site.example.org/.well-known/acme-challenge/"+edgeToken, nil)
	recHead := httptest.NewRecorder()
	httpH.ServeHTTP(recHead, reqHead)
	if recHead.Code != http.StatusOK || recHead.Body.Len() != 0 || recHead.Header().Get("Content-Length") != strconv.Itoa(len(edgeKeyAuth)) {
		t.Fatalf("HEAD edge challenge = (%d, %q, CL=%q), want (200, empty, %d)", recHead.Code, recHead.Body.String(), recHead.Header().Get("Content-Length"), len(edgeKeyAuth))
	}

	// 2b. Trailing '?' (ForceQuery) must NOT match edge challenge.
	reqForceQ := httptest.NewRequest(http.MethodGet, "http://site.example.org/.well-known/acme-challenge/"+edgeToken+"?", nil)
	recForceQ := httptest.NewRecorder()
	httpH.ServeHTTP(recForceQ, reqForceQ)
	if recForceQ.Code != http.StatusMovedPermanently {
		t.Fatalf("ForceQuery status = %d, want 301 redirect", recForceQ.Code)
	}

	// 3. Active edge challenge works even if hostname is not in DomainStore (e.g. SAN / adminHost).
	reqSAN := httptest.NewRequest(http.MethodGet, "http://san.example.org/.well-known/acme-challenge/"+edgeToken, nil)
	recSAN := httptest.NewRecorder()
	httpH.ServeHTTP(recSAN, reqSAN)
	if recSAN.Code != http.StatusOK || recSAN.Body.String() != edgeKeyAuth {
		t.Fatalf("SAN edge challenge = (%d, %q), want (200, %q)", recSAN.Code, recSAN.Body.String(), edgeKeyAuth)
	}

	// 4. Unknown token for unknown host still returns 421 Misdirected Request.
	reqUnknown := httptest.NewRequest(http.MethodGet, "http://unknown.example.org/.well-known/acme-challenge/"+edgeToken, nil)
	recUnknown := httptest.NewRecorder()
	httpH.ServeHTTP(recUnknown, reqUnknown)
	if recUnknown.Code != http.StatusMisdirectedRequest {
		t.Fatalf("unknown host status = %d, want 421", recUnknown.Code)
	}

	// 5. Non-edge token falls through to origin passthrough.
	reqOrig := httptest.NewRequest(http.MethodGet, "http://site.example.org/.well-known/acme-challenge/"+origToken, nil)
	recOrig := httptest.NewRecorder()
	httpH.ServeHTTP(recOrig, reqOrig)
	if recOrig.Code != http.StatusOK || recOrig.Body.String() != origKeyAuth {
		t.Fatalf("origin passthrough fallback = (%d, %q), want (200, %q)", recOrig.Code, recOrig.Body.String(), origKeyAuth)
	}

	// 6. Query string or POST must NOT match edge challenge.
	reqQuery := httptest.NewRequest(http.MethodGet, "http://site.example.org/.well-known/acme-challenge/"+edgeToken+"?x=1", nil)
	recQuery := httptest.NewRecorder()
	httpH.ServeHTTP(recQuery, reqQuery)
	if recQuery.Code != http.StatusMovedPermanently {
		t.Fatalf("query string status = %d, want 301 redirect", recQuery.Code)
	}

	reqPost := httptest.NewRequest(http.MethodPost, "http://site.example.org/.well-known/acme-challenge/"+edgeToken, nil)
	recPost := httptest.NewRecorder()
	httpH.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusMovedPermanently {
		t.Fatalf("POST status = %d, want 301 redirect", recPost.Code)
	}

	// 7. HTTPS ACMEHTTP01Middleware serves edge challenge before next handler and origin passthrough.
	mw := srv.ACMEHTTP01Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))
	reqTLS := httptest.NewRequest(http.MethodGet, "https://site.example.org/.well-known/acme-challenge/"+edgeToken, nil)
	recTLS := httptest.NewRecorder()
	mw.ServeHTTP(recTLS, reqTLS)
	bodyBytes, _ := io.ReadAll(recTLS.Body)
	if recTLS.Code != http.StatusOK || string(bodyBytes) != edgeKeyAuth {
		t.Fatalf("HTTPS middleware edge challenge = (%d, %q), want (200, %q)", recTLS.Code, string(bodyBytes), edgeKeyAuth)
	}
}
