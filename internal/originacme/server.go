package originacme

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/originpki"
)

const (
	BasePath       = "/acme/origin"
	nonceTTL       = 10 * time.Minute
	defaultCertTTL = 90 * 24 * time.Hour
	maxBodyBytes   = 64 << 10 // 64 KiB
	maxAccounts    = 4096
	maxOrders      = 8192
	maxCerts       = 8192
	maxSpentNonces = 16384
)

type account struct {
	id         string
	kid        string
	pubKey     crypto.PublicKey
	thumbprint string
	eabKID     string
	originName string
	createdAt  time.Time
}

type order struct {
	id          string
	accountID   string
	eabKID      string
	status      string // "ready" | "valid" | "invalid"
	identifiers []identifier
	authzIDs    []string
	certID      string
	expiresAt   time.Time
}

type identifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type authz struct {
	id         string
	accountID  string
	identifier identifier
	expiresAt  time.Time
}

type issuedCert struct {
	id        string
	accountID string
	chainPEM  string
	createdAt time.Time
}

// Server implements a minimal RFC 8555 ACME server backed by Flaron's managed
// Origin CA and External Account Binding (EAB) credentials stored in Raft.
type Server struct {
	store     *config.Store
	secret    string
	nonceKey  [32]byte
	baseURLFn func(r *http.Request) string

	mu          sync.Mutex
	spentNonces map[string]time.Time
	accounts    map[string]*account // id -> account
	acctByTP    map[string]string   // eabKID|thumbprint -> id
	orders      map[string]*order
	authzs      map[string]*authz
	certs       map[string]*issuedCert
}

// NewServer constructs an internal RFC 8555 ACME server.
// If baseURLFn is nil, the request's scheme (https) and Host header are used.
func NewServer(store *config.Store, secret string, baseURLFn func(r *http.Request) string) *Server {
	return &Server{
		store:       store,
		secret:      secret,
		nonceKey:    sha256.Sum256([]byte("flaron-origin-acme-nonce-v1:" + secret)),
		baseURLFn:   baseURLFn,
		spentNonces: make(map[string]time.Time),
		accounts:    make(map[string]*account),
		acctByTP:    make(map[string]string),
		orders:      make(map[string]*order),
		authzs:      make(map[string]*authz),
		certs:       make(map[string]*issuedCert),
	}
}

func (s *Server) baseURL(r *http.Request) string {
	if s.baseURLFn != nil {
		if u := strings.TrimRight(s.baseURLFn(r), "/"); u != "" {
			return u
		}
	}
	scheme := "https"
	if r.TLS == nil && strings.HasPrefix(strings.ToLower(r.Host), "127.0.0.1") {
		scheme = "http"
	}
	return scheme + "://" + r.Host + BasePath
}

// Handler returns the http.Handler serving /acme/origin/*.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+BasePath+"/directory", s.handleDirectory)
	mux.HandleFunc("HEAD "+BasePath+"/new-nonce", s.handleNewNonce)
	mux.HandleFunc("GET "+BasePath+"/new-nonce", s.handleNewNonce)
	mux.HandleFunc("POST "+BasePath+"/new-account", s.handleNewAccount)
	mux.HandleFunc("POST "+BasePath+"/account/{id}", s.handleAccount)
	mux.HandleFunc("POST "+BasePath+"/new-order", s.handleNewOrder)
	mux.HandleFunc("POST "+BasePath+"/order/{id}", s.handleGetOrder)
	mux.HandleFunc("POST "+BasePath+"/order/{id}/finalize", s.handleFinalizeOrder)
	mux.HandleFunc("POST "+BasePath+"/authz/{id}", s.handleGetAuthz)
	mux.HandleFunc("POST "+BasePath+"/cert/{id}", s.handleGetCert)
	return mux
}

func (s *Server) handleDirectory(w http.ResponseWriter, r *http.Request) {
	base := s.baseURL(r)
	writeACMEJSON(w, http.StatusOK, map[string]any{
		"newNonce":   base + "/new-nonce",
		"newAccount": base + "/new-account",
		"newOrder":   base + "/new-order",
		"meta": map[string]any{
			"externalAccountRequired": true,
		},
	})
}

func (s *Server) handleNewNonce(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", s.issueNonce())
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleNewAccount(w http.ResponseWriter, r *http.Request) {
	base := s.baseURL(r)
	expectedURL := base + "/new-account"
	jws, prob := s.parseAndVerifyJWS(r, expectedURL, true)
	if prob != nil {
		s.writeProblem(w, prob.status, prob.problemType, prob.detail)
		return
	}

	var payload struct {
		OnlyReturnExisting     bool            `json:"onlyReturnExisting"`
		TermsOfServiceAgreed   bool            `json:"termsOfServiceAgreed"`
		Contact                []string        `json:"contact"`
		ExternalAccountBinding json.RawMessage `json:"externalAccountBinding"`
	}
	if err := json.Unmarshal(jws.payload, &payload); err != nil {
		s.writeProblem(w, http.StatusBadRequest, "malformed", "invalid account payload")
		return
	}

	tp, err := jwkThumbprint(jws.jwk)
	if err != nil {
		s.writeProblem(w, http.StatusBadRequest, "malformed", err.Error())
		return
	}

	if payload.OnlyReturnExisting {
		s.mu.Lock()
		var found *account
		for _, a := range s.accounts {
			if a.thumbprint == tp {
				found = a
				break
			}
		}
		s.mu.Unlock()
		if found == nil {
			s.writeProblem(w, http.StatusBadRequest, "accountDoesNotExist", "account not found")
			return
		}
		w.Header().Set("Location", found.kid)
		s.writeACMEJSONWithNonce(w, http.StatusOK, accountJSON(found, base))
		return
	}

	if len(payload.ExternalAccountBinding) == 0 {
		s.writeProblem(w, http.StatusForbidden, "externalAccountRequired", "external account binding is required")
		return
	}
	eab, prob := s.verifyEAB(payload.ExternalAccountBinding, jws.jwk, expectedURL)
	if prob != nil {
		s.writeProblem(w, http.StatusForbidden, prob.problemType, prob.detail)
		return
	}

	acctKey := eab.Kid + "|" + tp
	s.mu.Lock()
	if existingID, ok := s.acctByTP[acctKey]; ok {
		existing := s.accounts[existingID]
		s.mu.Unlock()
		w.Header().Set("Location", existing.kid)
		s.writeACMEJSONWithNonce(w, http.StatusOK, accountJSON(existing, base))
		return
	}
	if len(s.accounts) >= maxAccounts {
		// Evict oldest arbitrarily by deleting one entry.
		for k, v := range s.accounts {
			delete(s.acctByTP, v.eabKID+"|"+v.thumbprint)
			delete(s.accounts, k)
			break
		}
	}
	id := randomID("acct_")
	acct := &account{
		id:         id,
		kid:        base + "/account/" + id,
		pubKey:     jws.pubKey,
		thumbprint: tp,
		eabKID:     eab.Kid,
		originName: eab.OriginName,
		createdAt:  time.Now().UTC(),
	}
	s.accounts[id] = acct
	s.acctByTP[acctKey] = id
	s.mu.Unlock()

	w.Header().Set("Location", acct.kid)
	s.writeACMEJSONWithNonce(w, http.StatusCreated, accountJSON(acct, base))
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	base := s.baseURL(r)
	id := r.PathValue("id")
	acct, _, prob := s.verifyAccountRequest(r, base+"/account/"+id)
	if prob != nil {
		s.writeProblem(w, prob.status, prob.problemType, prob.detail)
		return
	}
	if acct.id != id {
		s.writeProblem(w, http.StatusForbidden, "unauthorized", "account mismatch")
		return
	}
	s.writeACMEJSONWithNonce(w, http.StatusOK, accountJSON(acct, base))
}

func (s *Server) handleNewOrder(w http.ResponseWriter, r *http.Request) {
	base := s.baseURL(r)
	acct, jws, prob := s.verifyAccountRequest(r, base+"/new-order")
	if prob != nil {
		s.writeProblem(w, prob.status, prob.problemType, prob.detail)
		return
	}
	eab, prob := s.lookupValidEAB(acct.eabKID)
	if prob != nil {
		s.writeProblem(w, http.StatusForbidden, prob.problemType, prob.detail)
		return
	}

	var req struct {
		Identifiers []identifier `json:"identifiers"`
	}
	if err := json.Unmarshal(jws.payload, &req); err != nil || len(req.Identifiers) == 0 {
		s.writeProblem(w, http.StatusBadRequest, "malformed", "identifiers are required")
		return
	}
	if len(req.Identifiers) > 50 {
		s.writeProblem(w, http.StatusBadRequest, "rejectedIdentifier", "too many identifiers")
		return
	}

	normIDs := make([]identifier, 0, len(req.Identifiers))
	seen := make(map[string]struct{}, len(req.Identifiers))
	for _, ident := range req.Identifiers {
		if !strings.EqualFold(ident.Type, "dns") {
			s.writeProblem(w, http.StatusBadRequest, "unsupportedIdentifier", "only dns identifiers are supported")
			return
		}
		name := normalizeDomain(ident.Value)
		if name == "" || !isDomainAllowed(name, eab.AllowedDomains) {
			s.writeProblem(w, http.StatusForbidden, "rejectedIdentifier", "identifier is not authorized by eab credential")
			return
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		normIDs = append(normIDs, identifier{Type: "dns", Value: name})
	}

	expires := time.Now().UTC().Add(24 * time.Hour)
	orderID := randomID("ord_")
	authzIDs := make([]string, 0, len(normIDs))

	s.mu.Lock()
	if len(s.orders) >= maxOrders {
		for k, old := range s.orders {
			for _, aid := range old.authzIDs {
				delete(s.authzs, aid)
			}
			delete(s.orders, k)
			break
		}
	}
	for _, ident := range normIDs {
		aid := randomID("az_")
		s.authzs[aid] = &authz{
			id:         aid,
			accountID:  acct.id,
			identifier: ident,
			expiresAt:  expires,
		}
		authzIDs = append(authzIDs, aid)
	}
	ord := &order{
		id:          orderID,
		accountID:   acct.id,
		eabKID:      eab.Kid,
		status:      "ready",
		identifiers: normIDs,
		authzIDs:    authzIDs,
		expiresAt:   expires,
	}
	s.orders[orderID] = ord
	respBody := orderJSON(ord, base)
	s.mu.Unlock()

	w.Header().Set("Location", base+"/order/"+orderID)
	s.writeACMEJSONWithNonce(w, http.StatusCreated, respBody)
}

func (s *Server) handleGetOrder(w http.ResponseWriter, r *http.Request) {
	base := s.baseURL(r)
	id := r.PathValue("id")
	acct, _, prob := s.verifyAccountRequest(r, base+"/order/"+id)
	if prob != nil {
		s.writeProblem(w, prob.status, prob.problemType, prob.detail)
		return
	}
	s.mu.Lock()
	ord, ok := s.orders[id]
	if !ok || ord.accountID != acct.id {
		s.mu.Unlock()
		s.writeProblem(w, http.StatusNotFound, "malformed", "order not found")
		return
	}
	respBody := orderJSON(ord, base)
	s.mu.Unlock()
	s.writeACMEJSONWithNonce(w, http.StatusOK, respBody)
}

func (s *Server) handleGetAuthz(w http.ResponseWriter, r *http.Request) {
	base := s.baseURL(r)
	id := r.PathValue("id")
	acct, _, prob := s.verifyAccountRequest(r, base+"/authz/"+id)
	if prob != nil {
		s.writeProblem(w, prob.status, prob.problemType, prob.detail)
		return
	}
	s.mu.Lock()
	az, ok := s.authzs[id]
	s.mu.Unlock()
	if !ok || az.accountID != acct.id {
		s.writeProblem(w, http.StatusNotFound, "malformed", "authorization not found")
		return
	}
	s.writeACMEJSONWithNonce(w, http.StatusOK, map[string]any{
		"status":     "valid",
		"expires":    az.expiresAt.Format(time.RFC3339),
		"identifier": az.identifier,
		"challenges": []any{},
	})
}

func (s *Server) handleFinalizeOrder(w http.ResponseWriter, r *http.Request) {
	base := s.baseURL(r)
	id := r.PathValue("id")
	acct, jws, prob := s.verifyAccountRequest(r, base+"/order/"+id+"/finalize")
	if prob != nil {
		s.writeProblem(w, prob.status, prob.problemType, prob.detail)
		return
	}
	eab, prob := s.lookupValidEAB(acct.eabKID)
	if prob != nil {
		s.writeProblem(w, http.StatusForbidden, prob.problemType, prob.detail)
		return
	}

	s.mu.Lock()
	ord, ok := s.orders[id]
	if !ok || ord.accountID != acct.id {
		s.mu.Unlock()
		s.writeProblem(w, http.StatusNotFound, "malformed", "order not found")
		return
	}
	if ord.status != "ready" {
		s.mu.Unlock()
		s.writeProblem(w, http.StatusForbidden, "orderNotReady", "order is not ready for finalization")
		return
	}
	if time.Now().UTC().After(ord.expiresAt) {
		ord.status = "invalid"
		s.mu.Unlock()
		s.writeProblem(w, http.StatusForbidden, "orderNotReady", "order has expired")
		return
	}
	ord.status = "processing"
	ordIdents := append([]identifier(nil), ord.identifiers...)
	s.mu.Unlock()

	revertOrder := func() {
		s.mu.Lock()
		if o, exists := s.orders[id]; exists && o.status == "processing" {
			o.status = "ready"
		}
		s.mu.Unlock()
	}

	var req struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(jws.payload, &req); err != nil || req.CSR == "" {
		revertOrder()
		s.writeProblem(w, http.StatusBadRequest, "malformed", "csr is required")
		return
	}
	csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
	if err != nil {
		revertOrder()
		s.writeProblem(w, http.StatusBadRequest, "badCSR", "invalid base64url csr")
		return
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		revertOrder()
		s.writeProblem(w, http.StatusBadRequest, "badCSR", "failed to parse csr")
		return
	}
	if err := csr.CheckSignature(); err != nil {
		revertOrder()
		s.writeProblem(w, http.StatusBadRequest, "badCSR", "invalid csr signature")
		return
	}

	expected := make([]string, 0, len(ordIdents))
	for _, ident := range ordIdents {
		if !isDomainAllowed(ident.Value, eab.AllowedDomains) {
			revertOrder()
			s.writeProblem(w, http.StatusForbidden, "rejectedIdentifier", "eab authorization revoked for identifier")
			return
		}
		expected = append(expected, ident.Value)
	}
	sort.Strings(expected)

	csrNames := make([]string, 0, len(csr.DNSNames))
	seenCSR := make(map[string]struct{}, len(csr.DNSNames))
	for _, n := range csr.DNSNames {
		nn := normalizeDomain(n)
		if _, dup := seenCSR[nn]; dup {
			continue
		}
		seenCSR[nn] = struct{}{}
		csrNames = append(csrNames, nn)
	}
	if len(csrNames) == 0 && csr.Subject.CommonName != "" {
		csrNames = append(csrNames, normalizeDomain(csr.Subject.CommonName))
	}
	sort.Strings(csrNames)
	if !stringSlicesEqual(expected, csrNames) {
		revertOrder()
		s.writeProblem(w, http.StatusBadRequest, "badCSR", "csr identifiers do not match order identifiers")
		return
	}

	ca, ok := s.store.GetManagedCA(originpki.OriginCAID)
	if !ok || ca == nil {
		revertOrder()
		s.writeProblem(w, http.StatusInternalServerError, "serverInternal", "flaron origin ca is not initialized")
		return
	}
	_, chainPEM, err := originpki.SignCSR(ca, s.secret, csr, expected, defaultCertTTL)
	if err != nil {
		revertOrder()
		s.writeProblem(w, http.StatusInternalServerError, "serverInternal", err.Error())
		return
	}

	certID := randomID("crt_")
	s.mu.Lock()
	if len(s.certs) >= maxCerts {
		for k := range s.certs {
			delete(s.certs, k)
			break
		}
	}
	s.certs[certID] = &issuedCert{
		id:        certID,
		accountID: acct.id,
		chainPEM:  chainPEM,
		createdAt: time.Now().UTC(),
	}
	ord.certID = certID
	ord.status = "valid"
	respBody := orderJSON(ord, base)
	s.mu.Unlock()

	s.writeACMEJSONWithNonce(w, http.StatusOK, respBody)
}

func (s *Server) handleGetCert(w http.ResponseWriter, r *http.Request) {
	base := s.baseURL(r)
	id := r.PathValue("id")
	acct, _, prob := s.verifyAccountRequest(r, base+"/cert/"+id)
	if prob != nil {
		s.writeProblem(w, prob.status, prob.problemType, prob.detail)
		return
	}
	s.mu.Lock()
	c, ok := s.certs[id]
	s.mu.Unlock()
	if !ok || c.accountID != acct.id {
		s.writeProblem(w, http.StatusNotFound, "malformed", "certificate not found")
		return
	}
	w.Header().Set("Replay-Nonce", s.issueNonce())
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(c.chainPEM))
}

// --- Nonces, JWS & EAB Verification ---

type acmeProblem struct {
	status      int
	problemType string
	detail      string
}

type verifiedJWS struct {
	jwk     map[string]any
	kid     string
	pubKey  crypto.PublicKey
	payload []byte
}

func (s *Server) issueNonce() string {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	ts := time.Now().UTC().Unix()
	msg := fmt.Sprintf("%d.%s", ts, base64.RawURLEncoding.EncodeToString(raw[:]))
	mac := hmac.New(sha256.New, s.nonceKey[:])
	_, _ = mac.Write([]byte(msg))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
	return msg + "." + sig
}

func (s *Server) consumeNonce(nonce string) bool {
	parts := strings.Split(nonce, ".")
	if len(parts) != 3 {
		return false
	}
	msg := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, s.nonceKey[:])
	_, _ = mac.Write([]byte(msg))
	wantSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
	if subtle.ConstantTimeCompare([]byte(wantSig), []byte(parts[2])) != 1 {
		return false
	}
	var ts int64
	if _, err := fmt.Sscanf(parts[0], "%d", &ts); err != nil {
		return false
	}
	now := time.Now().UTC()
	issued := time.Unix(ts, 0).UTC()
	if now.Sub(issued) > nonceTTL || issued.Sub(now) > 2*time.Minute {
		return false
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, used := s.spentNonces[nonce]; used {
		return false
	}
	if len(s.spentNonces) >= maxSpentNonces {
		for k, exp := range s.spentNonces {
			if now.After(exp) {
				delete(s.spentNonces, k)
			}
		}
		if len(s.spentNonces) >= maxSpentNonces {
			return false
		}
	}
	s.spentNonces[nonce] = now.Add(nonceTTL + time.Minute)
	return true
}

func (s *Server) parseAndVerifyJWS(r *http.Request, expectedURL string, requireJWK bool) (*verifiedJWS, *acmeProblem) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil || len(body) > maxBodyBytes {
		return nil, &acmeProblem{http.StatusBadRequest, "malformed", "request body invalid or too large"}
	}
	var env struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(body, &env); err != nil || env.Protected == "" || env.Signature == "" {
		return nil, &acmeProblem{http.StatusBadRequest, "malformed", "invalid jws envelope"}
	}
	protBytes, err := base64.RawURLEncoding.DecodeString(env.Protected)
	if err != nil {
		return nil, &acmeProblem{http.StatusBadRequest, "malformed", "invalid protected header encoding"}
	}
	var hdr struct {
		Alg   string         `json:"alg"`
		Nonce string         `json:"nonce"`
		URL   string         `json:"url"`
		JWK   map[string]any `json:"jwk"`
		KID   string         `json:"kid"`
	}
	if err := json.Unmarshal(protBytes, &hdr); err != nil {
		return nil, &acmeProblem{http.StatusBadRequest, "malformed", "invalid protected header json"}
	}
	if hdr.URL != expectedURL {
		return nil, &acmeProblem{http.StatusUnauthorized, "unauthorized", "jws url does not match endpoint"}
	}
	if requireJWK {
		if len(hdr.JWK) == 0 || hdr.KID != "" {
			return nil, &acmeProblem{http.StatusBadRequest, "malformed", "jwk required and kid forbidden"}
		}
	} else {
		if hdr.KID == "" || len(hdr.JWK) != 0 {
			return nil, &acmeProblem{http.StatusBadRequest, "malformed", "kid required and jwk forbidden"}
		}
	}

	var pub crypto.PublicKey
	if requireJWK {
		pub, err = parseJWK(hdr.JWK)
		if err != nil {
			return nil, &acmeProblem{http.StatusBadRequest, "malformed", err.Error()}
		}
	} else {
		id := hdr.KID[strings.LastIndex(hdr.KID, "/")+1:]
		s.mu.Lock()
		acct, ok := s.accounts[id]
		s.mu.Unlock()
		if !ok || acct.kid != hdr.KID {
			return nil, &acmeProblem{http.StatusBadRequest, "accountDoesNotExist", "account not found"}
		}
		pub = acct.pubKey
	}

	sig, err := base64.RawURLEncoding.DecodeString(env.Signature)
	if err != nil {
		return nil, &acmeProblem{http.StatusBadRequest, "malformed", "invalid signature encoding"}
	}
	signingInput := []byte(env.Protected + "." + env.Payload)
	if err := verifyAsymmetricJWS(hdr.Alg, pub, signingInput, sig); err != nil {
		return nil, &acmeProblem{http.StatusUnauthorized, "unauthorized", err.Error()}
	}
	// Consume nonce only after cryptographic JWS verification succeeds so
	// unauthenticated requests cannot exhaust the spentNonces cache.
	if !s.consumeNonce(hdr.Nonce) {
		return nil, &acmeProblem{http.StatusBadRequest, "badNonce", "invalid or replayed nonce"}
	}

	var payload []byte
	if env.Payload != "" {
		payload, err = base64.RawURLEncoding.DecodeString(env.Payload)
		if err != nil {
			return nil, &acmeProblem{http.StatusBadRequest, "malformed", "invalid payload encoding"}
		}
	}
	return &verifiedJWS{
		jwk:     hdr.JWK,
		kid:     hdr.KID,
		pubKey:  pub,
		payload: payload,
	}, nil
}

func (s *Server) verifyAccountRequest(r *http.Request, expectedURL string) (*account, *verifiedJWS, *acmeProblem) {
	jws, prob := s.parseAndVerifyJWS(r, expectedURL, false)
	if prob != nil {
		return nil, nil, prob
	}
	id := jws.kid[strings.LastIndex(jws.kid, "/")+1:]
	s.mu.Lock()
	acct, ok := s.accounts[id]
	s.mu.Unlock()
	if !ok || acct.kid != jws.kid {
		return nil, nil, &acmeProblem{http.StatusBadRequest, "accountDoesNotExist", "account not found"}
	}
	return acct, jws, nil
}

func (s *Server) lookupValidEAB(kid string) (*pb.OriginACMEEAB, *acmeProblem) {
	eab, ok := s.store.GetOriginACMEEAB(kid)
	if !ok || eab == nil {
		return nil, &acmeProblem{http.StatusForbidden, "unauthorized", "eab credential revoked or not found"}
	}
	if eab.ExpiresAt > 0 && time.Now().UTC().Unix() > eab.ExpiresAt {
		return nil, &acmeProblem{http.StatusForbidden, "unauthorized", "eab credential expired"}
	}
	return eab, nil
}

func (s *Server) verifyEAB(raw json.RawMessage, outerJWK map[string]any, expectedURL string) (*pb.OriginACMEEAB, *acmeProblem) {
	var env struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.Protected == "" || env.Payload == "" || env.Signature == "" {
		return nil, &acmeProblem{http.StatusForbidden, "malformed", "invalid eab jws"}
	}
	protBytes, err := base64.RawURLEncoding.DecodeString(env.Protected)
	if err != nil {
		return nil, &acmeProblem{http.StatusForbidden, "malformed", "invalid eab protected header"}
	}
	var hdr struct {
		Alg string `json:"alg"`
		KID string `json:"kid"`
		URL string `json:"url"`
	}
	if err := json.Unmarshal(protBytes, &hdr); err != nil {
		return nil, &acmeProblem{http.StatusForbidden, "malformed", "invalid eab header json"}
	}
	if hdr.Alg != "HS256" || hdr.KID == "" || hdr.URL != expectedURL {
		return nil, &acmeProblem{http.StatusForbidden, "unauthorized", "invalid eab header fields"}
	}
	eab, prob := s.lookupValidEAB(hdr.KID)
	if prob != nil {
		return nil, prob
	}
	hmacB64, err := originpki.DecryptSecret(s.secret, eab.EncryptedHmacKey)
	if err != nil {
		return nil, &acmeProblem{http.StatusInternalServerError, "serverInternal", "failed to decrypt eab key"}
	}
	hmacKey, err := base64.RawURLEncoding.DecodeString(string(hmacB64))
	if err != nil {
		return nil, &acmeProblem{http.StatusInternalServerError, "serverInternal", "invalid eab hmac key"}
	}
	sig, err := base64.RawURLEncoding.DecodeString(env.Signature)
	if err != nil {
		return nil, &acmeProblem{http.StatusForbidden, "malformed", "invalid eab signature encoding"}
	}
	mac := hmac.New(sha256.New, hmacKey)
	_, _ = mac.Write([]byte(env.Protected + "." + env.Payload))
	if subtle.ConstantTimeCompare(mac.Sum(nil), sig) != 1 {
		return nil, &acmeProblem{http.StatusForbidden, "unauthorized", "invalid eab hmac signature"}
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, &acmeProblem{http.StatusForbidden, "malformed", "invalid eab payload"}
	}
	var eabJWK map[string]any
	if err := json.Unmarshal(payloadBytes, &eabJWK); err != nil {
		return nil, &acmeProblem{http.StatusForbidden, "malformed", "invalid eab jwk payload"}
	}
	outerTP, err1 := jwkThumbprint(outerJWK)
	eabTP, err2 := jwkThumbprint(eabJWK)
	if err1 != nil || err2 != nil || outerTP != eabTP {
		return nil, &acmeProblem{http.StatusForbidden, "unauthorized", "eab jwk does not match account key"}
	}
	return eab, nil
}

func parseJWK(jwk map[string]any) (crypto.PublicKey, error) {
	kty, _ := jwk["kty"].(string)
	switch kty {
	case "EC":
		crv, _ := jwk["crv"].(string)
		xs, _ := jwk["x"].(string)
		ys, _ := jwk["y"].(string)
		xb, err1 := base64.RawURLEncoding.DecodeString(xs)
		yb, err2 := base64.RawURLEncoding.DecodeString(ys)
		if err1 != nil || err2 != nil {
			return nil, errors.New("invalid ec jwk coordinates")
		}
		var (
			curve     elliptic.Curve
			coordSize int
		)
		switch crv {
		case "P-256":
			curve = elliptic.P256()
			coordSize = 32
		case "P-384":
			curve = elliptic.P384()
			coordSize = 48
		default:
			return nil, errors.New("unsupported ec curve")
		}
		if len(xb) != coordSize || len(yb) != coordSize {
			return nil, errors.New("invalid ec jwk coordinate length")
		}
		uncompressed := make([]byte, 1+2*coordSize)
		uncompressed[0] = 0x04
		copy(uncompressed[1:1+coordSize], xb)
		copy(uncompressed[1+coordSize:], yb)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
		if err != nil {
			return nil, errors.New("ec public key not on curve")
		}
		return pub, nil
	case "RSA":
		ns, _ := jwk["n"].(string)
		es, _ := jwk["e"].(string)
		nb, err1 := base64.RawURLEncoding.DecodeString(ns)
		eb, err2 := base64.RawURLEncoding.DecodeString(es)
		if err1 != nil || err2 != nil {
			return nil, errors.New("invalid rsa jwk fields")
		}
		n := new(big.Int).SetBytes(nb)
		if len(eb) == 0 || len(eb) > 4 {
			return nil, errors.New("unsupported rsa exponent length")
		}
		e := int(new(big.Int).SetBytes(eb).Int64())
		if n.BitLen() < 2048 || e <= 2 || e%2 == 0 {
			return nil, errors.New("unsupported rsa public key parameters")
		}
		return &rsa.PublicKey{N: n, E: e}, nil
	default:
		return nil, errors.New("unsupported jwk key type")
	}
}

func jwkThumbprint(jwk map[string]any) (string, error) {
	kty, _ := jwk["kty"].(string)
	var canon string
	switch kty {
	case "EC":
		crv, _ := jwk["crv"].(string)
		x, _ := jwk["x"].(string)
		y, _ := jwk["y"].(string)
		if crv == "" || x == "" || y == "" {
			return "", errors.New("incomplete ec jwk")
		}
		canon = fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, crv, x, y)
	case "RSA":
		e, _ := jwk["e"].(string)
		n, _ := jwk["n"].(string)
		if e == "" || n == "" {
			return "", errors.New("incomplete rsa jwk")
		}
		canon = fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`, e, n)
	default:
		return "", errors.New("unsupported jwk key type")
	}
	sum := sha256.Sum256([]byte(canon))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func verifyAsymmetricJWS(alg string, pub crypto.PublicKey, input, sig []byte) error {
	switch alg {
	case "ES256":
		ec, ok := pub.(*ecdsa.PublicKey)
		if !ok || ec.Curve != elliptic.P256() || len(sig) != 64 {
			return errors.New("invalid es256 key or signature")
		}
		h := sha256.Sum256(input)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(ec, h[:], r, s) {
			return errors.New("es256 signature verification failed")
		}
		return nil
	case "ES384":
		ec, ok := pub.(*ecdsa.PublicKey)
		if !ok || ec.Curve != elliptic.P384() || len(sig) != 96 {
			return errors.New("invalid es384 key or signature")
		}
		h := sha512.Sum384(input)
		r := new(big.Int).SetBytes(sig[:48])
		s := new(big.Int).SetBytes(sig[48:])
		if !ecdsa.Verify(ec, h[:], r, s) {
			return errors.New("es384 signature verification failed")
		}
		return nil
	case "RS256":
		rk, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("invalid rs256 key")
		}
		h := sha256.Sum256(input)
		if err := rsa.VerifyPKCS1v15(rk, crypto.SHA256, h[:], sig); err != nil {
			return errors.New("rs256 signature verification failed")
		}
		return nil
	default:
		return errors.New("unsupported jws algorithm")
	}
}

func normalizeDomain(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}

func isDomainAllowed(name string, allowed []string) bool {
	for _, pat := range allowed {
		p := normalizeDomain(pat)
		if p == "" {
			continue
		}
		if p == name {
			return true
		}
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:] // ".example.com"
			if strings.HasSuffix(name, suffix) {
				label := strings.TrimSuffix(name, suffix)
				if label != "" && !strings.Contains(label, ".") {
					return true
				}
			}
		}
	}
	return false
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func accountJSON(a *account, base string) map[string]any {
	return map[string]any{
		"status": "valid",
		"orders": base + "/account/" + a.id + "/orders",
	}
}

func orderJSON(o *order, base string) map[string]any {
	authzURLs := make([]string, 0, len(o.authzIDs))
	for _, aid := range o.authzIDs {
		authzURLs = append(authzURLs, base+"/authz/"+aid)
	}
	out := map[string]any{
		"status":         o.status,
		"expires":        o.expiresAt.Format(time.RFC3339),
		"identifiers":    o.identifiers,
		"authorizations": authzURLs,
		"finalize":       base + "/order/" + o.id + "/finalize",
	}
	if o.certID != "" {
		out["certificate"] = base + "/cert/" + o.certID
	}
	return out
}

func randomID(prefix string) string {
	var b [10]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

func (s *Server) writeACMEJSONWithNonce(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Replay-Nonce", s.issueNonce())
	writeACMEJSON(w, status, v)
}

func (s *Server) writeProblem(w http.ResponseWriter, status int, ptype, detail string) {
	w.Header().Set("Replay-Nonce", s.issueNonce())
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"type":   "urn:ietf:params:acme:error:" + ptype,
		"detail": detail,
	})
}

func writeACMEJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
