package proxy

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
)

const (
	acmeChallengePrefix   = "/.well-known/acme-challenge/"
	acmeHTTP01MaxBody     = 512
	acmeHTTP01Timeout     = 5 * time.Second
	defaultACMEHTTP01Port = 80
)

var (
	acmeTokenRe      = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
	acmeThumbprintRe = regexp.MustCompile(`^[A-Za-z0-9_-]{32,128}$`)
)

// HandleEdgeACMEHTTP01 serves active, Raft-replicated ACME HTTP-01 challenge
// tokens for Flaron's own edge certificate issuance.
//
// Returns true if an active matching (host, token) challenge was answered, or
// false so normal routing (origin passthrough, HTTPS redirect, or 421) proceeds.
func (s *Server) HandleEdgeACMEHTTP01(w http.ResponseWriter, r *http.Request) bool {
	if s.edgeACMEChallenges == nil {
		return false
	}
	if !strings.HasPrefix(r.URL.Path, acmeChallengePrefix) {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		return false
	}
	if r.URL.EscapedPath() != r.URL.Path {
		return false
	}
	token := strings.TrimPrefix(r.URL.Path, acmeChallengePrefix)
	if !acmeTokenRe.MatchString(token) {
		return false
	}
	host := myhttp.NormalizeHost(r.Host)
	if host == "" {
		return false
	}
	keyAuth, ok := s.edgeACMEChallenges.GetACMEHTTP01Challenge(host, token)
	if !ok || !isValidACMEKeyAuthorization(token, keyAuth) {
		return false
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Length", strconv.Itoa(len(keyAuth)))
		w.WriteHeader(http.StatusOK)
		return true
	}
	out := []byte(keyAuth)
	w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
	return true
}

// HandleACMEHTTP01 optionally proxies strictly validated RFC 8555 HTTP-01
// challenge requests to the domain's configured origin over plain HTTP when
// acme_http01_passthrough is enabled on either the domain or its origin.
//
// Returns true if the request was handled (either proxied or rejected after
// matching an enabled domain's challenge path), false if normal routing should
// continue.
func (s *Server) HandleACMEHTTP01(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, acmeChallengePrefix) {
		return false
	}
	// Never pass non-GET/HEAD or requests carrying query strings.
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		return false
	}

	rawPath := r.URL.EscapedPath()
	if rawPath != r.URL.Path {
		// Reject encoded slashes, traversal, or double-encoding tricks.
		return false
	}
	token := strings.TrimPrefix(r.URL.Path, acmeChallengePrefix)
	if !acmeTokenRe.MatchString(token) {
		return false
	}

	host := myhttp.NormalizeHost(r.Host)
	domain, ok := s.lookupDomain(host)
	if !ok || domain == nil {
		return false
	}
	if !domain.ACMEHTTP01Passthrough {
		return false
	}
	if domain.OriginAddr == "" {
		return false
	}

	port := domain.ACMEHTTP01Port
	if port <= 0 || port > 65535 {
		port = defaultACMEHTTP01Port
	}

	targetURL := &url.URL{
		Scheme: "http",
		Host:   joinHostPort(domain.OriginAddr, port),
		Path:   acmeChallengePrefix + token,
	}

	ctx, cancel := context.WithTimeout(r.Context(), acmeHTTP01Timeout)
	defer cancel()

	upReq, err := http.NewRequestWithContext(ctx, r.Method, targetURL.String(), nil)
	if err != nil {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return true
	}
	upReq.Host = host
	upReq.Header.Set("User-Agent", "flaron-acme-http01/1.0")
	// Deliberately do NOT forward Cookie, Authorization, Proxy-Authorization,
	// or arbitrary client headers to an unencrypted HTTP-01 endpoint.

	var resp *http.Response
	if domain.OriginTunnelEnabled && s.tunnelHub != nil && domain.OriginName != "" {
		resp, err = s.tunnelHub.RoundTrip(domain.OriginName, upReq)
	} else {
		client := &http.Client{
			Timeout: acmeHTTP01Timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{
				Proxy:                 nil,
				DialContext:           s.dialOriginContextWithTimeout(acmeHTTP01Timeout),
				DisableKeepAlives:     true,
				ResponseHeaderTimeout: acmeHTTP01Timeout,
			},
		}
		resp, err = client.Do(upReq)
	}
	if err != nil {
		s.logger.Debug("acme http-01 upstream error", "host", host, "err", err)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return true
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNotFound)
		return true
	}
	if resp.StatusCode != http.StatusOK {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return true
	}

	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		return true
	}

	// Read at most acmeHTTP01MaxBody+1 bytes to enforce strict size cap.
	body, err := io.ReadAll(io.LimitReader(resp.Body, acmeHTTP01MaxBody+1))
	if err != nil || len(body) > acmeHTTP01MaxBody {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return true
	}
	keyAuth := strings.TrimRight(string(body), "\r\n")
	if !isValidACMEKeyAuthorization(token, keyAuth) {
		s.logger.Warn("acme http-01 rejected invalid upstream key-authorization", "host", host)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return true
	}

	out := []byte(keyAuth)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
	return true
}

func isValidACMEKeyAuthorization(token, body string) bool {
	prefix := token + "."
	if !strings.HasPrefix(body, prefix) {
		return false
	}
	thumb := strings.TrimPrefix(body, prefix)
	return acmeThumbprintRe.MatchString(thumb)
}

// ACMEHTTP01Middleware wraps next so edge-owned and origin-passthrough
// /.well-known/acme-challenge/<token> requests are handled before Shield,
// Halo, and WAF.
func (s *Server) ACMEHTTP01Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.HandleEdgeACMEHTTP01(w, r) {
			return
		}
		if s.HandleACMEHTTP01(w, r) {
			return
		}
		next.ServeHTTP(w, r)
	})
}
