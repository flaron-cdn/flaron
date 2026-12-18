package analytics

import (
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"time"
)

// MiddlewareOptions configures optional enrichment for the analytics middleware.
type MiddlewareOptions struct {
	ASNReader *ASNReader
}

// Middleware wraps an http.Handler and records request & security events to Engine.
func Middleware(engine *Engine, next http.Handler) http.Handler {
	return MiddlewareWithOptions(engine, MiddlewareOptions{}, next)
}

// MiddlewareWithOptions wraps an http.Handler, attaches a per-request SignalSink
// (for explicit WAF, Shield, and GeoIP signals), extracts JA4/UA/ASN/subnet
// signals, and records enriched RequestEvents to Engine.
func MiddlewareWithOptions(engine *Engine, opts MiddlewareOptions, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		r, sink := WithSignalSink(r)
		rw := &responseCapture{ResponseWriter: w, statusCode: http.StatusOK}
		next.ServeHTTP(rw, r)
		durationMs := float64(time.Since(start)) / float64(time.Millisecond)
		if durationMs <= 0 {
			durationMs = 0.01
		}

		host := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}

		clientIP := extractRequestIP(r)
		subnet := SubnetPrefixFromString(clientIP)
		ja4 := JA4FromRequest(r)
		proto := NormalizeProtocol(r.Proto)
		ua := r.UserAgent()
		uaClass := ClassifyUA(ua, r.Header, r.Proto, ja4)

		snap := sink.snapshot()
		country := snap.country
		if country == "" {
			country = strings.ToUpper(strings.TrimSpace(r.Header.Get("X-Geo-Country")))
		}
		asn := snap.asn
		asnOrg := snap.asnOrg
		if asn == "" && opts.ASNReader != nil {
			info := opts.ASNReader.LookupString(clientIP)
			asn = info.Code
			asnOrg = info.Org
		}
		if asn == "" {
			if hdrASN := strings.TrimSpace(r.Header.Get("X-Geo-ASN")); hdrASN != "" {
				asn = strings.ToUpper(hdrASN)
			}
		}

		cacheStatus := parseCacheHeader(rw.Header().Get("X-Cache-Status"))
		cometStatus := parseCometHeader(rw.Header().Get("X-Comet-Status"))
		tlsVersion := tlsVersionLabel(r.TLS)
		torSource := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Flaron-Tor")))

		bytesIn := r.ContentLength
		if bytesIn < 0 {
			bytesIn = 0
		}

		engine.Record(RequestEvent{
			Timestamp:       time.Now(),
			Domain:          host,
			StatusCode:      rw.statusCode,
			BytesIn:         bytesIn,
			BytesOut:        rw.bytesWritten,
			CacheStatus:     cacheStatus,
			CometStatus:     cometStatus,
			DurationMs:      durationMs,
			TLSVersion:      tlsVersion,
			Country:         country,
			WAFBlocked:      snap.wafBlocked,
			WAFRuleID:       snap.wafRuleID,
			ClientIP:        clientIP,
			Subnet:          subnet,
			ASN:             asn,
			ASNOrg:          asnOrg,
			Method:          r.Method,
			Path:            r.URL.Path,
			Protocol:        proto,
			JA4:             ja4,
			UserAgent:       ua,
			UAClass:         uaClass.Class,
			SpoofMismatch:   uaClass.SpoofMismatch,
			MismatchFlags:   uaClass.MismatchFlags,
			ShieldAction:    snap.shieldAction,
			ShieldReason:    snap.shieldReason,
			ShieldRuleID:    snap.shieldRuleID,
			HeadlessScore:   snap.headlessScore,
			HeadlessSignals: snap.headlessSignals,
			PoWSolveMs:      snap.powSolveMs,
			TorSource:       torSource,
		})
	})
}

func extractRequestIP(r *http.Request) string {
	if realIP := strings.TrimSpace(r.Header.Get("X-Real-Ip")); realIP != "" {
		if h, _, err := net.SplitHostPort(realIP); err == nil {
			return h
		}
		return realIP
	}
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return strings.TrimSpace(r.RemoteAddr)
}

type responseCapture struct {
	http.ResponseWriter
	statusCode   int
	bytesWritten int64
	wroteHeader  bool
}

func (r *responseCapture) WriteHeader(code int) {
	if !r.wroteHeader {
		r.statusCode = code
		r.wroteHeader = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *responseCapture) Write(b []byte) (int, error) {
	if !r.wroteHeader {
		r.wroteHeader = true
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytesWritten += int64(n)
	return n, err
}

// Flush delegates http.Flusher for streaming/SSE responses.
func (r *responseCapture) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap returns the underlying ResponseWriter for http.ResponseController.
func (r *responseCapture) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func parseCacheHeader(s string) CacheStatus {
	switch strings.ToUpper(s) {
	case "HIT", "STALE":
		return CacheHit
	case "MISS":
		return CacheMiss
	default:
		return CacheBypass
	}
}

func parseCometHeader(s string) CometStatus {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "HIT":
		return CometHit
	case "PEER-HIT":
		return CometPeerHit
	case "NEG-HIT":
		return CometNegHit
	case "MISS":
		return CometMiss
	default:
		return CometNone
	}
}

func tlsVersionLabel(state *tls.ConnectionState) string {
	if state == nil {
		return "plain"
	}
	switch state.Version {
	case tls.VersionTLS13:
		return "tls13"
	case tls.VersionTLS12:
		return "tls12"
	case tls.VersionTLS11:
		return "tls11"
	case tls.VersionTLS10:
		return "tls10"
	default:
		return "tls13"
	}
}
