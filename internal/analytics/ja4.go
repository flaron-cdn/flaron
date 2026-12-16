package analytics

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
)

type ja4ConnCtxKey struct{}
type ja4ValueCtxKey struct{}

// JA4ConnState holds the computed JA4 fingerprint for an accepted TLS
// connection. Attach via WithJA4ConnContext in http.Server.ConnContext and
// populate via RecordClientHelloJA4 in tls.Config.GetConfigForClient.
type JA4ConnState struct {
	fp atomic.Value // stores string
}

// Set stores the computed JA4 fingerprint on the connection state.
func (s *JA4ConnState) Set(fp string) {
	if s == nil || fp == "" {
		return
	}
	s.fp.Store(fp)
}

// Get returns the stored JA4 fingerprint, or "" if unavailable.
func (s *JA4ConnState) Get() string {
	if s == nil {
		return ""
	}
	v, _ := s.fp.Load().(string)
	return v
}

// WithJA4ConnContext attaches a JA4ConnState to a connection's context so
// tls.Config.GetConfigForClient can record the ClientHello fingerprint and
// downstream HTTP handlers can read it via JA4FromRequest.
func WithJA4ConnContext(ctx context.Context, _ net.Conn) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, ja4ConnCtxKey{}, &JA4ConnState{})
}

// RecordClientHelloJA4 computes the JA4 fingerprint for hello and stores it in
// the JA4ConnState attached to ctx (typically hello.Context()). Returns the
// computed fingerprint string.
func RecordClientHelloJA4(ctx context.Context, hello *tls.ClientHelloInfo) string {
	fp := ComputeJA4(hello)
	if fp == "" || ctx == nil {
		return fp
	}
	if st, ok := ctx.Value(ja4ConnCtxKey{}).(*JA4ConnState); ok && st != nil {
		st.Set(fp)
	}
	return fp
}

// WithJA4 attaches an explicit JA4 fingerprint string to ctx (useful in tests
// or custom listeners).
func WithJA4(ctx context.Context, fp string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, ja4ValueCtxKey{}, fp)
}

// JA4FromContext returns the JA4 fingerprint associated with ctx, or "".
func JA4FromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if fp, ok := ctx.Value(ja4ValueCtxKey{}).(string); ok && fp != "" {
		return fp
	}
	if st, ok := ctx.Value(ja4ConnCtxKey{}).(*JA4ConnState); ok && st != nil {
		return st.Get()
	}
	return ""
}

// JA4FromRequest returns the JA4 fingerprint associated with r, or "".
func JA4FromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	return JA4FromContext(r.Context())
}

// ComputeJA4 computes a compact JA4-style TLS ClientHello fingerprint:
//
//	t<ver><sni><cc><ec><alpn>_<cipher_hash12>_<feature_hash12>
//
// GREASE values (0x?a?a) are ignored so Chromium GREASE rotation yields a
// stable fingerprint per client stack.
func ComputeJA4(hello *tls.ClientHelloInfo) string {
	if hello == nil {
		return ""
	}

	ver := ja4TLSVersion(hello.SupportedVersions)
	sni := "i"
	if hello.ServerName != "" && net.ParseIP(hello.ServerName) == nil {
		sni = "d"
	}

	ciphers := make([]uint16, 0, len(hello.CipherSuites))
	for _, c := range hello.CipherSuites {
		if !isGREASE(c) {
			ciphers = append(ciphers, c)
		}
	}
	cc := len(ciphers)
	if cc > 99 {
		cc = 99
	}

	// Estimate extension count from parsed ClientHelloInfo fields (Go's stdlib
	// does not expose raw wire extension IDs).
	extCount := 0
	if hello.ServerName != "" {
		extCount++
	}
	if len(hello.SupportedCurves) > 0 {
		extCount++
	}
	if len(hello.SupportedPoints) > 0 {
		extCount++
	}
	if len(hello.SignatureSchemes) > 0 {
		extCount++
	}
	if len(hello.SupportedProtos) > 0 {
		extCount++
	}
	if len(hello.SupportedVersions) > 0 {
		extCount++
	}
	if extCount > 99 {
		extCount = 99
	}

	alpn := ja4ALPN(hello.SupportedProtos)

	// Cipher hash: sorted hex CSV -> SHA-256 first 12 hex chars.
	cipherHash := "000000000000"
	if len(ciphers) > 0 {
		sort.Slice(ciphers, func(i, j int) bool { return ciphers[i] < ciphers[j] })
		var sb strings.Builder
		for i, c := range ciphers {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(fmt.Sprintf("%04x", c))
		}
		sum := sha256.Sum256([]byte(sb.String()))
		cipherHash = hex.EncodeToString(sum[:6])
	}

	// Feature/extension hash: sorted curves + sorted sig schemes + ALPN list.
	curves := make([]uint16, 0, len(hello.SupportedCurves))
	for _, crv := range hello.SupportedCurves {
		v := uint16(crv)
		if !isGREASE(v) {
			curves = append(curves, v)
		}
	}
	sort.Slice(curves, func(i, j int) bool { return curves[i] < curves[j] })

	sigs := make([]uint16, 0, len(hello.SignatureSchemes))
	for _, sig := range hello.SignatureSchemes {
		v := uint16(sig)
		if !isGREASE(v) {
			sigs = append(sigs, v)
		}
	}
	sort.Slice(sigs, func(i, j int) bool { return sigs[i] < sigs[j] })

	extHash := "000000000000"
	if len(curves) > 0 || len(sigs) > 0 || len(hello.SupportedProtos) > 0 {
		var sb strings.Builder
		for i, c := range curves {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(fmt.Sprintf("%04x", c))
		}
		sb.WriteByte('_')
		for i, s := range sigs {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(fmt.Sprintf("%04x", s))
		}
		if len(hello.SupportedProtos) > 0 {
			sb.WriteByte('_')
			sb.WriteString(strings.Join(hello.SupportedProtos, ","))
		}
		sum := sha256.Sum256([]byte(sb.String()))
		extHash = hex.EncodeToString(sum[:6])
	}

	return fmt.Sprintf("t%s%s%02d%02d%s_%s_%s", ver, sni, cc, extCount, alpn, cipherHash, extHash)
}

func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func ja4TLSVersion(versions []uint16) string {
	var maxVer uint16
	for _, v := range versions {
		if isGREASE(v) {
			continue
		}
		if v > maxVer {
			maxVer = v
		}
	}
	switch maxVer {
	case tls.VersionTLS13:
		return "13"
	case tls.VersionTLS12:
		return "12"
	case tls.VersionTLS11:
		return "11"
	case tls.VersionTLS10:
		return "10"
	default:
		return "00"
	}
}

func ja4ALPN(protos []string) string {
	if len(protos) == 0 || protos[0] == "" {
		return "00"
	}
	p := protos[0]
	if p == "http/1.1" {
		return "h1"
	}
	if len(p) == 1 {
		return string([]byte{p[0], p[0]})
	}
	first := p[0]
	last := p[len(p)-1]
	if isAlnumASCII(first) && isAlnumASCII(last) {
		return string([]byte{first, last})
	}
	return fmt.Sprintf("%02x", first)[:1] + fmt.Sprintf("%02x", last)[1:]
}

func isAlnumASCII(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// ParseJA4Header extracts TLS version ("13","12",...), cipher count, and ALPN
// ("h2","h1","00") from a JA4 string produced by ComputeJA4.
func ParseJA4Header(fp string) (tlsVer string, cipherCount int, alpn string, ok bool) {
	if len(fp) < 10 || fp[0] != 't' {
		return "", 0, "", false
	}
	tlsVer = fp[1:3]
	cc, err := strconv.Atoi(fp[4:6])
	if err != nil {
		return "", 0, "", false
	}
	alpn = fp[8:10]
	return tlsVer, cc, alpn, true
}
