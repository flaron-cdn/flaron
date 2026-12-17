package comet

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/proxy"
	quasarbackend "github.com/flaron-cdn/flaron/internal/quasar/backend"
)

var (
	errSSRFBlocked       = errors.New("comet: blocked target IP address")
	errInvalidUpstream   = errors.New("comet: invalid upstream URL")
	errTooManyRedirects  = errors.New("comet: too many upstream redirects")
	errOriginNotFound    = errors.New("comet: named origin not found")
	errQuasarUnavailable = errors.New("comet: quasar resolver not configured")
)

var (
	alibabaMetadataIP = netip.MustParseAddr("100.100.100.200")
	awsIPv6IMDS       = netip.MustParseAddr("fd00:ec2::254")
)

type fetchResult struct {
	Status        int
	Definitive    bool
	FromPeer      bool
	Body          io.ReadCloser
	ContentType   string
	ContentLength int64
	ETag          string
	LastModified  time.Time
	ExpiresAt     time.Time
}

func isBlockedIP(ip netip.Addr, disableLoopbackCheck bool) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return true
	}
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	if ip == alibabaMetadataIP || ip == awsIPv6IMDS {
		return true
	}
	if !disableLoopbackCheck && ip.IsLoopback() {
		return true
	}
	return false
}

func newSSRFProtectedDialer(timeout time.Duration, disableLoopbackCheck bool) *net.Dialer {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return errSSRFBlocked
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return errSSRFBlocked
			}
			if isBlockedIP(addr, disableLoopbackCheck) {
				return fmt.Errorf("%w: %s", errSSRFBlocked, addr.String())
			}
			return nil
		},
	}
}

func (m *Manager) buildHTTPClient(tlsCfg *tls.Config, dialTimeout, tlsTimeout, hdrTimeout time.Duration, ssrfGuard bool) *http.Client {
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	if tlsTimeout <= 0 {
		tlsTimeout = 10 * time.Second
	}
	if hdrTimeout <= 0 {
		hdrTimeout = 30 * time.Second
	}

	var dialer *net.Dialer
	if ssrfGuard {
		dialer = newSSRFProtectedDialer(dialTimeout, m.disableSSRFCheck)
	} else {
		dialer = &net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: 30 * time.Second,
		}
	}

	tr := &http.Transport{
		Proxy:                 nil, // Never inherit HTTP(S)_PROXY from environment.
		DialContext:           dialer.DialContext,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   tlsTimeout,
		ResponseHeaderTimeout: hdrTimeout,
		IdleConnTimeout:       60 * time.Second,
		MaxIdleConnsPerHost:   16,
		ForceAttemptHTTP2:     true,
	}

	return &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxUpstreamRedirect {
				return errTooManyRedirects
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("%w: redirect to unsupported scheme %q", errInvalidUpstream, req.URL.Scheme)
			}
			if req.URL.User != nil {
				return fmt.Errorf("%w: userinfo in redirect URL not allowed", errInvalidUpstream)
			}
			// Never leak X-Comet-Origin-Secret across hosts or on HTTPS -> HTTP downgrade.
			if len(via) > 0 {
				orig := via[0]
				sameHost := strings.EqualFold(req.URL.Host, orig.URL.Host)
				schemeDowngrade := strings.EqualFold(orig.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https")
				if !sameHost || schemeDowngrade {
					req.Header.Del(HeaderOriginSecret)
				}
			}
			return nil
		},
	}
}

// fetchFromUpstreams iterates through profile.UpstreamUrls in strict priority
// order. Every non-200 response body is closed immediately. A healthy upstream
// returning a definitive error (404/403/410) is preserved even if a subsequent
// fallback upstream fails with a connection error or 5xx.
func (m *Manager) fetchFromUpstreams(ctx context.Context, profile *pb.CometProfile, normPath string) *fetchResult {
	if profile == nil || len(profile.UpstreamUrls) == 0 {
		return &fetchResult{Status: http.StatusBadGateway}
	}

	timeout := effectiveUpstreamTimeout(profile)
	var (
		bestDefinitive int
		last5xx        int
		lastTimedOut   bool
	)

	for _, rawUpstream := range profile.UpstreamUrls {
		rawUpstream = strings.TrimSpace(rawUpstream)
		if rawUpstream == "" {
			continue
		}
		if ctx.Err() != nil {
			return &fetchResult{Status: http.StatusGatewayTimeout}
		}

		res, err := m.fetchSingleUpstream(ctx, profile, rawUpstream, normPath, timeout)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				lastTimedOut = true
			}
			m.logger.Debug("comet upstream error",
				"profile", profile.Name,
				"upstream", sanitizeUpstreamLog(rawUpstream),
				"path", normPath,
				"err", err,
			)
			continue
		}

		if res.Status == http.StatusOK {
			if !contentTypeAllowed(res.ContentType, profile.AllowedContentTypes) {
				if res.Body != nil {
					_ = res.Body.Close()
				}
				if bestDefinitive == 0 {
					bestDefinitive = http.StatusForbidden
				}
				continue
			}
			return res
		}

		if res.Body != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
			_ = res.Body.Close()
		}

		switch res.Status {
		case http.StatusNotFound, http.StatusForbidden, http.StatusGone:
			if bestDefinitive == 0 {
				bestDefinitive = res.Status
			}
		default:
			if res.Status >= 500 {
				last5xx = res.Status
			} else if bestDefinitive == 0 {
				bestDefinitive = res.Status
			}
		}
	}

	if bestDefinitive != 0 {
		return &fetchResult{Status: bestDefinitive, Definitive: true}
	}
	if last5xx != 0 {
		return &fetchResult{Status: last5xx}
	}
	if lastTimedOut {
		return &fetchResult{Status: http.StatusGatewayTimeout}
	}
	return &fetchResult{Status: http.StatusBadGateway}
}

func (m *Manager) fetchSingleUpstream(
	ctx context.Context,
	profile *pb.CometProfile,
	rawUpstream, normPath string,
	timeout time.Duration,
) (*fetchResult, error) {
	u, err := url.Parse(rawUpstream)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("%w: %q", errInvalidUpstream, rawUpstream)
	}

	var originSecret string
	if profile != nil {
		originSecret = profile.UpstreamOriginSecret
	}

	switch strings.ToLower(u.Scheme) {
	case "origin":
		return m.fetchOriginUpstream(ctx, u, normPath, timeout, originSecret)
	case "quasar":
		return m.fetchQuasarUpstream(ctx, u, normPath, timeout)
	case "http", "https":
		return m.fetchHTTPUpstream(ctx, u, normPath, timeout, originSecret)
	default:
		return nil, fmt.Errorf("%w: unsupported scheme %q", errInvalidUpstream, u.Scheme)
	}
}

func (m *Manager) fetchOriginUpstream(ctx context.Context, u *url.URL, normPath string, timeout time.Duration, originSecret string) (*fetchResult, error) {
	if m.originResolver == nil {
		return nil, errOriginNotFound
	}
	originName := u.Host
	info, ok := m.originResolver.LookupOrigin(originName)
	if !ok || info == nil || strings.TrimSpace(info.Addr) == "" {
		return nil, fmt.Errorf("%w: %s", errOriginNotFound, originName)
	}

	scheme := "http"
	port := info.Port
	if info.TLS {
		scheme = "https"
		if port <= 0 {
			port = 443
		}
	} else if port <= 0 {
		port = 80
	}

	hostPort := net.JoinHostPort(strings.Trim(info.Addr, "[]"), strconv.Itoa(int(port)))
	targetURL := joinUpstreamPath(scheme, hostPort, u.Path, normPath)

	var tlsCfg *tls.Config
	if info.TLS {
		sni := strings.TrimSpace(info.SNI)
		if sni == "" {
			sni = strings.Trim(info.Addr, "[]")
		}
		if m.originCATrust != nil {
			verifyMode := info.TLSVerifyMode
			if verifyMode == pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_UNSPECIFIED {
				if info.TLSInsecureSkipVerify {
					verifyMode = pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_PERMISSIVE_WARN
				} else {
					verifyMode = pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT
				}
			}
			tlsCfg = m.originCATrust.TLSConfigForOrigin(proxy.OriginTLSOptions{
				OriginHost:    hostPort,
				ServerName:    sni,
				VerifyMode:    verifyMode,
				CATrustPolicy: info.CATrustPolicy,
				TrustedCAIDs:  info.TrustedCAIDs,
			})
		} else {
			tlsCfg = &tls.Config{
				ServerName:         sni,
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: info.TLSInsecureSkipVerify, //nolint:gosec // explicit origin setting when trust store is absent
			}
		}
	}

	dialTO := minNonZeroDuration(info.DialTimeout, timeout)
	tlsTO := minNonZeroDuration(info.TLSHandshakeTimeout, timeout)
	hdrTO := minNonZeroDuration(info.ResponseHeaderTimeout, timeout)

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	client := m.buildHTTPClient(tlsCfg, dialTO, tlsTO, hdrTO, false)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	if sni := strings.TrimSpace(info.SNI); sni != "" {
		req.Host = sni
	}
	req.Header.Set("User-Agent", "Flaron-Comet/1.0")
	req.Header.Set("Accept-Encoding", "identity")
	if originSecret != "" {
		req.Header.Set(HeaderOriginSecret, originSecret)
	}

	resp, err := client.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	return httpRespToFetchResult(resp, cancel), nil
}

func (m *Manager) fetchQuasarUpstream(ctx context.Context, u *url.URL, normPath string, timeout time.Duration) (*fetchResult, error) {
	if m.quasarResolver == nil {
		return nil, errQuasarUnavailable
	}
	bucketID := u.Host
	objPath, _ := splitPathQuery(normPath)
	fullPath := joinCleanPath(u.Path, objPath)
	objKey := strings.TrimPrefix(fullPath, "/")
	if objKey == "" || strings.Contains(objKey, "..") {
		return &fetchResult{Status: http.StatusNotFound, Definitive: true}, nil
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	backend, err := m.quasarResolver.ForBucket(reqCtx, bucketID)
	if err != nil {
		cancel()
		if errors.Is(err, quasarbackend.ErrBucketNotFound) {
			return &fetchResult{Status: http.StatusNotFound, Definitive: true}, nil
		}
		return nil, err
	}

	rc, info, err := backend.Get(reqCtx, objKey)
	if err != nil {
		cancel()
		if errors.Is(err, quasarbackend.ErrObjectNotFound) || errors.Is(err, quasarbackend.ErrBucketNotFound) {
			return &fetchResult{Status: http.StatusNotFound, Definitive: true}, nil
		}
		return nil, err
	}

	res := &fetchResult{
		Status:        http.StatusOK,
		Body:          &cancelOnCloseReadCloser{ReadCloser: rc, cancel: cancel},
		ContentLength: -1,
	}
	if info != nil {
		res.ContentType = info.ContentType
		res.ETag = info.ETag
		if info.Size >= 0 {
			res.ContentLength = info.Size
		}
		res.LastModified = info.UpdatedAt
	}
	if res.ContentType == "" {
		res.ContentType = detectContentTypeFromPath(objPath)
	}
	return res, nil
}

func (m *Manager) fetchHTTPUpstream(ctx context.Context, u *url.URL, normPath string, timeout time.Duration, originSecret string) (*fetchResult, error) {
	if u.User != nil {
		return nil, fmt.Errorf("%w: userinfo not allowed", errInvalidUpstream)
	}
	targetURL := joinUpstreamPath(strings.ToLower(u.Scheme), u.Host, u.Path, normPath)

	var tlsCfg *tls.Config
	if strings.EqualFold(u.Scheme, "https") {
		if m.originCATrust != nil {
			tlsCfg = m.originCATrust.TLSConfig(u.Host, u.Hostname(), false)
		} else {
			tlsCfg = &tls.Config{
				ServerName: u.Hostname(),
				MinVersion: tls.VersionTLS12,
			}
		}
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	client := m.buildHTTPClient(tlsCfg, timeout, timeout, timeout, true)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("User-Agent", "Flaron-Comet/1.0")
	req.Header.Set("Accept-Encoding", "identity")
	if originSecret != "" {
		req.Header.Set(HeaderOriginSecret, originSecret)
	}

	resp, err := client.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	return httpRespToFetchResult(resp, cancel), nil
}

func httpRespToFetchResult(resp *http.Response, cancel context.CancelFunc) *fetchResult {
	var lm time.Time
	if raw := resp.Header.Get("Last-Modified"); raw != "" {
		if parsed, err := http.ParseTime(raw); err == nil {
			lm = parsed
		}
	}
	return &fetchResult{
		Status:        resp.StatusCode,
		Body:          &cancelOnCloseReadCloser{ReadCloser: resp.Body, cancel: cancel},
		ContentType:   resp.Header.Get("Content-Type"),
		ContentLength: resp.ContentLength,
		ETag:          resp.Header.Get("ETag"),
		LastModified:  lm,
	}
}

type cancelOnCloseReadCloser struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelOnCloseReadCloser) Close() error {
	err := c.ReadCloser.Close()
	if c.cancel != nil {
		c.cancel()
	}
	return err
}

func splitPathQuery(normPath string) (cleanPath, rawQuery string) {
	if idx := strings.IndexByte(normPath, '?'); idx != -1 {
		return normPath[:idx], normPath[idx+1:]
	}
	return normPath, ""
}

func joinCleanPath(basePath, relPath string) string {
	basePath = strings.TrimRight(basePath, "/")
	if !strings.HasPrefix(relPath, "/") {
		relPath = "/" + relPath
	}
	joined := path.Clean(basePath + relPath)
	if !strings.HasPrefix(joined, "/") {
		joined = "/" + joined
	}
	return joined
}

func joinUpstreamPath(scheme, host, basePath, normPath string) string {
	p, q := splitPathQuery(normPath)
	fullPath := joinCleanPath(basePath, p)
	u := &url.URL{
		Scheme:   scheme,
		Host:     host,
		Path:     fullPath,
		RawQuery: q,
	}
	return u.String()
}

func contentTypeAllowed(rawCT string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	mediaType := strings.TrimSpace(strings.ToLower(rawCT))
	if mt, _, err := mime.ParseMediaType(mediaType); err == nil {
		mediaType = strings.ToLower(mt)
	} else if idx := strings.IndexByte(mediaType, ';'); idx != -1 {
		mediaType = strings.TrimSpace(mediaType[:idx])
	}
	if mediaType == "" {
		return false
	}
	for _, pat := range allowed {
		pat = strings.TrimSpace(strings.ToLower(pat))
		if pat == "" {
			continue
		}
		if pat == "*" || pat == "*/*" {
			return true
		}
		if strings.HasSuffix(pat, "/*") {
			pat = strings.TrimSuffix(pat, "*")
		}
		if strings.HasSuffix(pat, "/") {
			if strings.HasPrefix(mediaType, pat) {
				return true
			}
			continue
		}
		if mediaType == pat {
			return true
		}
	}
	return false
}

func detectContentTypeFromPath(p string) string {
	if ext := path.Ext(p); ext != "" {
		if ct := mime.TypeByExtension(ext); ct != "" {
			return ct
		}
	}
	return "application/octet-stream"
}

func minNonZeroDuration(a, b time.Duration) time.Duration {
	if a <= 0 {
		return b
	}
	if b <= 0 {
		return a
	}
	if a < b {
		return a
	}
	return b
}

func sanitizeUpstreamLog(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid>"
	}
	u.User = nil
	u.RawQuery = ""
	return u.String()
}
