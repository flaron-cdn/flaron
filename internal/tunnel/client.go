package tunnel

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/net/http2"
)

// ClientConfig configures an outbound tunnel agent connecting to a single edge.
type ClientConfig struct {
	EdgeURL          string // e.g. "wss://edge.example.com/.edge/tunnel"
	HostHeader       string // Optional Host/SNI override when dialing edge IP directly
	Token            string
	UpstreamURL      string // e.g. "http://127.0.0.1:8080"
	InsecureUpstream bool
	InsecureEdgeTLS  bool // For tests only
	Logger           *slog.Logger
}

// RunClientSession dials one edge, establishes HTTP/2 over WebSocket, and serves
// proxied HTTP + WebSocket streams until ctx is canceled or the connection drops.
func RunClientSession(ctx context.Context, cfg ClientConfig) error {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	upURL, err := url.Parse(cfg.UpstreamURL)
	if err != nil {
		return fmt.Errorf("parse upstream url: %w", err)
	}

	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				ServerName:         cfg.HostHeader,
				InsecureSkipVerify: cfg.InsecureEdgeTLS, //nolint:gosec // test-only override
				MinVersion:         tls.VersionTLS12,
			},
		},
	}
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+strings.TrimSpace(cfg.Token))
	if cfg.HostHeader != "" {
		hdr.Set("Host", cfg.HostHeader)
	}

	ws, _, err := websocket.Dial(ctx, cfg.EdgeURL, &websocket.DialOptions{
		HTTPClient:   httpClient,
		HTTPHeader:   hdr,
		Subprotocols: []string{"flaron-tunnel-v1"},
	})
	if err != nil {
		return fmt.Errorf("dial edge %s: %w", cfg.EdgeURL, err)
	}
	defer func() { _ = ws.Close(websocket.StatusNormalClosure, "closing") }()

	netConn := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upURL)
			if pr.In.Host != "" {
				pr.Out.Host = pr.In.Host
			}
		},
		FlushInterval: -1,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: cfg.InsecureUpstream, //nolint:gosec // explicit CLI flag for local self-signed origin
				MinVersion:         tls.VersionTLS12,
			},
			ForceAttemptHTTP2: false,
		},
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get(HeaderUpgrade), "websocket") {
			handleClientWebSocket(w, r, upURL, cfg.InsecureUpstream)
			return
		}
		rp.ServeHTTP(w, r)
	})

	h2s := &http2.Server{}
	h2s.ServeConn(netConn, &http2.ServeConnOpts{
		Context: ctx,
		Handler: handler,
	})
	return nil
}

func handleClientWebSocket(w http.ResponseWriter, r *http.Request, upURL *url.URL, insecure bool) {
	hostPort := upURL.Host
	if !strings.Contains(hostPort, ":") {
		if strings.EqualFold(upURL.Scheme, "https") {
			hostPort = net.JoinHostPort(hostPort, "443")
		} else {
			hostPort = net.JoinHostPort(hostPort, "80")
		}
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var (
		upConn net.Conn
		err    error
	)
	if strings.EqualFold(upURL.Scheme, "https") {
		upConn, err = tls.DialWithDialer(dialer, "tcp", hostPort, &tls.Config{
			InsecureSkipVerify: insecure, //nolint:gosec // explicit flag
			MinVersion:         tls.VersionTLS12,
		})
	} else {
		upConn, err = dialer.DialContext(r.Context(), "tcp", hostPort)
	}
	if err != nil {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	defer func() { _ = upConn.Close() }()

	origMethod := r.Header.Get(HeaderOrigMethod)
	if origMethod == "" {
		origMethod = http.MethodGet
	}
	origPath := r.Header.Get(HeaderOrigPath)
	if origPath == "" {
		origPath = "/"
	}
	origHost := r.Header.Get(HeaderOrigHost)
	if origHost == "" {
		origHost = upURL.Host
	}
	wsUpgrade := r.Header.Get("X-Flaron-Tunnel-WS-Upgrade")
	if wsUpgrade == "" {
		wsUpgrade = "websocket"
	}
	if strings.ContainsAny(origMethod, "\r\n ") ||
		strings.ContainsAny(origPath, "\r\n ") ||
		strings.ContainsAny(origHost, "\r\n") ||
		strings.ContainsAny(wsUpgrade, "\r\n") {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "%s %s HTTP/1.1\r\nHost: %s\r\n", origMethod, origPath, origHost)
	reqBuf.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&reqBuf, "Upgrade: %s\r\n", wsUpgrade)
	for k, vals := range r.Header {
		lk := strings.ToLower(k)
		if lk == "host" || lk == "connection" || lk == "upgrade" || lk == "http2-settings" || strings.HasPrefix(lk, "x-flaron-tunnel-") {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&reqBuf, "%s: %s\r\n", k, v)
		}
	}
	reqBuf.WriteString("\r\n")
	if _, err := upConn.Write([]byte(reqBuf.String())); err != nil {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}

	br := bufio.NewReader(upConn)
	upResp, err := http.ReadResponse(br, nil)
	if err != nil {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	if upResp.StatusCode != http.StatusSwitchingProtocols {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}

	for k, vals := range upResp.Header {
		lk := strings.ToLower(k)
		// HTTP/2 forbids connection-specific headers in response headers; keep
		// Sec-WebSocket-* and re-emit Upgrade/Connection on the edge's 101 reply.
		if lk == "connection" || lk == "keep-alive" || lk == "upgrade" || lk == "transfer-encoding" {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	if fl != nil {
		fl.Flush()
	}

	// Splice HTTP/2 stream <-> backend WebSocket TCP connection.
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upConn, r.Body)
		done <- struct{}{}
	}()
	go func() {
		if n := br.Buffered(); n > 0 {
			_, _ = io.CopyN(flushWriter{w: w, fl: fl}, br, int64(n))
		}
		_, _ = io.Copy(flushWriter{w: w, fl: fl}, upConn)
		done <- struct{}{}
	}()
	<-done
}

type flushWriter struct {
	w  io.Writer
	fl http.Flusher
}

func (fw flushWriter) Write(p []byte) (int, error) {
	n, err := fw.w.Write(p)
	if fw.fl != nil {
		fw.fl.Flush()
	}
	return n, err
}
