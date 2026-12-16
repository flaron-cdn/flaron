package admin

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

//go:embed all:dist
var distFS embed.FS

// RaftReader provides read access to Raft cluster state for the dashboard SSE stream.
type RaftReader interface {
	LocalID() string
	RaftState() string
	IsLeader() bool
	LeaderID() string
	RaftTerm() uint64
	VoterCount() int
}

// StoreReader provides read access to config data for SSE telemetry.
type StoreReader interface {
	ListDomains() []*pb.DomainConfig
	ListDNSZones() []*pb.ZoneConfig
	ListEdgeNodes() []*pb.EdgeNode
	GetCertMeta(domain string) (*pb.CertMetadata, bool)
	RaftIndex() uint64
}

// UIServerConfig holds dependencies for the embedded SvelteKit Admin SPA server.
type UIServerConfig struct {
	Store           StoreReader
	Auth            *Service
	Session         *SessionManager
	Raft            RaftReader
	Analytics       AnalyticsQuerier
	AuditLog        *AuditLog
	AuditStore      AuditStore
	DrainController NodeDrainController
	StartTime       time.Time
}

// UIServer serves the embedded Svelte 5 Admin SPA, session login/logout endpoints,
// and the single shared /sse/cluster JSON telemetry stream.
type UIServer struct {
	store           StoreReader
	auth            *Service
	session         *SessionManager
	raft            RaftReader
	analytics       AnalyticsQuerier
	auditStore      AuditStore
	drainController NodeDrainController
	startTime       time.Time
	spaFS           fs.FS
	indexHTML       []byte
}

// NewUIServer creates a UIServer backed by the embedded SvelteKit build in dist/.
func NewUIServer(cfg UIServerConfig) (*UIServer, error) {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		return nil, fmt.Errorf("sub dist fs: %w", err)
	}
	indexHTML, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		return nil, fmt.Errorf("read embedded dist/index.html: %w", err)
	}

	var auditStore AuditStore = cfg.AuditStore
	if auditStore == nil && cfg.AuditLog != nil {
		auditStore = cfg.AuditLog
	}

	return &UIServer{
		store:           cfg.Store,
		auth:            cfg.Auth,
		session:         cfg.Session,
		raft:            cfg.Raft,
		analytics:       cfg.Analytics,
		auditStore:      auditStore,
		drainController: cfg.DrainController,
		startTime:       cfg.StartTime,
		spaFS:           sub,
		indexHTML:       indexHTML,
	}, nil
}

// Routes returns an http.Handler serving login/logout, /sse/cluster, and the SPA.
func (s *UIServer) Routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("POST /login", s.handleLoginSubmit)
	mux.HandleFunc("POST /logout", s.handleLogout)
	mux.Handle("GET /sse/cluster", s.requireSession(http.HandlerFunc(s.handleSSECluster)))
	mux.HandleFunc("/", s.handleSPA)

	return addSecurityHeaders(mux)
}

func (s *UIServer) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(SessionCookieName)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		info, err := s.session.Verify(cookie.Value)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		ctx := SetAuthInfo(r.Context(), info)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func wantsJSON(r *http.Request) bool {
	ct := r.Header.Get("Content-Type")
	accept := r.Header.Get("Accept")
	return strings.Contains(ct, "application/json") ||
		strings.Contains(accept, "application/json") ||
		r.Header.Get("X-Flaron-Admin") == "1"
}

type loginJSONRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *UIServer) handleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	var username, password string
	isJSON := wantsJSON(r)

	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		var req loginJSONRequest
		r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
		username = strings.TrimSpace(req.Username)
		password = req.Password
	} else {
		if err := r.ParseForm(); err != nil {
			if isJSON {
				writeError(w, http.StatusBadRequest, "invalid form submission")
				return
			}
			http.Error(w, "invalid form submission", http.StatusBadRequest)
			return
		}
		username = strings.TrimSpace(r.FormValue("username"))
		password = r.FormValue("password")
	}

	info, err := s.auth.Login(username, password)
	if err != nil {
		if isJSON {
			writeError(w, http.StatusUnauthorized, "invalid username or password")
			return
		}
		http.Error(w, "invalid username or password", http.StatusUnauthorized)
		return
	}

	cookie, err := s.session.Create(info)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "session creation failed")
		return
	}
	http.SetCookie(w, cookie)

	if isJSON {
		writeJSON(w, http.StatusOK, MeResponse{
			Username:       info.Username,
			Role:           info.Role.String(),
			IsAdmin:        info.IsAdmin(),
			AllowedDomains: nonNilStrings(info.AllowedDomains),
		})
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *UIServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// handleSPA serves static build assets from dist/ (with long-term immutable caching
// for /_app/immutable/*) and falls back to dist/index.html for client-side routes.
func (s *UIServer) handleSPA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	cleanPath := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if cleanPath != "" && cleanPath != "." {
		if f, err := s.spaFS.Open(cleanPath); err == nil {
			info, statErr := f.Stat()
			_ = f.Close()
			if statErr == nil && !info.IsDir() {
				if strings.HasPrefix(cleanPath, "_app/immutable/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				if ext := path.Ext(cleanPath); ext != "" {
					if ct := mime.TypeByExtension(ext); ct != "" {
						w.Header().Set("Content-Type", ct)
					}
				}
				http.ServeFileFS(w, r, s.spaFS, cleanPath)
				return
			}
		}
		if strings.HasPrefix(cleanPath, "_app/") || strings.HasPrefix(cleanPath, "static/") {
			http.NotFound(w, r)
			return
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(s.indexHTML)
	}
}

type sseNodePayload struct {
	ID          string `json:"id"`
	Location    string `json:"location,omitempty"`
	PublicIP    string `json:"public_ip,omitempty"`
	PublicIPv6  string `json:"public_ipv6,omitempty"`
	RaftAddress string `json:"raft_address,omitempty"`
	Continent   string `json:"continent,omitempty"`
	Country     string `json:"country,omitempty"`
	RaftRole    string `json:"raft_role"`
	JoinedAt    string `json:"joined_at,omitempty"`
	Draining    bool   `json:"draining"`
	Healthy     bool   `json:"healthy"`
}

type sseClusterPayload struct {
	NodeID            string           `json:"node_id"`
	HealthStatus      string           `json:"health_status"`
	RaftState         string           `json:"raft_state"`
	LeaderID          string           `json:"leader_id"`
	RaftTerm          uint64           `json:"raft_term"`
	RaftIndex         uint64           `json:"raft_index"`
	VoterCount        int              `json:"voter_count"`
	UptimeSeconds     int64            `json:"uptime_seconds"`
	DomainCount       int              `json:"domain_count"`
	ZoneCount         int              `json:"zone_count"`
	CertCount         int              `json:"cert_count"`
	ExpiringCertCount int              `json:"expiring_cert_count"`
	Nodes             []sseNodePayload `json:"nodes"`
}

func (s *UIServer) buildSSEClusterPayload(ctx context.Context) sseClusterPayload {
	state := ""
	leaderID := ""
	nodeID := ""
	var term uint64
	voters := 0
	if s.raft != nil {
		state = s.raft.RaftState()
		leaderID = s.raft.LeaderID()
		nodeID = s.raft.LocalID()
		term = s.raft.RaftTerm()
		voters = s.raft.VoterCount()
	}

	healthStatus := "healthy"
	if state != "Leader" && state != "Follower" {
		healthStatus = "degraded"
	}

	var uptimeSeconds int64
	if !s.startTime.IsZero() {
		uptimeSeconds = int64(time.Since(s.startTime).Seconds())
	}

	domains := s.store.ListDomains()
	zones := s.store.ListDNSZones()
	edgeNodes := s.store.ListEdgeNodes()

	certCount := 0
	expiringCount := 0
	now := time.Now()
	soon := now.Add(14 * 24 * time.Hour)
	for _, d := range domains {
		if meta, ok := s.store.GetCertMeta(d.Domain); ok {
			certCount++
			if meta.NotAfter != nil && meta.NotAfter.AsTime().Before(soon) {
				expiringCount++
			}
		}
	}

	nodes := make([]sseNodePayload, 0, len(edgeNodes))
	for _, n := range edgeNodes {
		role := "follower"
		if n.Id == leaderID {
			role = "leader"
		}
		joined := ""
		if n.JoinedAt != nil {
			joined = n.JoinedAt.AsTime().UTC().Format(time.RFC3339)
		}
		draining := false
		if s.drainController != nil {
			dCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			if dr, err := s.drainController.GetNodeDrain(dCtx, n.Id); err == nil {
				draining = dr
			}
			cancel()
		}
		nodes = append(nodes, sseNodePayload{
			ID:          n.Id,
			Location:    n.Location,
			PublicIP:    n.PublicIp,
			PublicIPv6:  n.PublicIpv6,
			RaftAddress: n.RaftAddress,
			Continent:   n.Continent,
			Country:     n.Country,
			RaftRole:    role,
			JoinedAt:    joined,
			Draining:    draining,
			Healthy:     !draining,
		})
	}

	return sseClusterPayload{
		NodeID:            nodeID,
		HealthStatus:      healthStatus,
		RaftState:         state,
		LeaderID:          leaderID,
		RaftTerm:          term,
		RaftIndex:         s.store.RaftIndex(),
		VoterCount:        voters,
		UptimeSeconds:     uptimeSeconds,
		DomainCount:       len(domains),
		ZoneCount:         len(zones),
		CertCount:         certCount,
		ExpiringCertCount: expiringCount,
		Nodes:             nodes,
	}
}

func (s *UIServer) handleSSECluster(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	sendSnapshot := func() {
		payload := s.buildSSEClusterPayload(r.Context())
		data, err := json.Marshal(payload)
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(w, "event: cluster\ndata: %s\n\n", data)
		flusher.Flush()
	}

	sendSnapshot()

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			sendSnapshot()
		}
	}
}
