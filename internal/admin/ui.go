package admin

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

const (
	loginRateLimitPerMin = 20
	loginRateLimitMaxIPs = 4096
	maxSSEConnsPerUser   = 8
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
	ConfigStore     SettingsReader
	Proposer        RaftProposer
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
	configStore     SettingsReader
	proposer        RaftProposer
	auth            *Service
	session         *SessionManager
	raft            RaftReader
	analytics       AnalyticsQuerier
	auditStore      AuditStore
	drainController NodeDrainController
	startTime       time.Time
	spaFS           fs.FS
	indexHTML       []byte

	loginMu    sync.Mutex
	loginRates map[string]*rateBucket
	sseMu      sync.Mutex
	sseConns   map[string]int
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

	auditStore := cfg.AuditStore
	if auditStore == nil && cfg.AuditLog != nil {
		auditStore = cfg.AuditLog
	}

	configStore := cfg.ConfigStore
	if configStore == nil {
		if sr, ok := cfg.Store.(SettingsReader); ok {
			configStore = sr
		}
	}

	return &UIServer{
		store:           cfg.Store,
		configStore:     configStore,
		proposer:        cfg.Proposer,
		auth:            cfg.Auth,
		session:         cfg.Session,
		raft:            cfg.Raft,
		analytics:       cfg.Analytics,
		auditStore:      auditStore,
		drainController: cfg.DrainController,
		startTime:       cfg.StartTime,
		spaFS:           sub,
		indexHTML:       indexHTML,
		loginRates:      make(map[string]*rateBucket),
		sseConns:        make(map[string]int),
	}, nil
}

// Routes returns an http.Handler serving login/logout, /sse/cluster, and the SPA.
func (s *UIServer) Routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("POST /login", s.handleLoginSubmit)
	mux.HandleFunc("POST /login/mfa/totp", s.handleLoginMFATOTP)
	mux.HandleFunc("POST /login/mfa/passkey/begin", s.handleLoginMFAPasskeyBegin)
	mux.HandleFunc("POST /login/mfa/passkey/finish", s.handleLoginMFAPasskeyFinish)
	mux.HandleFunc("POST /login/passkey/begin", s.handleLoginPasskeyBegin)
	mux.HandleFunc("POST /login/passkey/finish", s.handleLoginPasskeyFinish)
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
		if s.auth != nil {
			validated, vErr := s.auth.ValidateSession(info)
			if vErr != nil {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			info = validated
		}
		ctx := SetAuthInfo(r.Context(), info)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *UIServer) allowLoginIP(remoteAddr string) bool {
	ip := remoteAddr
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		ip = host
	}
	if ip == "" {
		ip = "unknown"
	}

	s.loginMu.Lock()
	defer s.loginMu.Unlock()

	now := time.Now()
	for k, b := range s.loginRates {
		if now.Sub(b.windowAt) >= time.Minute {
			delete(s.loginRates, k)
		}
	}
	b, ok := s.loginRates[ip]
	if !ok {
		if len(s.loginRates) >= loginRateLimitMaxIPs {
			var oldestKey string
			var oldestAt time.Time
			for k, v := range s.loginRates {
				if oldestKey == "" || v.windowAt.Before(oldestAt) {
					oldestKey = k
					oldestAt = v.windowAt
				}
			}
			if oldestKey != "" {
				delete(s.loginRates, oldestKey)
			}
		}
		s.loginRates[ip] = &rateBucket{count: 1, windowAt: now}
		return true
	}
	b.count++
	return b.count <= loginRateLimitPerMin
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

	if !s.allowLoginIP(r.RemoteAddr) {
		w.Header().Set("Retry-After", "60")
		if isJSON {
			writeError(w, http.StatusTooManyRequests, "too many login attempts; try again later")
			return
		}
		http.Error(w, "too many login attempts; try again later", http.StatusTooManyRequests)
		return
	}

	if r.Body != nil && r.Body != http.NoBody {
		r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	}
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		var req loginJSONRequest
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

	var user *pb.User
	if s.auth != nil && s.auth.users != nil {
		if u, ok := s.auth.users.GetUser(info.Username); ok {
			user = u
		}
	}

	if userHasMFA(user) {
		pendingCookie, err := s.session.CreateMFAPending(user, mfaPendingPurposeVerify)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "mfa session creation failed")
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     SessionCookieName,
			Value:    "",
			Path:     "/",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   -1,
		})
		http.SetCookie(w, pendingCookie)
		writeJSON(w, http.StatusOK, LoginMFAChallengeResponse{
			Username:    user.Username,
			MFARequired: true,
			Methods:     userMFAMethods(user),
		})
		return
	}

	if userMFARequired(s.configStore, user) {
		pendingCookie, err := s.session.CreateMFAPending(user, mfaPendingPurposeEnroll)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "mfa enrollment session creation failed")
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     SessionCookieName,
			Value:    "",
			Path:     "/",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   -1,
		})
		http.SetCookie(w, pendingCookie)
		writeJSON(w, http.StatusOK, LoginMFAChallengeResponse{
			Username:              user.Username,
			MFAEnrollmentRequired: true,
			Methods:               []string{"passkey", "totp"},
		})
		return
	}

	cookie, err := s.session.Create(info)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "session creation failed")
		return
	}
	http.SetCookie(w, cookie)

	if isJSON {
		resp := MeResponse{
			Username:       info.Username,
			Role:           info.Role.String(),
			IsAdmin:        info.IsAdmin(),
			CanManage:      info.CanManage(),
			AllowedDomains: nonNilStrings(info.AllowedDomains),
		}
		populateMeResponseMFA(&resp, user, info, s.configStore)
		writeJSON(w, http.StatusOK, resp)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *UIServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	}
	if r.Header.Get("X-Flaron-Admin") != "1" {
		if wantsJSON(r) {
			writeError(w, http.StatusForbidden, "X-Flaron-Admin: 1 header required")
			return
		}
		http.Error(w, "X-Flaron-Admin: 1 header required", http.StatusForbidden)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	http.SetCookie(w, ClearMFAPendingCookie())
	http.SetCookie(w, ClearWAChallengeCookie())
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

func (s *UIServer) buildSSEClusterPayload(ctx context.Context, info AuthInfo) sseClusterPayload {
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

	isAdmin := info.IsAdmin()
	allDomains := s.store.ListDomains()
	allZones := s.store.ListDNSZones()
	edgeNodes := s.store.ListEdgeNodes()

	domainCount := 0
	certCount := 0
	expiringCount := 0
	now := time.Now()
	soon := now.Add(14 * 24 * time.Hour)
	for _, d := range allDomains {
		if !isAdmin && !info.CanAccessDomain(d.Domain) {
			continue
		}
		domainCount++
		if meta, ok := s.store.GetCertMeta(d.Domain); ok {
			certCount++
			if meta.NotAfter != nil && meta.NotAfter.AsTime().Before(soon) {
				expiringCount++
			}
		}
	}
	zoneCount := 0
	for _, z := range allZones {
		if !isAdmin && !info.CanAccessDomain(z.Zone) {
			continue
		}
		zoneCount++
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
		if isAdmin && s.drainController != nil {
			dCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			if dr, err := s.drainController.GetNodeDrain(dCtx, n.Id); err == nil {
				draining = dr
			}
			cancel()
		}
		nodeItem := sseNodePayload{
			ID:        n.Id,
			Location:  n.Location,
			Continent: n.Continent,
			Country:   n.Country,
			RaftRole:  role,
			JoinedAt:  joined,
			Draining:  draining,
			Healthy:   !draining,
		}
		if isAdmin {
			nodeItem.PublicIP = n.PublicIp
			nodeItem.PublicIPv6 = n.PublicIpv6
			nodeItem.RaftAddress = n.RaftAddress
		}
		nodes = append(nodes, nodeItem)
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
		DomainCount:       domainCount,
		ZoneCount:         zoneCount,
		CertCount:         certCount,
		ExpiringCertCount: expiringCount,
		Nodes:             nodes,
	}
}

func (s *UIServer) acquireSSEConn(username string) bool {
	s.sseMu.Lock()
	defer s.sseMu.Unlock()
	if s.sseConns[username] >= maxSSEConnsPerUser {
		return false
	}
	s.sseConns[username]++
	return true
}

func (s *UIServer) releaseSSEConn(username string) {
	s.sseMu.Lock()
	defer s.sseMu.Unlock()
	if s.sseConns[username] <= 1 {
		delete(s.sseConns, username)
	} else {
		s.sseConns[username]--
	}
}

func (s *UIServer) handleSSECluster(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	info, _ := GetAuthInfoFromRequest(r)
	if !s.acquireSSEConn(info.Username) {
		http.Error(w, "too many concurrent event streams", http.StatusTooManyRequests)
		return
	}
	defer s.releaseSSEConn(info.Username)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	sendSnapshot := func() {
		payload := s.buildSSEClusterPayload(r.Context(), info)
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
