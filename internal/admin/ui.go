package admin

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// RaftReader provides read access to Raft cluster state for the dashboard.
type RaftReader interface {
	LocalID() string
	RaftState() string
	IsLeader() bool
	LeaderID() string
	RaftTerm() uint64
	VoterCount() int
}

// StoreReader provides read access to config data for UI rendering.
type StoreReader interface {
	ListDomains() []*pb.DomainConfig
	ListDNSZones() []*pb.ZoneConfig
	ListEdgeNodes() []*pb.EdgeNode
	GetCertMeta(domain string) (*pb.CertMetadata, bool)
	RaftIndex() uint64
}

type htmlTemplate = template.Template

// UIServerConfig holds dependencies for the admin UI server.
type UIServerConfig struct {
	Store     StoreReader
	Auth      *Service
	Session   *SessionManager
	Raft      RaftReader
	Analytics AnalyticsQuerier
	AuditLog  *AuditLog
	StartTime time.Time
}

// UIServer serves the admin HTML interface with htmx/SSE support.
type UIServer struct {
	store     StoreReader
	auth      *Service
	session   *SessionManager
	raft      RaftReader
	analytics AnalyticsQuerier
	auditLog  *AuditLog
	startTime time.Time

	loginTpl            *htmlTemplate
	dashboardTpl        *htmlTemplate
	domainsTpl          *htmlTemplate
	dnsTpl              *htmlTemplate
	dnsRecordsTpl       *htmlTemplate
	certsTpl            *htmlTemplate
	analyticsTpl        *htmlTemplate
	nodesTpl            *htmlTemplate
	settingsTpl         *htmlTemplate
	auditTpl            *htmlTemplate
	nameserversTpl      *htmlTemplate
	nameserverDetailTpl *htmlTemplate
	originsTpl          *htmlTemplate
	originDetailTpl     *htmlTemplate
	aurorasTpl          *htmlTemplate
	flaresTpl           *htmlTemplate
	domainDetailTpl     *htmlTemplate
	certDetailTpl       *htmlTemplate
	nebulaTpl           *htmlTemplate
	nebulaKeysTpl       *htmlTemplate
}

// NewUIServer creates a UIServer and parses all embedded templates.
func NewUIServer(cfg UIServerConfig) (*UIServer, error) {
	srv := &UIServer{
		store:     cfg.Store,
		auth:      cfg.Auth,
		session:   cfg.Session,
		raft:      cfg.Raft,
		analytics: cfg.Analytics,
		auditLog:  cfg.AuditLog,
		startTime: cfg.StartTime,
	}

	if err := srv.parseTemplates(templateFS); err != nil {
		return nil, fmt.Errorf("parse templates: %w", err)
	}

	return srv, nil
}

func (s *UIServer) parseTemplates(fsys fs.FS) error {
	var err error

	s.loginTpl, err = template.ParseFS(fsys, "templates/login.html")
	if err != nil {
		return fmt.Errorf("login template: %w", err)
	}

	layoutTpl, err := template.ParseFS(fsys, "templates/layout.html")
	if err != nil {
		return fmt.Errorf("layout template: %w", err)
	}

	dashClone, err := layoutTpl.Clone()
	if err != nil {
		return fmt.Errorf("clone layout for dashboard: %w", err)
	}
	s.dashboardTpl, err = dashClone.ParseFS(fsys, "templates/dashboard.html")
	if err != nil {
		return fmt.Errorf("dashboard template: %w", err)
	}

	domClone, err := layoutTpl.Clone()
	if err != nil {
		return fmt.Errorf("clone layout for domains: %w", err)
	}
	s.domainsTpl, err = domClone.ParseFS(fsys, "templates/domains.html")
	if err != nil {
		return fmt.Errorf("domains template: %w", err)
	}

	pages := []struct {
		name string
		file string
		tpl  **htmlTemplate
	}{
		{"dns", "templates/dns.html", &s.dnsTpl},
		{"certs", "templates/certs.html", &s.certsTpl},
		{"analytics", "templates/analytics.html", &s.analyticsTpl},
		{"nodes", "templates/nodes.html", &s.nodesTpl},
		{"settings", "templates/settings.html", &s.settingsTpl},
		{"audit", "templates/audit.html", &s.auditTpl},
		{"nameservers", "templates/nameservers.html", &s.nameserversTpl},
		{"nameserver-detail", "templates/nameserver_detail.html", &s.nameserverDetailTpl},
		{"origins", "templates/origins.html", &s.originsTpl},
		{"origin-detail", "templates/origin_detail.html", &s.originDetailTpl},
		{"auroras", "templates/auroras.html", &s.aurorasTpl},
		{"flares", "templates/flares.html", &s.flaresTpl},
		{"domain-detail", "templates/domain_detail.html", &s.domainDetailTpl},
		{"cert-detail", "templates/cert_detail.html", &s.certDetailTpl},
		{"nebula", "templates/nebula.html", &s.nebulaTpl},
		{"nebula-keys", "templates/nebula_keys.html", &s.nebulaKeysTpl},
	}

	for _, p := range pages {
		clone, cloneErr := layoutTpl.Clone()
		if cloneErr != nil {
			return fmt.Errorf("clone layout for %s: %w", p.name, cloneErr)
		}
		*p.tpl, err = clone.ParseFS(fsys, p.file)
		if err != nil {
			return fmt.Errorf("%s template: %w", p.name, err)
		}
	}

	s.dnsRecordsTpl, err = layoutTpl.Clone()
	if err != nil {
		return fmt.Errorf("clone layout for dns-records: %w", err)
	}
	s.dnsRecordsTpl, err = s.dnsRecordsTpl.ParseFS(fsys, "templates/dns_records.html")
	if err != nil {
		return fmt.Errorf("dns-records template: %w", err)
	}

	return nil
}

// Routes returns an http.Handler with all admin UI routes.
func (s *UIServer) Routes() http.Handler {
	mux := http.NewServeMux()

	staticSub, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(staticSub)))

	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /login", s.handleLoginSubmit)
	mux.HandleFunc("POST /logout", s.handleLogout)

	mux.Handle("GET /{$}", s.requireSession(http.HandlerFunc(s.handleRoot)))
	mux.Handle("GET /dashboard", s.requireSession(http.HandlerFunc(s.handleDashboard)))
	mux.Handle("GET /domains", s.requireSession(http.HandlerFunc(s.handleDomains)))
	mux.Handle("GET /dns", s.requireSession(http.HandlerFunc(s.handleDNSZones)))
	mux.Handle("GET /dns/{zone}", s.requireSession(http.HandlerFunc(s.handleDNSRecords)))
	mux.Handle("GET /certs", s.requireSession(http.HandlerFunc(s.handleCerts)))
	mux.Handle("GET /analytics", s.requireSession(http.HandlerFunc(s.handleAnalytics)))
	mux.Handle("GET /nodes", s.requireSession(http.HandlerFunc(s.handleNodes)))
	mux.Handle("GET /settings", s.requireSession(http.HandlerFunc(s.handleSettings)))
	mux.Handle("GET /audit", s.requireSession(http.HandlerFunc(s.handleAudit)))
	mux.Handle("GET /nameservers", s.requireSession(http.HandlerFunc(s.handleNameserverGroups)))
	mux.Handle("GET /nameservers/{name}", s.requireSession(http.HandlerFunc(s.handleNameserverDetail)))
	mux.Handle("GET /origins", s.requireSession(http.HandlerFunc(s.handleOrigins)))
	mux.Handle("GET /origins/{name}", s.requireSession(http.HandlerFunc(s.handleOriginDetail)))
	mux.Handle("GET /auroras", s.requireSession(http.HandlerFunc(s.handleAuroras)))
	mux.Handle("GET /flares", s.requireSession(http.HandlerFunc(s.handleFlares)))
	mux.Handle("GET /nebula", s.requireSession(http.HandlerFunc(s.handleNebula)))
	mux.Handle("GET /nebula/keys", s.requireSession(http.HandlerFunc(s.handleNebulaKeys)))
	mux.Handle("GET /domains/{domain}", s.requireSession(http.HandlerFunc(s.handleDomainDetail)))
	mux.Handle("GET /certs/{domain}", s.requireSession(http.HandlerFunc(s.handleCertDetail)))

	mux.Handle("GET /fragment/dashboard", s.requireSession(http.HandlerFunc(s.handleDashboardFragment)))
	mux.Handle("GET /fragment/domains", s.requireSession(http.HandlerFunc(s.handleDomainsFragment)))
	mux.Handle("GET /fragment/domains/rows", s.requireSession(http.HandlerFunc(s.handleDomainRows)))
	mux.Handle("GET /fragment/dns", s.requireSession(http.HandlerFunc(s.handleDNSZonesFragment)))
	mux.Handle("GET /fragment/dns/{zone}/records", s.requireSession(http.HandlerFunc(s.handleDNSRecordsFragment)))
	mux.Handle("GET /fragment/certs", s.requireSession(http.HandlerFunc(s.handleCertsFragment)))
	mux.Handle("GET /fragment/analytics", s.requireSession(http.HandlerFunc(s.handleAnalyticsFragment)))
	mux.Handle("GET /fragment/nodes", s.requireSession(http.HandlerFunc(s.handleNodesFragment)))
	mux.Handle("GET /fragment/settings", s.requireSession(http.HandlerFunc(s.handleSettingsFragment)))
	mux.Handle("GET /fragment/audit", s.requireSession(http.HandlerFunc(s.handleAuditFragment)))
	mux.Handle("GET /fragment/nameservers", s.requireSession(http.HandlerFunc(s.handleNameserverGroupsFragment)))
	mux.Handle("GET /fragment/nameservers/{name}", s.requireSession(http.HandlerFunc(s.handleNameserverDetailFragment)))
	mux.Handle("GET /fragment/origins", s.requireSession(http.HandlerFunc(s.handleOriginsFragment)))
	mux.Handle("GET /fragment/origins/{name}", s.requireSession(http.HandlerFunc(s.handleOriginDetailFragment)))
	mux.Handle("GET /fragment/auroras", s.requireSession(http.HandlerFunc(s.handleAurorasFragment)))
	mux.Handle("GET /fragment/flares", s.requireSession(http.HandlerFunc(s.handleFlaresFragment)))
	mux.Handle("GET /fragment/nebula", s.requireSession(http.HandlerFunc(s.handleNebulaFragment)))
	mux.Handle("GET /fragment/nebula/keys", s.requireSession(http.HandlerFunc(s.handleNebulaKeysFragment)))
	mux.Handle("GET /fragment/domains/{domain}", s.requireSession(http.HandlerFunc(s.handleDomainDetailFragment)))
	mux.Handle("GET /fragment/certs/{domain}", s.requireSession(http.HandlerFunc(s.handleCertDetailFragment)))

	mux.Handle("GET /sse/cluster", s.requireSession(http.HandlerFunc(s.handleSSECluster)))

	return addSecurityHeaders(mux)
}

// --- View Models ---

type pageData struct {
	PageTitle string
	ActiveNav string
	Auth      AuthInfo
	Cluster   *clusterData
	Domains   []domainView
	Error     string
}

type clusterData struct {
	NodeID      string
	HealthClass string
	HealthLabel string
	Uptime      string
	DomainCount int
	ZoneCount   int
	RaftIndex   uint64
	RaftState   string
	LeaderID    string
	RaftTerm    uint64
	VoterCount  int
	Nodes       []nodeView
}

type nodeView struct {
	ID          string
	Location    string
	RaftRole    string
	PublicIP    string
	PublicIPv6  string
	Continent   string
	Country     string
	JoinedAt    string
	HealthDot   string
	HealthLabel string
}

type domainView struct {
	Domain       string
	Origin       string
	Wildcard     bool
	HasCert      bool
	Websocket    bool
	WafEnabled   bool
	CacheEnabled bool
	ProbeInject  bool
	HaloEnabled  bool
}

// --- Data Builders ---

func (s *UIServer) buildClusterData() *clusterData {
	state := s.raft.RaftState()
	leaderID := s.raft.LeaderID()

	healthClass := "healthy"
	healthLabel := "Cluster Healthy"
	if state != "Leader" && state != "Follower" {
		healthClass = "warning"
		healthLabel = "Cluster Degraded"
	}

	uptime := formatDuration(time.Since(s.startTime))

	nodes := s.store.ListEdgeNodes()
	nodeViews := make([]nodeView, 0, len(nodes))
	for _, n := range nodes {
		role := "voter"
		if n.Id == leaderID {
			role = "leader"
		}

		var joinedAt string
		if n.JoinedAt != nil {
			joinedAt = n.JoinedAt.AsTime().Format(time.RFC3339)
		}
		nodeViews = append(nodeViews, nodeView{
			ID:          n.Id,
			Location:    n.Location,
			RaftRole:    role,
			PublicIP:    n.PublicIp,
			PublicIPv6:  n.PublicIpv6,
			Continent:   n.Continent,
			Country:     n.Country,
			JoinedAt:    joinedAt,
			HealthDot:   "healthy",
			HealthLabel: "Healthy",
		})
	}

	return &clusterData{
		NodeID:      s.raft.LocalID(),
		HealthClass: healthClass,
		HealthLabel: healthLabel,
		Uptime:      uptime,
		DomainCount: len(s.store.ListDomains()),
		ZoneCount:   len(s.store.ListDNSZones()),
		RaftIndex:   s.store.RaftIndex(),
		RaftState:   state,
		LeaderID:    leaderID,
		RaftTerm:    s.raft.RaftTerm(),
		VoterCount:  s.raft.VoterCount(),
		Nodes:       nodeViews,
	}
}

func (s *UIServer) buildDomainViews(info AuthInfo) []domainView {
	domains := s.store.ListDomains()
	views := make([]domainView, 0, len(domains))
	for _, d := range domains {
		if !info.CanAccessDomain(d.Domain) {
			continue
		}
		_, hasCert := s.store.GetCertMeta(d.Domain)
		views = append(views, domainView{
			Domain:       d.Domain,
			Origin:       d.Origin,
			Wildcard:     d.Wildcard,
			HasCert:      hasCert,
			Websocket:    d.Websocket,
			WafEnabled:   d.WafEnabled,
			CacheEnabled: d.CacheEnabled,
			ProbeInject:  d.ProbeInject,
			HaloEnabled:  d.GetHalo().GetEnabled(),
		})
	}
	return views
}

// --- Middleware ---

func (s *UIServer) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(SessionCookieName)
		if err != nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}

		info, err := s.session.Verify(cookie.Value)
		if err != nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}

		ctx := SetAuthInfo(r.Context(), info)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// --- Page Handlers ---

func (s *UIServer) handleRoot(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func (s *UIServer) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	data := struct{ Error string }{}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.loginTpl.Execute(w, data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

func (s *UIServer) handleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	username := r.FormValue("username")
	password := r.FormValue("password")

	info, err := s.auth.Login(username, password)
	if err != nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// htmx doesn't swap non-2xx responses by default, so return 200 for
		// htmx requests so the error message reaches the DOM.
		if r.Header.Get("HX-Request") != "true" {
			w.WriteHeader(http.StatusUnauthorized)
		}
		data := struct{ Error string }{Error: "Invalid username or password"}
		_ = s.loginTpl.Execute(w, data)
		return
	}

	cookie, err := s.session.Create(info)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, cookie)

	if r.Header.Get("HX-Request") == "true" {
		data := s.buildPageData("Dashboard", "dashboard", info)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = s.dashboardTpl.Execute(w, data)
		return
	}

	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func (s *UIServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *UIServer) handleDashboard(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildPageData("Dashboard", "dashboard", info)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.dashboardTpl.Execute(w, data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

func (s *UIServer) handleDomains(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildPageData("Proxy Domains", "domains", info)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.domainsTpl.Execute(w, data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

// --- Fragment Handlers (htmx partial loads) ---

func (s *UIServer) handleDashboardFragment(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildPageData("Dashboard", "dashboard", info)
	s.renderFragment(w, s.dashboardTpl, "content", data)
}

func (s *UIServer) handleDomainsFragment(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildPageData("Proxy Domains", "domains", info)
	s.renderFragment(w, s.domainsTpl, "content", data)
}

func (s *UIServer) handleDomainRows(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildPageData("", "", info)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.domainsTpl.ExecuteTemplate(w, "domain-rows", data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

// --- SSE Handler ---

func (s *UIServer) handleSSECluster(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return
	}

	rc := http.NewResponseController(w)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ctx := r.Context()
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()

	info, _ := GetAuthInfoFromRequest(r)

	sendAll := func() {
		// Extend write deadline before each batch so the server's
		// WriteTimeout doesn't kill long-lived SSE connections.
		_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))

		data := s.buildPageData("", "", info)

		fragments := []string{
			"cluster-status-fragment",
			"cluster-metrics-fragment",
			"cluster-nodes-fragment",
			"raft-detail-fragment",
		}

		eventNames := []string{
			"cluster-status",
			"cluster-metrics",
			"cluster-nodes",
			"raft-detail",
		}

		for i, frag := range fragments {
			var buf bytes.Buffer
			if err := s.dashboardTpl.ExecuteTemplate(&buf, frag, data); err != nil {
				continue
			}
			writeSSEEvent(w, eventNames[i], buf.String())
		}
		flusher.Flush()
	}

	sendAll()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sendAll()
		}
	}
}

func writeSSEEvent(w http.ResponseWriter, event, data string) {
	fmt.Fprintf(w, "event: %s\n", event)
	for _, line := range splitLines(data) {
		fmt.Fprintf(w, "data: %s\n", line)
	}
	fmt.Fprint(w, "\n")
}

func splitLines(s string) []string {
	var lines []string
	for len(s) > 0 {
		idx := 0
		for idx < len(s) && s[idx] != '\n' {
			idx++
		}
		lines = append(lines, s[:idx])
		if idx < len(s) {
			idx++
		}
		s = s[idx:]
	}
	if len(lines) == 0 {
		lines = []string{""}
	}
	return lines
}

// --- Helpers ---

func (s *UIServer) buildPageData(title, nav string, info AuthInfo) *pageData {
	return &pageData{
		PageTitle: title,
		ActiveNav: nav,
		Auth:      info,
		Cluster:   s.buildClusterData(),
		Domains:   s.buildDomainViews(info),
	}
}

func (s *UIServer) handleNebula(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildPageData("Static Sites", "nebula", info)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.nebulaTpl.Execute(w, data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

func (s *UIServer) handleNebulaFragment(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildPageData("Static Sites", "nebula", info)
	s.renderFragment(w, s.nebulaTpl, "content", data)
}

func (s *UIServer) handleNebulaKeys(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildPageData("Deploy Keys", "nebula-keys", info)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.nebulaKeysTpl.Execute(w, data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

func (s *UIServer) handleNebulaKeysFragment(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildPageData("Deploy Keys", "nebula-keys", info)
	s.renderFragment(w, s.nebulaKeysTpl, "content", data)
}

func formatDuration(d time.Duration) string {
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	mins := int(d.Minutes()) % 60

	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, mins)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, mins)
	}
	return fmt.Sprintf("%dm", mins)
}
