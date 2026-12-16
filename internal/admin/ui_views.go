package admin

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/flaron-cdn/flaron/internal/analytics"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

// AnalyticsQuerier provides read access to the analytics engine.
type AnalyticsQuerier interface {
	Query(from, to time.Time, tier analytics.Tier) []analytics.Bucket
}

// --- Extended view models ---

type dnsZoneView struct {
	Zone            string
	PrimaryNs       string
	RecordCount     int
	Serial          uint32
	NameserverGroup string
	AdminEmail      string
}

type dnsRecordView struct {
	Name  string
	Type  string
	TTL   uint32
	Value string
}

type certView struct {
	Domain      string
	Issuer      string
	ExpiresAt   string
	DaysLeft    int
	ExpiryClass string
}

type analyticsSummary struct {
	TotalRequests int64
	BytesIn       string
	BytesOut      string
	CacheHitRate  int
	WAFBlocks     int64
	BucketsJSON   string
}

type userView struct {
	Username       string
	Role           string
	DomainsDisplay string
	CreatedAt      string
	LastLogin      string
}

type auditEntryView struct {
	Timestamp string
	User      string
	Action    string
	Result    string
	SourceIP  string
}

type relatedSiteView struct {
	Domain string
	Origin string
}

type relatedCertView struct {
	Domain    string
	Issuer    string
	ExpiresAt string
	DaysLeft  int
}

type nsEntryView struct {
	Hostname  string
	IP        string
	GroupName string
}

// --- Extended StoreReader ---

type ExtendedStoreReader interface {
	StoreReader
	ListCertMeta() []*pb.CertMetadata
	GetAllDNSRecordsForZone(zone string) []*pb.DNSRecord
	GetGlobalSettings() *pb.GlobalSettings
	ListUsers() []*pb.User
	GetDNSZone(zone string) (*pb.ZoneConfig, bool)
	ListNameserverGroups() []*pb.NameserverGroup
	GetNameserverGroup(name string) (*pb.NameserverGroup, bool)
	GetDomain(domain string) (*pb.DomainConfig, bool)
	ListOrigins() []*pb.OriginServer
	GetOrigin(name string) (*pb.OriginServer, bool)
}

// --- Extended page data ---

type extendedPageData struct {
	*pageData
	DNSZones         []dnsZoneView
	DNSRecords       []dnsRecordView
	ZoneName         string
	Certs            []certView
	AnalyticsRange   string
	AnalyticsSummary *analyticsSummary
	Users            []userView
	AuditEntries     []auditEntryView
	RelatedSites     []relatedSiteView
	RelatedCerts     []relatedCertView
	Nameservers      []nsEntryView
	NSGroupName      string
	OriginName       string
	SiteDomain       string
	CertDomain       string
}

// --- Data builders ---

func (s *UIServer) buildDNSZoneViews(info AuthInfo) []dnsZoneView {
	store, ok := s.store.(ExtendedStoreReader)
	if !ok {
		return nil
	}
	zones := store.ListDNSZones()
	views := make([]dnsZoneView, 0, len(zones))
	for _, z := range zones {
		if !info.CanAccessDomain(z.Zone) {
			continue
		}
		records := store.GetAllDNSRecordsForZone(z.Zone)
		views = append(views, dnsZoneView{
			Zone:            z.Zone,
			PrimaryNs:       z.PrimaryNs,
			RecordCount:     len(records),
			Serial:          z.Serial,
			NameserverGroup: z.NameserverGroup,
			AdminEmail:      z.AdminEmail,
		})
	}
	return views
}

func (s *UIServer) buildDNSRecordViews(zone string) []dnsRecordView {
	store, ok := s.store.(ExtendedStoreReader)
	if !ok {
		return nil
	}
	records := store.GetAllDNSRecordsForZone(zone)
	views := make([]dnsRecordView, 0, len(records))
	for _, r := range records {
		val := recordValueString(r)
		views = append(views, dnsRecordView{
			Name:  r.Name,
			Type:  r.Type.String(),
			TTL:   r.Ttl,
			Value: val,
		})
	}
	return views
}

func recordValueString(r *pb.DNSRecord) string {
	switch v := r.Rdata.(type) {
	case *pb.DNSRecord_Value:
		return v.Value
	case *pb.DNSRecord_Mx:
		return fmt.Sprintf("%d %s", v.Mx.Priority, v.Mx.Exchange)
	case *pb.DNSRecord_Srv:
		return fmt.Sprintf("%d %d %d %s", v.Srv.Priority, v.Srv.Weight, v.Srv.Port, v.Srv.Target)
	default:
		return ""
	}
}

func (s *UIServer) buildCertViews(info AuthInfo) []certView {
	store, ok := s.store.(ExtendedStoreReader)
	if !ok {
		return nil
	}
	metas := store.ListCertMeta()
	now := time.Now()
	views := make([]certView, 0, len(metas))
	for _, m := range metas {
		if !info.CanAccessDomain(m.Domain) {
			continue
		}
		if m.NotAfter == nil {
			continue
		}
		expires := m.NotAfter.AsTime()
		daysLeft := int(math.Ceil(expires.Sub(now).Hours() / 24))
		if daysLeft < 0 {
			daysLeft = 0
		}

		expiryClass := "success"
		if daysLeft <= 14 {
			expiryClass = "danger"
		} else if daysLeft <= 30 {
			expiryClass = "warning"
		}

		views = append(views, certView{
			Domain:      m.Domain,
			Issuer:      m.Issuer,
			ExpiresAt:   expires.Format("2006-01-02"),
			DaysLeft:    daysLeft,
			ExpiryClass: expiryClass,
		})
	}
	return views
}

func (s *UIServer) buildAnalyticsSummary(rangeStr string) *analyticsSummary {
	if s.analytics == nil {
		return &analyticsSummary{}
	}

	now := time.Now().UTC()
	var from time.Time
	var tier analytics.Tier

	switch rangeStr {
	case "1h":
		from = now.Add(-time.Hour)
		tier = analytics.Tier1Min
	case "6h":
		from = now.Add(-6 * time.Hour)
		tier = analytics.Tier2Five
	case "24h":
		from = now.Add(-24 * time.Hour)
		tier = analytics.Tier2Five
	case "7d":
		from = now.Add(-7 * 24 * time.Hour)
		tier = analytics.Tier3Hour
	case "30d":
		from = now.Add(-30 * 24 * time.Hour)
		tier = analytics.Tier3Hour
	default:
		from = now.Add(-24 * time.Hour)
		tier = analytics.Tier2Five
		rangeStr = "24h"
	}

	buckets := s.analytics.Query(from, now, tier)

	var totalReq, bytesIn, bytesOut, cacheHits, cacheMisses, wafBlocks int64
	for _, b := range buckets {
		for _, c := range b.Requests {
			totalReq += c
		}
		bytesIn += b.BytesIn
		bytesOut += b.BytesOut
		cacheHits += b.CacheHits
		cacheMisses += b.CacheMisses
		wafBlocks += b.WAFBlocks
	}

	hitRate := 0
	if total := cacheHits + cacheMisses; total > 0 {
		hitRate = int(cacheHits * 100 / total)
	}

	bucketsData, _ := json.Marshal(buckets)

	return &analyticsSummary{
		TotalRequests: totalReq,
		BytesIn:       formatBytes(bytesIn),
		BytesOut:      formatBytes(bytesOut),
		CacheHitRate:  hitRate,
		WAFBlocks:     wafBlocks,
		BucketsJSON:   string(bucketsData),
	}
}

func (s *UIServer) buildUserViews() []userView {
	store, ok := s.store.(ExtendedStoreReader)
	if !ok {
		return nil
	}
	users := store.ListUsers()
	views := make([]userView, 0, len(users))
	for _, u := range users {
		display := strings.Join(u.AllowedDomains, ", ")
		if len(u.AllowedDomains) == 1 && u.AllowedDomains[0] == "*" {
			display = "all"
		}
		var createdAt, lastLogin string
		if u.CreatedAt != nil {
			createdAt = u.CreatedAt.AsTime().Format(time.RFC3339)
		}
		if u.LastLogin != nil {
			lastLogin = u.LastLogin.AsTime().Format(time.RFC3339)
		}
		views = append(views, userView{
			Username:       u.Username,
			Role:           strings.ToLower(u.Role.String()),
			DomainsDisplay: display,
			CreatedAt:      createdAt,
			LastLogin:      lastLogin,
		})
	}
	return views
}

func (s *UIServer) buildAuditViews() []auditEntryView {
	if s.auditLog == nil {
		return nil
	}
	entries := s.auditLog.Entries()
	views := make([]auditEntryView, 0, len(entries))
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		views = append(views, auditEntryView{
			Timestamp: e.Timestamp.Format("2006-01-02 15:04:05"),
			User:      e.User,
			Action:    e.Action,
			Result:    e.Result,
			SourceIP:  e.SourceIP,
		})
	}
	return views
}

func (s *UIServer) buildRelatedSites(zone string, info AuthInfo) []relatedSiteView {
	store, ok := s.store.(ExtendedStoreReader)
	if !ok {
		return nil
	}
	domains := store.ListDomains()
	var views []relatedSiteView
	for _, d := range domains {
		if !info.CanAccessDomain(d.Domain) {
			continue
		}
		if d.Domain == zone || strings.HasSuffix(d.Domain, "."+zone) {
			views = append(views, relatedSiteView{
				Domain: d.Domain,
				Origin: d.Origin,
			})
		}
	}
	return views
}

func (s *UIServer) buildRelatedCerts(zone string, info AuthInfo) []relatedCertView {
	store, ok := s.store.(ExtendedStoreReader)
	if !ok {
		return nil
	}
	metas := store.ListCertMeta()
	now := time.Now()
	var views []relatedCertView
	for _, m := range metas {
		if !info.CanAccessDomain(m.Domain) {
			continue
		}
		if m.Domain != zone && !strings.HasSuffix(m.Domain, "."+zone) {
			continue
		}
		expiresAt := ""
		daysLeft := 0
		if m.NotAfter != nil {
			expires := m.NotAfter.AsTime()
			daysLeft = int(math.Ceil(expires.Sub(now).Hours() / 24))
			if daysLeft < 0 {
				daysLeft = 0
			}
			expiresAt = expires.Format("2006-01-02")
		}
		views = append(views, relatedCertView{
			Domain:    m.Domain,
			Issuer:    m.Issuer,
			ExpiresAt: expiresAt,
			DaysLeft:  daysLeft,
		})
	}
	return views
}

func (s *UIServer) buildNSEntries(zone string) []nsEntryView {
	store, ok := s.store.(ExtendedStoreReader)
	if !ok {
		return nil
	}
	z, ok := store.GetDNSZone(zone)
	if !ok {
		return nil
	}
	views := make([]nsEntryView, 0, len(z.Nameservers))
	for _, ns := range z.Nameservers {
		views = append(views, nsEntryView{
			Hostname:  ns,
			GroupName: z.NameserverGroup,
		})
	}
	return views
}

func (s *UIServer) buildExtendedPageData(title, nav string, info AuthInfo) *extendedPageData {
	return &extendedPageData{
		pageData: s.buildPageData(title, nav, info),
	}
}

// --- Page Handlers ---

func (s *UIServer) handleDNSZones(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildExtendedPageData("DNS Zones", "dns", info)
	data.DNSZones = s.buildDNSZoneViews(info)
	s.renderPage(w, s.dnsTpl, data)
}

func (s *UIServer) handleDNSRecords(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	zone := r.PathValue("zone")
	if !info.CanAccessDomain(zone) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	data := s.buildExtendedPageData("DNS Records", "dns", info)
	data.ZoneName = zone
	data.DNSRecords = s.buildDNSRecordViews(zone)
	data.RelatedSites = s.buildRelatedSites(zone, info)
	data.RelatedCerts = s.buildRelatedCerts(zone, info)
	data.Nameservers = s.buildNSEntries(zone)
	s.renderPage(w, s.dnsRecordsTpl, data)
}

func (s *UIServer) handleCerts(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildExtendedPageData("Certificates", "certs", info)
	data.Certs = s.buildCertViews(info)
	s.renderPage(w, s.certsTpl, data)
}

func (s *UIServer) handleAnalytics(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	if !info.IsAdmin() {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	rangeStr := r.URL.Query().Get("range")
	if rangeStr == "" {
		rangeStr = "24h"
	}
	data := s.buildExtendedPageData("Analytics", "analytics", info)
	data.AnalyticsRange = rangeStr
	data.AnalyticsSummary = s.buildAnalyticsSummary(rangeStr)
	s.renderPage(w, s.analyticsTpl, data)
}

func (s *UIServer) handleNodes(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildExtendedPageData("Edge Network", "nodes", info)
	s.renderPage(w, s.nodesTpl, data)
}

func (s *UIServer) handleSettings(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	if !info.IsAdmin() {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	data := s.buildExtendedPageData("Settings", "settings", info)
	data.Users = s.buildUserViews()
	s.renderPage(w, s.settingsTpl, data)
}

func (s *UIServer) handleAudit(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	if !info.IsAdmin() {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	data := s.buildExtendedPageData("Audit Log", "audit", info)
	data.AuditEntries = s.buildAuditViews()
	s.renderPage(w, s.auditTpl, data)
}

func (s *UIServer) handleNameserverGroups(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildExtendedPageData("Nameservers", "nameservers", info)
	s.renderPage(w, s.nameserversTpl, data)
}

func (s *UIServer) handleNameserverDetail(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	name := r.PathValue("name")
	data := s.buildExtendedPageData("Nameserver Group", "nameservers", info)
	data.NSGroupName = name
	s.renderPage(w, s.nameserverDetailTpl, data)
}

func (s *UIServer) handleOrigins(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildExtendedPageData("Origins", "origins", info)
	s.renderPage(w, s.originsTpl, data)
}

func (s *UIServer) handleAuroras(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildExtendedPageData("Aurora Rules", "auroras", info)
	s.renderPage(w, s.aurorasTpl, data)
}

func (s *UIServer) handleFlares(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildExtendedPageData("Edge Functions", "flares", info)
	s.renderPage(w, s.flaresTpl, data)
}

func (s *UIServer) handleOriginDetail(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	name := r.PathValue("name")
	data := s.buildExtendedPageData("Origin Detail", "origins", info)
	data.OriginName = name
	s.renderPage(w, s.originDetailTpl, data)
}

func (s *UIServer) handleDomainDetail(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	domain := r.PathValue("domain")
	if !info.CanAccessDomain(domain) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	data := s.buildExtendedPageData("Site Detail", "domains", info)
	data.SiteDomain = domain
	s.renderPage(w, s.domainDetailTpl, data)
}

func (s *UIServer) handleCertDetail(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	domain := r.PathValue("domain")
	if !info.CanAccessDomain(domain) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	data := s.buildExtendedPageData("Certificate Detail", "certs", info)
	data.CertDomain = domain
	s.renderPage(w, s.certDetailTpl, data)
}

// --- Fragment Handlers ---

func (s *UIServer) handleDNSZonesFragment(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildExtendedPageData("DNS Zones", "dns", info)
	data.DNSZones = s.buildDNSZoneViews(info)
	s.renderFragment(w, s.dnsTpl, "content", data)
}

func (s *UIServer) handleDNSRecordsFragment(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	zone := r.PathValue("zone")
	if !info.CanAccessDomain(zone) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	data := s.buildExtendedPageData("DNS Records", "dns", info)
	data.ZoneName = zone
	data.DNSRecords = s.buildDNSRecordViews(zone)
	data.RelatedSites = s.buildRelatedSites(zone, info)
	data.RelatedCerts = s.buildRelatedCerts(zone, info)
	data.Nameservers = s.buildNSEntries(zone)
	s.renderFragment(w, s.dnsRecordsTpl, "content", data)
}

func (s *UIServer) handleCertsFragment(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildExtendedPageData("Certificates", "certs", info)
	data.Certs = s.buildCertViews(info)
	s.renderFragment(w, s.certsTpl, "content", data)
}

func (s *UIServer) handleAnalyticsFragment(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	if !info.IsAdmin() {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	rangeStr := r.URL.Query().Get("range")
	if rangeStr == "" {
		rangeStr = "24h"
	}
	data := s.buildExtendedPageData("Analytics", "analytics", info)
	data.AnalyticsRange = rangeStr
	data.AnalyticsSummary = s.buildAnalyticsSummary(rangeStr)
	s.renderFragment(w, s.analyticsTpl, "analytics-charts", data)
}

func (s *UIServer) handleNodesFragment(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildExtendedPageData("Edge Network", "nodes", info)
	s.renderFragment(w, s.nodesTpl, "content", data)
}

func (s *UIServer) handleSettingsFragment(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	if !info.IsAdmin() {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	data := s.buildExtendedPageData("Settings", "settings", info)
	data.Users = s.buildUserViews()
	s.renderFragment(w, s.settingsTpl, "content", data)
}

func (s *UIServer) handleAuditFragment(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	if !info.IsAdmin() {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	data := s.buildExtendedPageData("Audit Log", "audit", info)
	data.AuditEntries = s.buildAuditViews()
	s.renderFragment(w, s.auditTpl, "content", data)
}

func (s *UIServer) handleNameserverGroupsFragment(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildExtendedPageData("Nameservers", "nameservers", info)
	s.renderFragment(w, s.nameserversTpl, "content", data)
}

func (s *UIServer) handleNameserverDetailFragment(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	name := r.PathValue("name")
	data := s.buildExtendedPageData("Nameserver Group", "nameservers", info)
	data.NSGroupName = name
	s.renderFragment(w, s.nameserverDetailTpl, "content", data)
}

func (s *UIServer) handleOriginsFragment(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildExtendedPageData("Origins", "origins", info)
	s.renderFragment(w, s.originsTpl, "content", data)
}

func (s *UIServer) handleAurorasFragment(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildExtendedPageData("Aurora Rules", "auroras", info)
	s.renderFragment(w, s.aurorasTpl, "content", data)
}

func (s *UIServer) handleFlaresFragment(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	data := s.buildExtendedPageData("Edge Functions", "flares", info)
	s.renderFragment(w, s.flaresTpl, "content", data)
}

func (s *UIServer) handleOriginDetailFragment(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	name := r.PathValue("name")
	data := s.buildExtendedPageData("Origin Detail", "origins", info)
	data.OriginName = name
	s.renderFragment(w, s.originDetailTpl, "content", data)
}

func (s *UIServer) handleDomainDetailFragment(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	domain := r.PathValue("domain")
	if !info.CanAccessDomain(domain) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	data := s.buildExtendedPageData("Site Detail", "domains", info)
	data.SiteDomain = domain
	s.renderFragment(w, s.domainDetailTpl, "content", data)
}

func (s *UIServer) handleCertDetailFragment(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	domain := r.PathValue("domain")
	if !info.CanAccessDomain(domain) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	data := s.buildExtendedPageData("Certificate Detail", "certs", info)
	data.CertDomain = domain
	s.renderFragment(w, s.certDetailTpl, "content", data)
}

func (s *UIServer) renderPage(w http.ResponseWriter, tpl *htmlTemplate, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tpl.Execute(w, data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

func (s *UIServer) renderFragment(w http.ResponseWriter, tpl *htmlTemplate, name string, data any) {
	var nav, title string
	switch d := data.(type) {
	case *pageData:
		nav, title = d.ActiveNav, d.PageTitle
	case *extendedPageData:
		nav, title = d.ActiveNav, d.PageTitle
	}
	if nav != "" {
		setNavTrigger(w, nav, title)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tpl.ExecuteTemplate(w, name, data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

func setNavTrigger(w http.ResponseWriter, nav, title string) {
	inner, _ := json.Marshal(map[string]string{"nav": nav, "title": title})
	w.Header().Set("HX-Trigger", `{"navUpdate":`+string(inner)+`}`)
}

// --- Helpers ---

func formatBytes(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(b)/float64(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(b)/float64(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(b)/float64(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
