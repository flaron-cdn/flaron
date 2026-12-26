package configimport_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/configimport"
)

const validYAML = `
admin_email: admin@example.org
prefer_ipv6_origins: true

origin_servers:
  origina:
    v4: 203.0.113.10
    v6: "2001:db8:1::2"
  originb:
    v4: 203.0.113.11
    v6: "2001:db8:2::1"

extra_cert_domains:
  - proxy.example.com

proxy_domains:
  origina:
    - domain: docker.example.com
      origin: 203.0.113.10
      websocket: false
      waf: false
      max_body_size: 16GB
    - domain: tube.example.org
      origin: 203.0.113.10
      websocket: true
      max_body_size: 8GB
  originb:
    - domain: example.org
      origin: 203.0.113.11
      websocket: true
    - domain: www.example.org
      origin: 203.0.113.11
      redirect_to: example.org
`

func TestParse_ValidYAML(t *testing.T) {
	cfg, err := configimport.Parse([]byte(validYAML))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.AdminEmail != "admin@example.org" {
		t.Errorf("expected admin_email admin@example.org, got %q", cfg.AdminEmail)
	}

	if !cfg.PreferIPv6Origins {
		t.Error("expected prefer_ipv6_origins to be true")
	}

	if len(cfg.OriginServers) != 2 {
		t.Fatalf("expected 2 origin servers, got %d", len(cfg.OriginServers))
	}

	origina, ok := cfg.OriginServers["origina"]
	if !ok {
		t.Fatal("origin server 'origina' not found")
	}
	if origina.V4 != "203.0.113.10" {
		t.Errorf("expected origina v4 203.0.113.10, got %q", origina.V4)
	}

	if len(cfg.ProxyDomains) != 2 {
		t.Fatalf("expected 2 proxy domain groups, got %d", len(cfg.ProxyDomains))
	}

	originaDomains := cfg.ProxyDomains["origina"]
	if len(originaDomains) != 2 {
		t.Fatalf("expected 2 origina domains, got %d", len(originaDomains))
	}

	if originaDomains[0].Domain != "docker.example.com" {
		t.Errorf("expected first domain docker.example.com, got %q", originaDomains[0].Domain)
	}
	if originaDomains[0].MaxBodySize != "16GB" {
		t.Errorf("expected max_body_size 16GB, got %q", originaDomains[0].MaxBodySize)
	}

	if len(cfg.ExtraCertDomains) != 1 {
		t.Fatalf("expected 1 extra cert domain, got %d", len(cfg.ExtraCertDomains))
	}
}

func TestParse_InvalidYAML(t *testing.T) {
	_, err := configimport.Parse([]byte(`{{{invalid yaml`))
	if err == nil {
		t.Fatal("expected error for invalid YAML")
	}
}

func TestParse_EmptyInput(t *testing.T) {
	_, err := configimport.Parse([]byte(""))
	if err == nil {
		t.Fatal("expected error for empty input")
	}
}

func TestValidate_MissingAdminEmail(t *testing.T) {
	cfg := &configimport.Config{
		OriginServers: map[string]configimport.Origin{"origina": {V4: "1.2.3.4"}},
		ProxyDomains: map[string][]configimport.ProxyDomain{
			"origina": {{Domain: "example.com", Origin: "1.2.3.4"}},
		},
	}
	errs := configimport.Validate(cfg)
	if len(errs) == 0 {
		t.Fatal("expected validation errors for missing admin_email")
	}

	var found bool
	for _, e := range errs {
		if strings.Contains(e, "admin_email") {
			found = true
		}
	}
	if !found {
		t.Error("expected error mentioning admin_email")
	}
}

func TestValidate_MissingDomain(t *testing.T) {
	cfg := &configimport.Config{
		AdminEmail:    "admin@example.com",
		OriginServers: map[string]configimport.Origin{"origina": {V4: "1.2.3.4"}},
		ProxyDomains: map[string][]configimport.ProxyDomain{
			"origina": {{Domain: "", Origin: "1.2.3.4"}},
		},
	}
	errs := configimport.Validate(cfg)
	if len(errs) == 0 {
		t.Fatal("expected validation errors for empty domain")
	}
}

func TestValidate_InvalidOriginIP(t *testing.T) {
	cfg := &configimport.Config{
		AdminEmail:    "admin@example.com",
		OriginServers: map[string]configimport.Origin{"origina": {V4: "not-an-ip"}},
		ProxyDomains: map[string][]configimport.ProxyDomain{
			"origina": {{Domain: "example.com", Origin: "not-an-ip"}},
		},
	}
	errs := configimport.Validate(cfg)
	if len(errs) == 0 {
		t.Fatal("expected validation errors for invalid IP")
	}
}

func TestValidate_ValidConfig(t *testing.T) {
	cfg, err := configimport.Parse([]byte(validYAML))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	errs := configimport.Validate(cfg)
	if len(errs) != 0 {
		t.Fatalf("unexpected validation errors: %v", errs)
	}
}

func TestToProto_Domains(t *testing.T) {
	cfg, err := configimport.Parse([]byte(validYAML))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	result, err := configimport.ToProto(cfg)
	if err != nil {
		t.Fatalf("ToProto: %v", err)
	}

	if len(result.Domains) != 4 {
		t.Fatalf("expected 4 domains, got %d", len(result.Domains))
	}

	var foundTube bool
	for _, d := range result.Domains {
		if d.Domain == "tube.example.org" {
			foundTube = true
			if !d.Websocket {
				t.Error("expected websocket=true for tube.example.org")
			}
			if d.MaxBodyBytes != 8*1024*1024*1024 {
				t.Errorf("expected max_body_bytes 8GB, got %d", d.MaxBodyBytes)
			}
		}
	}
	if !foundTube {
		t.Error("tube.example.org not found in proto output")
	}
}

func TestToProto_Origins(t *testing.T) {
	cfg, err := configimport.Parse([]byte(validYAML))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	result, err := configimport.ToProto(cfg)
	if err != nil {
		t.Fatalf("ToProto: %v", err)
	}

	if len(result.Origins) != 2 {
		t.Fatalf("expected 2 origins, got %d", len(result.Origins))
	}

	var foundOriginA bool
	for _, o := range result.Origins {
		if o.Name == "origina" {
			foundOriginA = true
			// prefer_ipv6_origins is true and origina has v6, so address should be the v6
			if o.Address != "2001:db8:1::2" {
				t.Errorf("expected address 2001:db8:1::2 (prefer_ipv6), got %q", o.Address)
			}
		}
	}
	if !foundOriginA {
		t.Error("origin origina not found")
	}
}

func TestToProto_RedirectDomain(t *testing.T) {
	cfg, err := configimport.Parse([]byte(validYAML))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	result, err := configimport.ToProto(cfg)
	if err != nil {
		t.Fatalf("ToProto: %v", err)
	}

	var foundRedirect bool
	for _, d := range result.Domains {
		if d.Domain == "www.example.org" {
			foundRedirect = true
			if d.RedirectTo != "example.org" {
				t.Errorf("expected redirect_to example.org, got %q", d.RedirectTo)
			}
		}
	}
	if !foundRedirect {
		t.Error("www.example.org redirect domain not found")
	}
}

// --- DNS Zone Import Tests ---

const dnsZoneYAML = `
admin_email: admin@example.org
prefer_ipv6_origins: true

origin_servers:
  origina:
    v4: 203.0.113.10
    v6: "2001:db8:1::2"

proxy_domains:
  origina:
    - domain: tube.example.org
      origin: 203.0.113.10
      websocket: true
    - domain: space.example.org
      origin: 203.0.113.10
      websocket: true

edge_ips:
  sydney: 198.51.100.1
  toronto: 198.51.100.2
  amsterdam: 198.51.100.3
  frankfurt: 198.51.100.4

edge_ips_v6:
  sydney: "2001:db8:10::1"
  toronto: "2001:db8:10::2"
  amsterdam: "2001:db8:10::3"
  frankfurt: "2001:db8:10::4"

use_central_nameservers: true
central_ns_domain: example.com
dns_ttl: 300

dns_zones:
  example.org:
    subdomains:
      - www
      - tube
      - cdn
    extra_records:
      - "@            IN  MX   10 mx.mail.example.org."
      - "@            IN  MX   20 mx2.mail.example.org."
      - '@            IN  TXT  "v=spf1 include:mail.example.org ~all"'
      - "_matrix._tcp  IN  SRV  10 5 443 chat.example.org."

  example.net:
    proxied: false
    a_records:
      origina: [203.0.113.10]
      originb: [203.0.113.11]
    aaaa_records:
      origina: ["2001:db8:1::2"]
    cname_records:
      "*.k8s": k8s.example.net.

  site.example:
    proxied: false
    root_a: [192.0.2.50]
    cname_records:
      "*": site.example.
    extra_records:
      - "@            IN  MX   10 mx.mail.example.org."

  custom.example:
    ns_domain: custom.example
    extra_records:
      - "ns1          IN  A     198.51.100.1"
`

func TestParse_DNSZones(t *testing.T) {
	cfg, err := configimport.Parse([]byte(dnsZoneYAML))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(cfg.DNSZones) != 4 {
		t.Fatalf("expected 4 dns_zones, got %d", len(cfg.DNSZones))
	}

	bz, ok := cfg.DNSZones["example.org"]
	if !ok {
		t.Fatal("example.org not found in dns_zones")
	}
	if len(bz.Subdomains) != 3 {
		t.Errorf("expected 3 subdomains for example.org, got %d", len(bz.Subdomains))
	}
	if len(bz.ExtraRecords) != 4 {
		t.Errorf("expected 4 extra_records for example.org, got %d", len(bz.ExtraRecords))
	}

	al, ok := cfg.DNSZones["example.net"]
	if !ok {
		t.Fatal("example.net not found in dns_zones")
	}
	if al.Proxied == nil || *al.Proxied {
		t.Error("expected example.net proxied=false")
	}
	if len(al.ARecords) != 2 {
		t.Errorf("expected 2 a_records for example.net, got %d", len(al.ARecords))
	}
	if len(al.CNAMERecords) != 1 {
		t.Errorf("expected 1 cname_records for example.net, got %d", len(al.CNAMERecords))
	}

	sr, ok := cfg.DNSZones["site.example"]
	if !ok {
		t.Fatal("site.example not found")
	}
	if len(sr.RootA) != 1 || sr.RootA[0] != "192.0.2.50" {
		t.Errorf("expected root_a [192.0.2.50], got %v", sr.RootA)
	}

	aw, ok := cfg.DNSZones["custom.example"]
	if !ok {
		t.Fatal("custom.example not found")
	}
	if aw.NSDomain != "custom.example" {
		t.Errorf("expected ns_domain custom.example, got %q", aw.NSDomain)
	}
}

func TestParse_DNSZoneGlobalSettings(t *testing.T) {
	cfg, err := configimport.Parse([]byte(dnsZoneYAML))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !cfg.UseCentralNS {
		t.Error("expected use_central_nameservers=true")
	}
	if cfg.CentralNSDomain != "example.com" {
		t.Errorf("expected central_ns_domain=example.com, got %q", cfg.CentralNSDomain)
	}
	if cfg.DNSTTL != 300 {
		t.Errorf("expected dns_ttl=300, got %d", cfg.DNSTTL)
	}
	if len(cfg.EdgeIPs) != 4 {
		t.Errorf("expected 4 edge_ips, got %d", len(cfg.EdgeIPs))
	}
	if len(cfg.EdgeIPsV6) != 4 {
		t.Errorf("expected 4 edge_ips_v6, got %d", len(cfg.EdgeIPsV6))
	}
}

func TestToProto_DNSZones(t *testing.T) {
	cfg, err := configimport.Parse([]byte(dnsZoneYAML))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	result, err := configimport.ToProto(cfg)
	if err != nil {
		t.Fatalf("ToProto: %v", err)
	}

	// Should produce ZoneConfig entries
	if len(result.Zones) != 4 {
		t.Fatalf("expected 4 zones, got %d", len(result.Zones))
	}

	zoneMap := make(map[string]bool, len(result.Zones))
	for _, z := range result.Zones {
		zoneMap[z.Zone] = true
		// All zones should have SOA fields set
		if z.PrimaryNs == "" {
			t.Errorf("zone %s: PrimaryNs is empty", z.Zone)
		}
		if z.AdminEmail == "" {
			t.Errorf("zone %s: AdminEmail is empty", z.Zone)
		}
		if z.Refresh == 0 || z.Retry == 0 || z.Expire == 0 {
			t.Errorf("zone %s: SOA timers not set", z.Zone)
		}
		if len(z.Nameservers) != 4 {
			t.Errorf("zone %s: expected 4 nameservers, got %d", z.Zone, len(z.Nameservers))
		}
	}

	for _, want := range []string{"example.org", "example.net", "site.example", "custom.example"} {
		if !zoneMap[want] {
			t.Errorf("zone %q missing from result", want)
		}
	}
}

func TestToProto_DNSZone_NSRecords(t *testing.T) {
	cfg, err := configimport.Parse([]byte(dnsZoneYAML))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	result, err := configimport.ToProto(cfg)
	if err != nil {
		t.Fatalf("ToProto: %v", err)
	}

	// example.org uses central NS (example.com)
	for _, z := range result.Zones {
		if z.Zone == "example.org" {
			if z.Nameservers[0] != "ns1.example.com." {
				t.Errorf("expected ns1.example.com., got %q", z.Nameservers[0])
			}
		}
		// custom.example has ns_domain: custom.example
		if z.Zone == "custom.example" {
			if z.Nameservers[0] != "ns1.custom.example." {
				t.Errorf("expected ns1.custom.example., got %q", z.Nameservers[0])
			}
		}
	}
}

func TestToProto_DNSRecords_ProxiedZone(t *testing.T) {
	cfg, err := configimport.Parse([]byte(dnsZoneYAML))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	result, err := configimport.ToProto(cfg)
	if err != nil {
		t.Fatalf("ToProto: %v", err)
	}

	// example.org is proxied — root + subdomains should be DYNA records
	byZone := recordsByZone(result.Records)
	bzRecords := byZone["example.org"]

	// Check for DYNA root
	found := findRecord(bzRecords, "@", "DYNA")
	if found == nil {
		t.Error("example.org: expected DYNA record for @")
	}

	// Check for DYNA subdomains (www, tube, cdn)
	for _, sub := range []string{"www", "tube", "cdn"} {
		if r := findRecord(bzRecords, sub, "DYNA"); r == nil {
			t.Errorf("example.org: expected DYNA record for %s", sub)
		}
	}

	// Auto-discovered proxy subdomain: space.example.org -> "space" DYNA
	if r := findRecord(bzRecords, "space", "DYNA"); r == nil {
		t.Error("example.org: expected auto-discovered DYNA record for 'space' from proxy_domains")
	}

	// Extra records: MX
	mxRecords := findAllRecords(bzRecords, "@", "MX")
	if len(mxRecords) < 2 {
		t.Errorf("example.org: expected at least 2 MX records for @, got %d", len(mxRecords))
	}

	// Extra records: TXT
	if r := findRecord(bzRecords, "@", "TXT"); r == nil {
		t.Error("example.org: expected TXT record for @")
	}

	// Extra records: SRV
	if r := findRecord(bzRecords, "_matrix._tcp", "SRV"); r == nil {
		t.Error("example.org: expected SRV record for _matrix._tcp")
	}
}

func TestToProto_DNSRecords_NonProxiedZone(t *testing.T) {
	cfg, err := configimport.Parse([]byte(dnsZoneYAML))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	result, err := configimport.ToProto(cfg)
	if err != nil {
		t.Fatalf("ToProto: %v", err)
	}
	byZone := recordsByZone(result.Records)

	// example.net is non-proxied — should have static A/AAAA/CNAME records
	alRecords := byZone["example.net"]

	if r := findRecord(alRecords, "origina", "A"); r == nil {
		t.Error("example.net: expected A record for origina")
	}
	if r := findRecord(alRecords, "origina", "AAAA"); r == nil {
		t.Error("example.net: expected AAAA record for origina")
	}
	if r := findRecord(alRecords, "*.k8s", "CNAME"); r == nil {
		t.Error("example.net: expected CNAME record for *.k8s")
	}

	// Should NOT have DYNA records
	for _, rec := range alRecords {
		if rec.Type.String() == "DYNA" {
			t.Errorf("example.net: non-proxied zone should not have DYNA records, found one for %q", rec.Name)
		}
	}

	// site.example: root_a
	srRecords := byZone["site.example"]
	if r := findRecord(srRecords, "@", "A"); r == nil {
		t.Error("site.example: expected A record for @ (root_a)")
	}
}

func TestToProto_NameserverGroups(t *testing.T) {
	cfg, err := configimport.Parse([]byte(dnsZoneYAML))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	result, err := configimport.ToProto(cfg)
	if err != nil {
		t.Fatalf("ToProto: %v", err)
	}

	if len(result.NameserverGroups) == 0 {
		t.Fatal("expected NameserverGroups to be populated")
	}

	groupMap := make(map[string]*pb.NameserverGroup, len(result.NameserverGroups))
	for _, g := range result.NameserverGroups {
		groupMap[g.Name] = g
	}

	// Central NS domain should produce a group
	central, ok := groupMap["example.com"]
	if !ok {
		t.Fatal("expected NameserverGroup for central_ns_domain 'example.com'")
	}
	if len(central.Nameservers) != 4 {
		t.Errorf("central group: expected 4 nameservers, got %d", len(central.Nameservers))
	}
	if central.Nameservers[0] != "ns1.example.com." {
		t.Errorf("central group ns1: expected ns1.example.com., got %q", central.Nameservers[0])
	}

	// Per-zone override should produce a separate group
	custom, ok := groupMap["custom.example"]
	if !ok {
		t.Fatal("expected NameserverGroup for ns_domain 'custom.example'")
	}
	if len(custom.Nameservers) != 4 {
		t.Errorf("custom group: expected 4 nameservers, got %d", len(custom.Nameservers))
	}
	if custom.Nameservers[0] != "ns1.custom.example." {
		t.Errorf("custom group ns1: expected ns1.custom.example., got %q", custom.Nameservers[0])
	}

	// Zones should reference their group
	for _, z := range result.Zones {
		switch z.Zone {
		case "example.org", "example.net", "site.example":
			if z.NameserverGroup != "example.com" {
				t.Errorf("zone %s: expected nameserver_group 'example.com', got %q", z.Zone, z.NameserverGroup)
			}
		case "custom.example":
			if z.NameserverGroup != "custom.example" {
				t.Errorf("zone custom.example: expected nameserver_group 'custom.example', got %q", z.NameserverGroup)
			}
		}
	}
}

func TestToProto_NameserverGroups_NoCentral(t *testing.T) {
	yaml := `
admin_email: admin@example.com
origin_servers:
  web:
    v4: 1.2.3.4
proxy_domains:
  web:
    - domain: example.com
      origin: 1.2.3.4
dns_zones:
  example.com:
    subdomains: []
edge_ips:
  sydney: 1.2.3.4
`

	cfg, err := configimport.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	result, err := configimport.ToProto(cfg)
	if err != nil {
		t.Fatalf("ToProto: %v", err)
	}

	if len(result.NameserverGroups) != 1 {
		t.Fatalf("expected 1 NameserverGroup (zone-default), got %d", len(result.NameserverGroups))
	}
	g := result.NameserverGroups[0]
	if g.Name != "example.com" {
		t.Errorf("group name = %q, want example.com", g.Name)
	}
	if len(g.Nameservers) != 4 {
		t.Errorf("group nameservers: expected 4, got %d", len(g.Nameservers))
	}
	for _, z := range result.Zones {
		if z.NameserverGroup != "example.com" {
			t.Errorf("zone %s: expected nameserver_group 'example.com', got %q", z.Zone, z.NameserverGroup)
		}
	}
}

// --- Test helpers ---

func recordsByZone(records []*pb.DNSRecord) map[string][]*pb.DNSRecord {
	m := make(map[string][]*pb.DNSRecord)
	for _, r := range records {
		m[r.Zone] = append(m[r.Zone], r)
	}
	return m
}

func findRecord(records []*pb.DNSRecord, name, typeName string) *pb.DNSRecord {
	for _, r := range records {
		if r.Name == name && r.Type.String() == typeName {
			return r
		}
	}
	return nil
}

func findAllRecords(records []*pb.DNSRecord, name, typeName string) []*pb.DNSRecord {
	var result []*pb.DNSRecord
	for _, r := range records {
		if r.Name == name && r.Type.String() == typeName {
			result = append(result, r)
		}
	}
	return result
}

func TestParseBodySize(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected int64
	}{
		{"gigabytes", "16GB", 16 * 1024 * 1024 * 1024},
		{"megabytes", "100MB", 100 * 1024 * 1024},
		{"kilobytes", "512KB", 512 * 1024},
		{"bytes", "1024", 1024},
		{"empty", "", 0},
		{"lowercase", "8gb", 8 * 1024 * 1024 * 1024},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := configimport.ParseBodySize(tc.input)
			if got != tc.expected {
				t.Errorf("ParseBodySize(%q) = %d, want %d", tc.input, got, tc.expected)
			}
		})
	}
}

func projectRoot(t *testing.T) string {
	t.Helper()
	_, filename, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(filename), "..", "..")
}

func TestImportYAML_FullFixture(t *testing.T) {
	root := projectRoot(t)
	data, err := os.ReadFile(filepath.Join(root, "working", "infra-flaron", "files", "import.yaml"))
	if err != nil {
		t.Skipf("import.yaml not found: %v", err)
	}

	cfg, err := configimport.Parse(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	errs := configimport.Validate(cfg)
	for _, e := range errs {
		t.Errorf("validation error: %s", e)
	}
	if len(errs) > 0 {
		t.FailNow()
	}

	if cfg.AdminEmail == "" {
		t.Error("admin_email should not be empty")
	}
	if len(cfg.OriginServers) != 6 {
		t.Errorf("origins = %d, want 6", len(cfg.OriginServers))
	}

	domainCount := 0
	for _, domains := range cfg.ProxyDomains {
		domainCount += len(domains)
	}
	if domainCount < 65 {
		t.Errorf("proxy domains = %d, want >= 65", domainCount)
	}

	if len(cfg.DNSZones) < 60 {
		t.Errorf("dns zones = %d, want >= 60", len(cfg.DNSZones))
	}
	if len(cfg.EdgeIPs) != 5 {
		t.Errorf("edge IPs = %d, want 5", len(cfg.EdgeIPs))
	}
	if len(cfg.EdgeIPsV6) != 5 {
		t.Errorf("edge IPs v6 = %d, want 5", len(cfg.EdgeIPsV6))
	}
	if !cfg.UseCentralNS {
		t.Error("use_central_nameservers should be true")
	}
	if cfg.CentralNSDomain == "" {
		t.Error("central_ns_domain should not be empty")
	}
	if cfg.DNSTTL != 300 {
		t.Errorf("dns_ttl = %d, want 300", cfg.DNSTTL)
	}

	result, err := configimport.ToProto(cfg)
	if err != nil {
		t.Fatalf("ToProto: %v", err)
	}
	if len(result.Zones) != len(cfg.DNSZones) {
		t.Errorf("proto zones = %d, want %d", len(result.Zones), len(cfg.DNSZones))
	}
	if len(result.Records) == 0 {
		t.Error("proto records should not be empty")
	}

	t.Logf("Origins: %d, Proxy domains: %d, DNS zones: %d, Proto records: %d",
		len(cfg.OriginServers), domainCount, len(cfg.DNSZones), len(result.Records))
}

func TestParse_UsersSection(t *testing.T) {
	yaml := `
admin_email: admin@example.com
origin_servers:
  web:
    v4: 1.2.3.4
proxy_domains:
  web:
    - domain: example.com
      origin: 1.2.3.4
users:
  - username: admin
    password: hunter2
    role: admin
    allowed_domains: "*"
  - username: operator
    password: sekrit
    role: operator
    allowed_domains: "example.com,test.com"
`

	cfg, err := configimport.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	if len(cfg.Users) != 2 {
		t.Fatalf("expected 2 users, got %d", len(cfg.Users))
	}
	if cfg.Users[0].Username != "admin" {
		t.Errorf("user[0].username = %q, want admin", cfg.Users[0].Username)
	}
	if cfg.Users[0].Password != "hunter2" {
		t.Errorf("user[0].password = %q, want hunter2", cfg.Users[0].Password)
	}
	if cfg.Users[0].Role != "admin" {
		t.Errorf("user[0].role = %q, want admin", cfg.Users[0].Role)
	}
	if cfg.Users[0].AllowedDomains != "*" {
		t.Errorf("user[0].allowed_domains = %q, want *", cfg.Users[0].AllowedDomains)
	}
}

func TestToProto_Users_BcryptHash(t *testing.T) {
	yaml := `
admin_email: admin@example.com
origin_servers:
  web:
    v4: 1.2.3.4
proxy_domains:
  web:
    - domain: example.com
      origin: 1.2.3.4
users:
  - username: admin
    password: hunter2
    role: admin
    allowed_domains: "*"
`

	cfg, err := configimport.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	result, err := configimport.ToProto(cfg)
	if err != nil {
		t.Fatalf("ToProto: %v", err)
	}
	if len(result.Users) != 1 {
		t.Fatalf("expected 1 user, got %d", len(result.Users))
	}

	user := result.Users[0]
	if user.Username != "admin" {
		t.Errorf("username = %q, want admin", user.Username)
	}

	// Password should be bcrypt-hashed, not plaintext.
	if string(user.PasswordHash) == "hunter2" {
		t.Fatal("password stored as plaintext, expected bcrypt hash")
	}
	if len(user.PasswordHash) == 0 {
		t.Fatal("password hash is empty")
	}
	// bcrypt hashes start with "$2" prefix.
	if user.PasswordHash[0] != '$' {
		t.Fatalf("password hash doesn't look like bcrypt: %q", user.PasswordHash)
	}

	if user.Role != pb.UserRole_ADMIN {
		t.Errorf("role = %v, want ADMIN", user.Role)
	}
	if len(user.AllowedDomains) != 1 || user.AllowedDomains[0] != "*" {
		t.Errorf("allowed_domains = %v, want [*]", user.AllowedDomains)
	}
}

func TestToProto_Users_CommaSeparatedDomains(t *testing.T) {
	yaml := `
admin_email: admin@example.com
origin_servers:
  web:
    v4: 1.2.3.4
proxy_domains:
  web:
    - domain: example.com
      origin: 1.2.3.4
users:
  - username: op
    password: pass
    role: operator
    allowed_domains: "example.com, test.com , other.com"
`

	cfg, err := configimport.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	result, err := configimport.ToProto(cfg)
	if err != nil {
		t.Fatalf("ToProto: %v", err)
	}
	if len(result.Users) != 1 {
		t.Fatalf("expected 1 user, got %d", len(result.Users))
	}

	domains := result.Users[0].AllowedDomains
	if len(domains) != 3 {
		t.Fatalf("expected 3 allowed domains, got %d: %v", len(domains), domains)
	}
	if domains[0] != "example.com" || domains[1] != "test.com" || domains[2] != "other.com" {
		t.Errorf("domains = %v, want [example.com test.com other.com]", domains)
	}
}

func TestToProto_NoUsers_BackwardsCompatible(t *testing.T) {
	cfg, err := configimport.Parse([]byte(validYAML))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	result, err := configimport.ToProto(cfg)
	if err != nil {
		t.Fatalf("ToProto: %v", err)
	}
	if len(result.Users) != 0 {
		t.Fatalf("expected 0 users for config without users section, got %d", len(result.Users))
	}
}

func TestValidate_UserMissingUsername(t *testing.T) {
	yaml := `
admin_email: admin@example.com
origin_servers:
  web:
    v4: 1.2.3.4
proxy_domains:
  web:
    - domain: example.com
      origin: 1.2.3.4
users:
  - password: hunter2
    role: admin
    allowed_domains: "*"
`

	cfg, err := configimport.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	errs := configimport.Validate(cfg)
	found := false
	for _, e := range errs {
		if strings.Contains(e, "username") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected validation error about missing username, got: %v", errs)
	}
}

func TestParse_AllowedEdges(t *testing.T) {
	yaml := `
admin_email: admin@example.org
origin_servers:
  origina:
    v4: 203.0.113.10
proxy_domains:
  origina:
    - domain: pix.example.org
      origin: 203.0.113.10
      allowed_edges: [edge-sy2, edge-sgp, edge-ams]
    - domain: example.org
      origin: 203.0.113.10
`

	cfg, err := configimport.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	domains := cfg.ProxyDomains["origina"]
	if len(domains) != 2 {
		t.Fatalf("expected 2 domains, got %d", len(domains))
	}

	if len(domains[0].AllowedEdges) != 3 {
		t.Fatalf("expected 3 allowed_edges for pix.example.org, got %d", len(domains[0].AllowedEdges))
	}
	if domains[0].AllowedEdges[0] != "edge-sy2" {
		t.Errorf("expected first allowed edge edge-sy2, got %q", domains[0].AllowedEdges[0])
	}

	if len(domains[1].AllowedEdges) != 0 {
		t.Errorf("expected 0 allowed_edges for example.org, got %d", len(domains[1].AllowedEdges))
	}
}

func TestToProto_AllowedEdges(t *testing.T) {
	yaml := `
admin_email: admin@example.org
origin_servers:
  origina:
    v4: 203.0.113.10
proxy_domains:
  origina:
    - domain: pix.example.org
      origin: 203.0.113.10
      allowed_edges: [edge-sy2, edge-sgp]
    - domain: example.org
      origin: 203.0.113.10
`

	cfg, err := configimport.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	result, err := configimport.ToProto(cfg)
	if err != nil {
		t.Fatalf("ToProto: %v", err)
	}

	var pix *pb.DomainConfig
	var root *pb.DomainConfig
	for _, d := range result.Domains {
		switch d.Domain {
		case "pix.example.org":
			pix = d
		case "example.org":
			root = d
		}
	}

	if pix == nil {
		t.Fatal("pix.example.org not found in proto output")
	}
	if len(pix.AllowedEdges) != 2 {
		t.Fatalf("expected 2 allowed_edges for pix, got %d", len(pix.AllowedEdges))
	}
	if pix.AllowedEdges[0] != "edge-sy2" || pix.AllowedEdges[1] != "edge-sgp" {
		t.Errorf("unexpected allowed_edges: %v", pix.AllowedEdges)
	}

	if root == nil {
		t.Fatal("example.org not found in proto output")
	}
	if len(root.AllowedEdges) != 0 {
		t.Errorf("expected 0 allowed_edges for root domain, got %d", len(root.AllowedEdges))
	}
}

func TestValidate_UserMissingPassword(t *testing.T) {
	yaml := `
admin_email: admin@example.com
origin_servers:
  web:
    v4: 1.2.3.4
proxy_domains:
  web:
    - domain: example.com
      origin: 1.2.3.4
users:
  - username: admin
    role: admin
    allowed_domains: "*"
`

	cfg, err := configimport.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	errs := configimport.Validate(cfg)
	found := false
	for _, e := range errs {
		if strings.Contains(e, "password") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected validation error about missing password, got: %v", errs)
	}
}

func TestToProto_ShieldCachePolicyExtraPortsAndRedirects(t *testing.T) {
	yamlData := `
admin_email: admin@example.com
prefer_ipv6_origins: true
origin_servers:
  app:
    v4: 192.0.2.10
    v6: "2001:db8::10"
proxy_domains:
  app:
    - domain: app.example.com
      origin: 192.0.2.10
      websocket: true
      extra_ports:
        - port: 18448
          protocol: https
          origin_port: 443
        - 9443
      shield:
        enabled: true
        mode: enforce
        theme:
          title: "Browser Check"
          subtitle: "Checking..."
          challenge_message: "Please wait"
          rate_limit_title: "Slow down"
          rate_limit_message: "Try again soon"
          contact_url: "mailto:admin@example.com"
          login_url: "/login"
          login_label: "Sign in"
          logo_url: "/.edge/assets/logo.svg"
          done_logo_url: "/.edge/assets/done.webp"
          custom_css: ".card { border-color: #09f; }"
          assets:
            logo.svg:
              content_type: "image/svg+xml"
              data_base64: "PHN2Zy8+"
        drop_ai_scrapers: true
        extra_drop_user_agents: ["BadBot/1.0"]
        allow_path_prefixes: ["/federation/", "/inbox"]
        allow_user_agents: ["Googlebot/"]
        exempt_api_from_pow: true
        exempt_static_assets: true
        exempt_well_known: true
        exempt_machine_metadata: true
        exempt_non_get_from_pow: true
        exempt_accept_headers: ["application/activity+json"]
        auth:
          enabled: true
          cookie_name: "__Host-flaron-auth"
          session_ttl_seconds: 86400
          cache_ttl_seconds: 600
          negative_cache_ttl_seconds: 30
          inject_spa_bridge: true
          rules:
            - name: spa-token
              local_storage_key: profileData
              local_storage_json_path: "profiles[id=$.profile].jwt|profiles[0].jwt"
              cookie_names: ["jwt"]
              header_bearer: true
              verify_method: GET
              verify_path: /api/v3/user/unread_count
              verify_host: api.example.com
              credential_placement: bearer_header
              valid_status_codes: [200]
              require_jwt_format: true
              min_token_length: 32
        rate_limit:
          enabled: true
          global_rps: 8.5
          global_burst: 24
          per_ip_rps: 2.0
          per_ip_burst: 8
          retry_after_seconds: 15
          tiers:
            - name: pagination
              path_regex: "^/(c|post)/"
              query_regex: "(^|&)page=[2-9]"
              global_rps: 2.0
              global_burst: 6
              per_ip_rps: 0.5
              per_ip_burst: 3
        pow:
          enabled: true
          difficulty: 20
          max_difficulty: 22
          clearance_ttl_hours: 672
          challenge_http_code: 418
          challenge_before_cache: false
          bind_ip_prefix: true
      cache_policy:
        cache_unauth_html: true
        cache_unauth_json: true
        default_unauth_ttl_seconds: 30
        stale_while_revalidate_seconds: 60
        bypass_path_prefixes: ["/.edge/", "/auth/"]
        path_rules:
          - path_prefix: /api/feed
            ttl_seconds: 15
            bypass: false
          - path_prefix: /private/
            bypass: true
    - domain: old.example.com
      origin: 192.0.2.10
      redirect_to: app.example.com
      redirect_code: temporary
    - domain: www.example.com
      origin: 192.0.2.10
      redirect_to: app.example.com
      redirect_status: 301
`

	cfg, err := configimport.Parse([]byte(yamlData))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if errs := configimport.Validate(cfg); len(errs) != 0 {
		t.Fatalf("unexpected validation errors: %v", errs)
	}

	res, err := configimport.ToProto(cfg)
	if err != nil {
		t.Fatalf("ToProto: %v", err)
	}

	byDom := map[string]*pb.DomainConfig{}
	for _, d := range res.Domains {
		byDom[d.Domain] = d
	}

	app := byDom["app.example.com"]
	if app == nil {
		t.Fatal("missing app.example.com")
	}

	// ExtraPorts: object with origin_port + legacy scalar int
	if len(app.ExtraPorts) != 2 {
		t.Fatalf("extra_ports len = %d, want 2", len(app.ExtraPorts))
	}
	if app.ExtraPorts[0].Port != 18448 || app.ExtraPorts[0].Protocol != "https" || app.ExtraPorts[0].OriginPort != 443 {
		t.Errorf("extra_ports[0] = %+v, want port=18448 protocol=https origin_port=443", app.ExtraPorts[0])
	}
	if app.ExtraPorts[1].Port != 9443 || app.ExtraPorts[1].OriginPort != 0 {
		t.Errorf("extra_ports[1] = %+v, want port=9443 origin_port=0", app.ExtraPorts[1])
	}

	// Shield + Theme + Base64 asset decoding
	sh := app.Shield
	if sh == nil || !sh.Enabled || sh.Mode != "enforce" {
		t.Fatalf("shield = %+v, want enabled enforce", sh)
	}
	if sh.Theme == nil || sh.Theme.LogoUrl != "/.edge/assets/logo.svg" || sh.Theme.LoginUrl != "/login" {
		t.Fatalf("shield.theme = %+v", sh.Theme)
	}
	logoAsset := sh.Theme.Assets["logo.svg"]
	if logoAsset == nil || logoAsset.ContentType != "image/svg+xml" || string(logoAsset.Data) != "<svg/>" {
		t.Fatalf("decoded logo asset = %+v, want <svg/>", logoAsset)
	}
	if !sh.DropAiScrapers || !sh.ExemptApiFromPow || len(sh.AllowPathPrefixes) != 2 || len(sh.ExemptAcceptHeaders) != 1 {
		t.Errorf("shield exemptions not preserved: %+v", sh)
	}

	// Auth rules
	if sh.Auth == nil || !sh.Auth.Enabled || !sh.Auth.InjectSpaBridge || len(sh.Auth.Rules) != 1 {
		t.Fatalf("shield.auth = %+v", sh.Auth)
	}
	rule := sh.Auth.Rules[0]
	if rule.LocalStorageKey != "profileData" || rule.LocalStorageJsonPath != "profiles[id=$.profile].jwt|profiles[0].jwt" ||
		rule.VerifyPath != "/api/v3/user/unread_count" || rule.VerifyHost != "api.example.com" ||
		rule.CredentialPlacement != "bearer_header" || !rule.RequireJwtFormat || rule.MinTokenLength != 32 {
		t.Errorf("auth rule mismatch: %+v", rule)
	}

	// Rate limit + tiers
	if sh.RateLimit == nil || !sh.RateLimit.Enabled || sh.RateLimit.GlobalRps != 8.5 || len(sh.RateLimit.Tiers) != 1 {
		t.Fatalf("shield.rate_limit = %+v", sh.RateLimit)
	}
	if sh.RateLimit.Tiers[0].PathRegex != "^/(c|post)/" || sh.RateLimit.Tiers[0].PerIpRps != 0.5 {
		t.Errorf("rate limit tier mismatch: %+v", sh.RateLimit.Tiers[0])
	}

	// PoW
	if sh.Pow == nil || !sh.Pow.Enabled || sh.Pow.Difficulty != 20 || sh.Pow.MaxDifficulty != 22 ||
		sh.Pow.ClearanceTtlHours != 672 || sh.Pow.ChallengeHttpCode != 418 || !sh.Pow.BindIpPrefix {
		t.Errorf("shield.pow mismatch: %+v", sh.Pow)
	}

	// CachePolicy
	cp := app.CachePolicy
	if cp == nil || !cp.CacheUnauthHtml || !cp.CacheUnauthJson || cp.DefaultUnauthTtlSeconds != 30 ||
		cp.StaleWhileRevalidateSeconds != 60 || len(cp.BypassPathPrefixes) != 2 || len(cp.PathRules) != 2 {
		t.Fatalf("cache_policy mismatch: %+v", cp)
	}
	if cp.PathRules[0].PathPrefix != "/api/feed" || cp.PathRules[0].TtlSeconds != 15 || !cp.PathRules[1].Bypass {
		t.Errorf("cache_policy path_rules mismatch: %+v", cp.PathRules)
	}

	// Redirects: redirect_code temporary -> 302, redirect_status 301 -> 301
	if byDom["old.example.com"].RedirectStatus != 302 {
		t.Errorf("old.example.com redirect_status = %d, want 302", byDom["old.example.com"].RedirectStatus)
	}
	if byDom["www.example.com"].RedirectStatus != 301 {
		t.Errorf("www.example.com redirect_status = %d, want 301", byDom["www.example.com"].RedirectStatus)
	}
}

func TestValidate_ShieldValidationErrors(t *testing.T) {
	yamlData := `
admin_email: admin@example.com
origin_servers:
  app:
    v4: 192.0.2.10
proxy_domains:
  app:
    - domain: app.example.com
      origin: 192.0.2.10
      extra_ports:
        - port: 70000
      shield:
        enabled: true
        mode: invalid_mode
        theme:
          assets:
            bad.svg:
              content_type: image/svg+xml
              data_base64: "!!!not-base64!!!"
        auth:
          enabled: true
          rules:
            - name: bad
              credential_placement: magic_wand
`
	cfg, err := configimport.Parse([]byte(yamlData))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	errs := configimport.Validate(cfg)
	joined := strings.Join(errs, "\n")
	for _, want := range []string{"out of range", "invalid shield.mode", "invalid base64", "invalid credential_placement"} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected validation error containing %q, got:\n%s", want, joined)
		}
	}
	if _, err := configimport.ToProto(cfg); err == nil {
		t.Fatal("expected ToProto error for invalid base64 asset")
	}
}

func TestToProto_ExternalYAMLFile(t *testing.T) {
	p := os.Getenv("FLARON_TEST_IMPORT_YAML")
	if p == "" {
		t.Skip("set FLARON_TEST_IMPORT_YAML to validate an external import.yaml file")
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	cfg, err := configimport.Parse(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if errs := configimport.Validate(cfg); len(errs) > 0 {
		t.Fatalf("validate: %v", errs)
	}
	res, err := configimport.ToProto(cfg)
	if err != nil {
		t.Fatalf("ToProto: %v", err)
	}
	shielded := 0
	assets := 0
	for _, d := range res.Domains {
		if d.Shield != nil && d.Shield.Enabled {
			shielded++
			if d.Shield.Theme != nil {
				assets += len(d.Shield.Theme.Assets)
			}
		}
	}
	t.Logf("imported origins=%d domains=%d shielded=%d decoded_assets=%d zones=%d records=%d",
		len(res.Origins), len(res.Domains), shielded, assets, len(res.Zones), len(res.Records))
}

func TestToProto_OriginTLSAndPortDefaults(t *testing.T) {
	yamlData := `
admin_email: admin@example.com
prefer_ipv6_origins: true
origin_servers:
  default_tls:
    v4: 192.0.2.10
    v6: "2001:db8::10"
  plain_http:
    v4: 192.0.2.11
    tls: false
  custom_http:
    v4: 192.0.2.12
    tls: false
    port: 8080
  custom_https:
    v4: 192.0.2.13
    port: 8443
proxy_domains:
  default_tls:
    - domain: app.example.com
      origin: 192.0.2.10
dns_zones:
  example.com:
    extra_records:
      - "@ IN MX 10 mx1.example.net."
      - "@ IN MX 20 mx2.example.net."
      - "@ IN MX 50 mx3.example.net."
`
	cfg, err := configimport.Parse([]byte(yamlData))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if errs := configimport.Validate(cfg); len(errs) != 0 {
		t.Fatalf("unexpected validation errors: %v", errs)
	}
	res, err := configimport.ToProto(cfg)
	if err != nil {
		t.Fatalf("ToProto: %v", err)
	}

	byName := map[string]*pb.OriginServer{}
	for _, o := range res.Origins {
		byName[o.Name] = o
	}

	if o := byName["default_tls"]; o == nil || !o.Tls || o.Port != 443 {
		t.Errorf("default_tls = %+v, want Tls=true Port=443", o)
	}
	if o := byName["plain_http"]; o == nil || o.Tls || o.Port != 80 {
		t.Errorf("plain_http = %+v, want Tls=false Port=80", o)
	}
	if o := byName["custom_http"]; o == nil || o.Tls || o.Port != 8080 {
		t.Errorf("custom_http = %+v, want Tls=false Port=8080", o)
	}
	if o := byName["custom_https"]; o == nil || !o.Tls || o.Port != 8443 {
		t.Errorf("custom_https = %+v, want Tls=true Port=8443", o)
	}

	mxCount := 0
	for _, r := range res.Records {
		if r.Zone == "example.com" && r.Name == "@" && r.Type == pb.DNSRecordType_MX {
			mxCount++
		}
	}
	if mxCount != 3 {
		t.Errorf("MX records on @ = %d, want 3 (no overwrite in configimport)", mxCount)
	}
}

func TestToProto_ResolvesDomainOriginIPToNamedOrigin(t *testing.T) {
	yamlData := `
admin_email: admin@example.com
prefer_ipv6_origins: true
origin_servers:
  media:
    v4: 198.51.100.10
    v6: "2001:db8::10"
  web:
    v4: 198.51.100.20
    v6: "2001:db8::20"
proxy_domains:
  web:
    - domain: v4match.example.com
      origin: 198.51.100.20
    - domain: v6match.example.com
      origin: "2001:db8::10"
    - domain: named.example.com
      origin: media
    - domain: standalone.example.com
      origin: 203.0.113.99
`
	cfg, err := configimport.Parse([]byte(yamlData))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if errs := configimport.Validate(cfg); len(errs) != 0 {
		t.Fatalf("unexpected validation errors: %v", errs)
	}
	res, err := configimport.ToProto(cfg)
	if err != nil {
		t.Fatalf("ToProto: %v", err)
	}

	got := map[string]string{}
	for _, d := range res.Domains {
		got[d.Domain] = d.Origin
	}

	if got["v4match.example.com"] != "web" {
		t.Errorf("v4match origin = %q, want %q", got["v4match.example.com"], "web")
	}
	if got["v6match.example.com"] != "media" {
		t.Errorf("v6match origin = %q, want %q", got["v6match.example.com"], "media")
	}
	if got["named.example.com"] != "media" {
		t.Errorf("named origin = %q, want %q", got["named.example.com"], "media")
	}
	if got["standalone.example.com"] != "203.0.113.99" {
		t.Errorf("standalone origin = %q, want raw IP %q", got["standalone.example.com"], "203.0.113.99")
	}
}

func TestShieldExtendedFields_ParseValidateToProto(t *testing.T) {
	yamlData := `
admin_email: admin@example.com
origin_servers:
  web:
    v4: 198.51.100.10
proxy_domains:
  web:
    - domain: example.com
      origin: web
      shield:
        enabled: true
        mode: enforce
        allow_cidrs:
          - 198.51.100.0/24
          - 198.51.100.42
        allow_path_regexes:
          - "^/feeds/.*/rss$"
        exempt_accept_from_rate_limit: true
        profile_ids:
          - shared-allow
          - shared-allow
          - feed-rules
        rate_limit:
          enabled: true
          scope: cluster
          key_by: subnet
          strict_factor: 0.5
          global_rps: 50
          global_burst: 100
          per_ip_rps: 5
          per_ip_burst: 10
          unverified_global_rps: 10
          unverified_global_burst: 20
          unverified_per_ip_rps: 1
          unverified_per_ip_burst: 3
          tiers:
            - name: cli-pool
              ua_classes: [cli_library, empty]
              pow_verified: unverified
              user_agent_regex: "^ExampleRelay/"
              asns: ["64496", "as64496", "AS64497"]
              exempt_reasons: [allow_path_regex, accept]
              isolated: true
              per_ip_rps: 2
              per_ip_burst: 4
            - name: verified-bypass
              pow_verified: verified
              bypass: true
`
	cfg, err := configimport.Parse([]byte(yamlData))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if errs := configimport.Validate(cfg); len(errs) != 0 {
		t.Fatalf("unexpected validation errors: %v", errs)
	}
	res, err := configimport.ToProto(cfg)
	if err != nil {
		t.Fatalf("ToProto: %v", err)
	}
	if len(res.Domains) != 1 || res.Domains[0].Shield == nil {
		t.Fatalf("expected 1 domain with shield config")
	}
	sc := res.Domains[0].Shield
	if len(sc.AllowCidrs) != 2 || len(sc.AllowPathRegexes) != 1 || !sc.ExemptAcceptFromRateLimit {
		t.Fatalf("unexpected shield fields: %+v", sc)
	}
	if len(sc.ProfileIds) != 2 || sc.ProfileIds[0] != "shared-allow" || sc.ProfileIds[1] != "feed-rules" {
		t.Fatalf("profile_ids = %v, want [shared-allow feed-rules]", sc.ProfileIds)
	}
	rl := sc.RateLimit
	if rl == nil || rl.UnverifiedGlobalRps != 10 || rl.UnverifiedGlobalBurst != 20 || rl.UnverifiedPerIpRps != 1 || rl.UnverifiedPerIpBurst != 3 {
		t.Fatalf("unexpected unverified rl fields: %+v", rl)
	}
	if len(rl.Tiers) != 2 {
		t.Fatalf("tiers = %d, want 2", len(rl.Tiers))
	}
	t0 := rl.Tiers[0]
	if len(t0.Asns) != 2 || t0.Asns[0] != "AS64496" || t0.Asns[1] != "AS64497" || !t0.Isolated || t0.Bypass {
		t.Fatalf("unexpected tier 0: %+v", t0)
	}
	if !rl.Tiers[1].Bypass {
		t.Fatalf("expected tier 1 bypass=true")
	}

	// Invalid values produce validation errors
	badYAML := `
admin_email: admin@example.com
origin_servers:
  web:
    v4: 198.51.100.10
proxy_domains:
  web:
    - domain: example.com
      origin: web
      shield:
        enabled: true
        allow_cidrs: ["bad-cidr", "0.0.0.0/0", "::/0"]
        allow_path_regexes: ["[unclosed"]
        rate_limit:
          enabled: true
          unverified_global_rps: -1
          tiers:
            - name: bad-tier
              ua_classes: ["unknown"]
              pow_verified: "maybe"
              asns: ["ASbad"]
              exempt_reasons: ["nope"]
            - name: empty-tier
              per_ip_rps: 1
`
	badCfg, err := configimport.Parse([]byte(badYAML))
	if err != nil {
		t.Fatalf("parse badYAML: %v", err)
	}
	badErrs := configimport.Validate(badCfg)
	if len(badErrs) < 8 {
		t.Fatalf("expected >= 8 validation errors, got %d: %v", len(badErrs), badErrs)
	}
}
