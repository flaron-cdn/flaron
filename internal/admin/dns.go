package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

// ZoneResponse is the JSON representation of a DNS zone.
type ZoneResponse struct {
	Zone               string              `json:"zone"`
	PrimaryNs          string              `json:"primary_ns,omitempty"`
	AdminEmail         string              `json:"admin_email,omitempty"`
	Serial             uint32              `json:"serial,omitempty"`
	Refresh            uint32              `json:"refresh,omitempty"`
	Retry              uint32              `json:"retry,omitempty"`
	Expire             uint32              `json:"expire,omitempty"`
	MinTTL             uint32              `json:"min_ttl,omitempty"`
	Nameservers        []string            `json:"nameservers,omitempty"`
	NameserverGroup    string              `json:"nameserver_group,omitempty"`
	DefaultTTL         uint32              `json:"default_ttl,omitempty"`
	DefaultDatacenter  string              `json:"default_datacenter,omitempty"`
	GeoRoutingOverride *GeoRoutingResponse `json:"geo_routing_override,omitempty"`
}

// ZoneRequest is the JSON input for creating a DNS zone.
type ZoneRequest struct {
	Zone               string             `json:"zone"`
	PrimaryNs          string             `json:"primary_ns"`
	AdminEmail         string             `json:"admin_email"`
	Serial             uint32             `json:"serial"`
	Refresh            uint32             `json:"refresh"`
	Retry              uint32             `json:"retry"`
	Expire             uint32             `json:"expire"`
	MinTTL             uint32             `json:"min_ttl"`
	Nameservers        []string           `json:"nameservers"`
	NameserverGroup    string             `json:"nameserver_group"`
	DefaultTTL         uint32             `json:"default_ttl,omitempty"`
	DefaultDatacenter  string             `json:"default_datacenter,omitempty"`
	GeoRoutingOverride *GeoRoutingRequest `json:"geo_routing_override,omitempty"`
}

// GeoTargetDTO represents a single datacenter target inside a DYNA record.
type GeoTargetDTO struct {
	Datacenter string   `json:"datacenter"`
	IPs        []string `json:"ips"`
	Continents []string `json:"continents,omitempty"`
	Countries  []string `json:"countries,omitempty"`
}

// DYNARecordDTO represents the rdata of a GeoDNS DYNA record.
type DYNARecordDTO struct {
	Targets     []GeoTargetDTO `json:"targets"`
	FallbackIPs []string       `json:"fallback_ips,omitempty"`
}

// RecordResponse is the JSON representation of a DNS record.
type RecordResponse struct {
	ID       string         `json:"id"`
	Zone     string         `json:"zone"`
	Name     string         `json:"name"`
	Type     string         `json:"type"`
	TTL      uint32         `json:"ttl"`
	Value    string         `json:"value,omitempty"`
	Priority uint32         `json:"priority,omitempty"`
	Exchange string         `json:"exchange,omitempty"`
	Weight   uint32         `json:"weight,omitempty"`
	Port     uint32         `json:"port,omitempty"`
	Target   string         `json:"target,omitempty"`
	DYNA     *DYNARecordDTO `json:"dyna,omitempty"`
}

// RecordRequest is the JSON input for creating/updating a DNS record.
type RecordRequest struct {
	Name      string         `json:"name"`
	Type      string         `json:"type"`
	TTL       uint32         `json:"ttl"`
	Value     string         `json:"value,omitempty"`
	Priority  uint32         `json:"priority,omitempty"`
	Exchange  string         `json:"exchange,omitempty"`
	Weight    uint32         `json:"weight,omitempty"`
	Port      uint32         `json:"port,omitempty"`
	Target    string         `json:"target,omitempty"`
	DYNA      *DYNARecordDTO `json:"dyna,omitempty"`
	MatchID   string         `json:"match_id,omitempty"`
	OldRecord *RecordRequest `json:"old_record,omitempty"`
}

func geoRoutingOverrideFromRequest(req *GeoRoutingRequest) (*pb.GeoRoutingConfig, error) {
	if req == nil {
		return nil, nil
	}
	defDC := strings.TrimSpace(req.DefaultDatacenter)
	if defDC == "" && len(req.Rules) == 0 {
		return nil, nil
	}
	cfg := &pb.GeoRoutingConfig{
		DefaultDatacenter: defDC,
	}
	if len(req.Rules) > 0 {
		cfg.Rules = make([]*pb.GeoRoutingRule, 0, len(req.Rules))
		for i, rule := range req.Rules {
			dc := strings.TrimSpace(rule.Datacenter)
			if dc == "" {
				return nil, fmt.Errorf("geo_routing_override.rules[%d]: datacenter is required", i)
			}
			cont := strings.ToUpper(strings.TrimSpace(rule.Continent))
			if cont != "" && !validContinents[cont] {
				return nil, fmt.Errorf("geo_routing_override.rules[%d]: invalid continent %q", i, rule.Continent)
			}
			cc := strings.ToUpper(strings.TrimSpace(rule.Country))
			if cc != "" && !edgeCountryCodeRe.MatchString(cc) {
				return nil, fmt.Errorf("geo_routing_override.rules[%d]: invalid country %q", i, rule.Country)
			}
			cfg.Rules = append(cfg.Rules, &pb.GeoRoutingRule{
				Continent:  cont,
				Country:    cc,
				Datacenter: dc,
				Priority:   rule.Priority,
			})
		}
	}
	return cfg, nil
}

func zoneToResponse(z *pb.ZoneConfig) ZoneResponse {
	resp := ZoneResponse{
		Zone:              z.Zone,
		PrimaryNs:         z.PrimaryNs,
		AdminEmail:        z.AdminEmail,
		Serial:            z.Serial,
		Refresh:           z.Refresh,
		Retry:             z.Retry,
		Expire:            z.Expire,
		MinTTL:            z.MinTtl,
		Nameservers:       z.Nameservers,
		NameserverGroup:   z.NameserverGroup,
		DefaultTTL:        z.DefaultTtl,
		DefaultDatacenter: z.DefaultDatacenter,
	}
	if z.GeoRoutingOverride != nil && (z.GeoRoutingOverride.DefaultDatacenter != "" || len(z.GeoRoutingOverride.Rules) > 0) {
		gr := geoRoutingToResponse(z.GeoRoutingOverride)
		resp.GeoRoutingOverride = &gr
	}
	return resp
}

func recordToResponse(r *pb.DNSRecord) RecordResponse {
	resp := RecordResponse{
		ID:   config.DNSRecordRdataKey(r),
		Zone: r.Zone,
		Name: r.Name,
		Type: r.Type.String(),
		TTL:  r.Ttl,
	}
	switch v := r.Rdata.(type) {
	case *pb.DNSRecord_Value:
		resp.Value = v.Value
	case *pb.DNSRecord_Mx:
		resp.Priority = v.Mx.Priority
		resp.Exchange = v.Mx.Exchange
	case *pb.DNSRecord_Srv:
		resp.Priority = v.Srv.Priority
		resp.Weight = v.Srv.Weight
		resp.Port = v.Srv.Port
		resp.Target = v.Srv.Target
	case *pb.DNSRecord_Dyna:
		if v.Dyna != nil {
			targets := make([]GeoTargetDTO, 0, len(v.Dyna.Targets))
			for _, t := range v.Dyna.Targets {
				targets = append(targets, GeoTargetDTO{
					Datacenter: t.Datacenter,
					IPs:        nonNilStrings(t.Ips),
					Continents: nonNilStrings(t.Continents),
					Countries:  nonNilStrings(t.Countries),
				})
			}
			resp.DYNA = &DYNARecordDTO{
				Targets:     targets,
				FallbackIPs: nonNilStrings(v.Dyna.FallbackIps),
			}
		}
	}
	return resp
}

func (h *Handler) handleListZones(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	zones := h.store.ListDNSZones()

	result := make([]ZoneResponse, 0, len(zones))
	for _, z := range zones {
		if info.CanAccessDomain(z.Zone) {
			result = append(result, zoneToResponse(z))
		}
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleGetZone(w http.ResponseWriter, r *http.Request) {
	zoneName := r.PathValue("zone")
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(zoneName) {
		writeError(w, http.StatusForbidden, "access denied for zone")
		return
	}
	z, ok := h.store.GetDNSZone(zoneName)
	if !ok {
		writeError(w, http.StatusNotFound, "zone not found")
		return
	}
	writeJSON(w, http.StatusOK, zoneToResponse(z))
}

func (h *Handler) handleCreateZone(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	var req ZoneRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.Zone == "" {
		writeError(w, http.StatusBadRequest, "zone is required")
		return
	}

	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(req.Zone) {
		writeError(w, http.StatusForbidden, "access denied for zone")
		return
	}

	geoOverride, err := geoRoutingOverrideFromRequest(req.GeoRoutingOverride)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	zone := &pb.ZoneConfig{
		Zone:               req.Zone,
		PrimaryNs:          req.PrimaryNs,
		AdminEmail:         req.AdminEmail,
		Serial:             req.Serial,
		Refresh:            req.Refresh,
		Retry:              req.Retry,
		Expire:             req.Expire,
		MinTtl:             req.MinTTL,
		Nameservers:        req.Nameservers,
		NameserverGroup:    req.NameserverGroup,
		DefaultTtl:         req.DefaultTTL,
		DefaultDatacenter:  strings.TrimSpace(req.DefaultDatacenter),
		GeoRoutingOverride: geoOverride,
	}

	if zone.NameserverGroup != "" {
		group, ok := h.store.GetNameserverGroup(zone.NameserverGroup)
		if !ok {
			writeError(w, http.StatusBadRequest, "nameserver group not found")
			return
		}
		zone.Nameservers = group.Nameservers
		if zone.PrimaryNs == "" && len(group.Nameservers) > 0 {
			zone.PrimaryNs = group.Nameservers[0]
		}
	}

	h.populateZoneDefaults(zone)

	if err := h.propose(pb.EntryType_DNS_ZONE_CHANGE, zone); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, zoneToResponse(zone))
}

func (h *Handler) handleListRecords(w http.ResponseWriter, r *http.Request) {
	zone := r.PathValue("zone")
	info, _ := GetAuthInfoFromRequest(r)

	if !info.CanAccessDomain(zone) {
		writeError(w, http.StatusForbidden, "access denied for zone")
		return
	}

	excludeDYNA := r.URL.Query().Get("exclude_dyna") == "true"
	records := h.store.GetAllDNSRecordsForZone(zone)
	result := make([]RecordResponse, 0, len(records))
	for _, rec := range records {
		if excludeDYNA && rec.Type == pb.DNSRecordType_DYNA {
			continue
		}
		result = append(result, recordToResponse(rec))
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleCreateRecord(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	zone := r.PathValue("zone")
	info, _ := GetAuthInfoFromRequest(r)

	if !info.CanAccessDomain(zone) {
		writeError(w, http.StatusForbidden, "access denied for zone")
		return
	}

	var req RecordRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.Name == "" || req.Type == "" {
		writeError(w, http.StatusBadRequest, "name and type are required")
		return
	}

	rtype, ok := parseDNSRecordType(req.Type)
	if !ok {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown record type: %s", req.Type))
		return
	}

	record := &pb.DNSRecord{
		Zone: zone,
		Name: req.Name,
		Type: rtype,
		Ttl:  req.TTL,
	}

	if err := setRecordRdata(record, rtype, req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := h.propose(pb.EntryType_DNS_RECORD_CHANGE, record); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, recordToResponse(record))
}

func (h *Handler) handleDeleteRecord(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	zone := r.PathValue("zone")
	name := r.PathValue("name")
	rtypeStr := r.PathValue("type")

	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(zone) {
		writeError(w, http.StatusForbidden, "access denied for zone")
		return
	}

	rtype, ok := parseDNSRecordType(rtypeStr)
	if !ok {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown record type: %s", rtypeStr))
		return
	}

	matchID := strings.TrimSpace(r.URL.Query().Get("id"))
	var bodyRec *pb.DNSRecord
	if matchID == "" && r.Body != nil {
		var req RecordRequest
		r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
		err := json.NewDecoder(r.Body).Decode(&req)
		if err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
		if err == nil && (req.Value != "" || req.Exchange != "" || req.Target != "" || req.DYNA != nil || req.MatchID != "") {
			if req.MatchID != "" {
				matchID = req.MatchID
			} else {
				cand := &pb.DNSRecord{Zone: zone, Name: name, Type: rtype}
				if rErr := setRecordRdata(cand, rtype, req); rErr != nil {
					writeError(w, http.StatusBadRequest, rErr.Error())
					return
				}
				bodyRec = cand
			}
		}
	}

	if matchID != "" || bodyRec != nil {
		existing := h.store.GetDNSRecords(zone, name, rtype)
		var target *pb.DNSRecord
		for _, cur := range existing {
			if matchID != "" && config.DNSRecordRdataKey(cur) == matchID {
				target = cur
				break
			}
			if bodyRec != nil && config.DNSRecordRdataKey(cur) == config.DNSRecordRdataKey(bodyRec) {
				target = cur
				break
			}
		}
		if target == nil {
			writeError(w, http.StatusNotFound, "record not found")
			return
		}
		if err := h.propose(pb.EntryType_DNS_RECORD_DELETE_EXACT, target); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
		return
	}

	// Empty rdata signals whole-RRset deletion in the FSM.
	record := &pb.DNSRecord{Zone: zone, Name: name, Type: rtype}
	if err := h.propose(pb.EntryType_DNS_RECORD_CHANGE, record); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *Handler) handleDeleteZone(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	zone := r.PathValue("zone")

	if _, ok := h.store.GetDNSZone(zone); !ok {
		writeError(w, http.StatusNotFound, "zone not found")
		return
	}

	// Propose a ZoneConfig with only the zone name set — the FSM interprets
	// zero Serial + empty PrimaryNs as a deletion sentinel.
	if err := h.propose(pb.EntryType_DNS_ZONE_CHANGE, &pb.ZoneConfig{Zone: zone}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *Handler) populateZoneDefaults(zone *pb.ZoneConfig) {
	nsDomain := h.defaultNSDomain
	if nsDomain == "" {
		nsDomain = zone.Zone
	}

	if zone.PrimaryNs == "" {
		zone.PrimaryNs = fmt.Sprintf("ns1.%s.", nsDomain)
	}
	if zone.AdminEmail == "" {
		if g := h.store.GetGlobalSettings(); g != nil && g.AdminEmail != "" {
			zone.AdminEmail = strings.ReplaceAll(g.AdminEmail, "@", ".") + "."
		}
	}
	if len(zone.Nameservers) == 0 {
		zone.Nameservers = make([]string, 4)
		for i := range 4 {
			zone.Nameservers[i] = fmt.Sprintf("ns%d.%s.", i+1, nsDomain)
		}
	}
	if zone.Serial == 0 {
		zone.Serial = 1
	}
	if zone.Refresh == 0 {
		zone.Refresh = 3600
	}
	if zone.Retry == 0 {
		zone.Retry = 900
	}
	if zone.Expire == 0 {
		zone.Expire = 604800
	}
	if zone.MinTtl == 0 {
		zone.MinTtl = 300
	}
}

// ZonePatchRequest supports partial updates to zone configuration.
type ZonePatchRequest struct {
	PrimaryNs          *string            `json:"primary_ns,omitempty"`
	AdminEmail         *string            `json:"admin_email,omitempty"`
	Serial             *uint32            `json:"serial,omitempty"`
	Refresh            *uint32            `json:"refresh,omitempty"`
	Retry              *uint32            `json:"retry,omitempty"`
	Expire             *uint32            `json:"expire,omitempty"`
	MinTTL             *uint32            `json:"min_ttl,omitempty"`
	NameserverGroup    *string            `json:"nameserver_group,omitempty"`
	Nameservers        []string           `json:"nameservers,omitempty"`
	DefaultTTL         *uint32            `json:"default_ttl,omitempty"`
	DefaultDatacenter  *string            `json:"default_datacenter,omitempty"`
	GeoRoutingOverride *GeoRoutingRequest `json:"geo_routing_override,omitempty"`
}

func (h *Handler) handlePatchZone(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	zoneName := r.PathValue("zone")
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(zoneName) {
		writeError(w, http.StatusForbidden, "access denied for zone")
		return
	}

	existing, ok := h.store.GetDNSZone(zoneName)
	if !ok {
		writeError(w, http.StatusNotFound, "zone not found")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	var req ZonePatchRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	var rawFields map[string]json.RawMessage
	_ = json.Unmarshal(rawBody, &rawFields)

	updated := proto.Clone(existing).(*pb.ZoneConfig)
	if req.Serial != nil {
		updated.Serial = *req.Serial
	} else {
		updated.Serial = existing.Serial + 1
	}

	if req.PrimaryNs != nil {
		updated.PrimaryNs = *req.PrimaryNs
	}
	if req.AdminEmail != nil {
		updated.AdminEmail = *req.AdminEmail
	}
	if req.Refresh != nil {
		updated.Refresh = *req.Refresh
	}
	if req.Retry != nil {
		updated.Retry = *req.Retry
	}
	if req.Expire != nil {
		updated.Expire = *req.Expire
	}
	if req.MinTTL != nil {
		updated.MinTtl = *req.MinTTL
	}
	if req.DefaultTTL != nil {
		updated.DefaultTtl = *req.DefaultTTL
	}
	if req.DefaultDatacenter != nil {
		updated.DefaultDatacenter = strings.TrimSpace(*req.DefaultDatacenter)
	}
	if _, hasGeoKey := rawFields["geo_routing_override"]; hasGeoKey {
		geoOverride, err := geoRoutingOverrideFromRequest(req.GeoRoutingOverride)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.GeoRoutingOverride = geoOverride
	}
	if err := h.applyNameserverPatch(updated, req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Guard against the FSM zone-deletion sentinel (PrimaryNs=="" && Serial==0 && len(Nameservers)==0) (HIGH-01).
	if updated.Serial == 0 {
		writeError(w, http.StatusBadRequest, "serial must be >= 1")
		return
	}
	if strings.TrimSpace(updated.PrimaryNs) == "" && len(updated.Nameservers) == 0 {
		writeError(w, http.StatusBadRequest, "primary_ns or nameservers must be non-empty")
		return
	}

	if err := h.propose(pb.EntryType_DNS_ZONE_CHANGE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, zoneToResponse(updated))
}

func (h *Handler) applyNameserverPatch(zone *pb.ZoneConfig, req ZonePatchRequest) error {
	if req.NameserverGroup != nil {
		groupName := *req.NameserverGroup
		if groupName != "" {
			group, ok := h.store.GetNameserverGroup(groupName)
			if !ok {
				return fmt.Errorf("nameserver group not found")
			}
			zone.NameserverGroup = groupName
			zone.Nameservers = group.Nameservers
		} else {
			zone.NameserverGroup = ""
		}
	}
	if req.Nameservers != nil && (req.NameserverGroup == nil || *req.NameserverGroup == "") {
		zone.Nameservers = req.Nameservers
	}
	return nil
}

func (h *Handler) handleUpdateRecord(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	zone := r.PathValue("zone")
	name := r.PathValue("name")
	rtypeStr := r.PathValue("type")

	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(zone) {
		writeError(w, http.StatusForbidden, "access denied for zone")
		return
	}

	rtype, ok := parseDNSRecordType(rtypeStr)
	if !ok {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown record type: %s", rtypeStr))
		return
	}

	existing := h.store.GetDNSRecords(zone, name, rtype)
	if len(existing) == 0 {
		writeError(w, http.StatusNotFound, "record not found")
		return
	}

	var req RecordRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	record := &pb.DNSRecord{
		Zone: zone,
		Name: name,
		Type: rtype,
		Ttl:  req.TTL,
	}

	if err := setRecordRdata(record, rtype, req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Find exact existing record to replace cleanly without clobbering siblings.
	var oldRec *pb.DNSRecord
	matchID := strings.TrimSpace(req.MatchID)
	if matchID == "" {
		matchID = strings.TrimSpace(r.URL.Query().Get("id"))
	}
	if matchID != "" {
		for _, cur := range existing {
			if config.DNSRecordRdataKey(cur) == matchID {
				oldRec = cur
				break
			}
		}
		if oldRec == nil {
			writeError(w, http.StatusNotFound, "matching record not found")
			return
		}
	} else if req.OldRecord != nil {
		cand := &pb.DNSRecord{Zone: zone, Name: name, Type: rtype}
		if err := setRecordRdata(cand, rtype, *req.OldRecord); err != nil {
			writeError(w, http.StatusBadRequest, "invalid old_record: "+err.Error())
			return
		}
		oldKey := config.DNSRecordRdataKey(cand)
		for _, cur := range existing {
			if config.DNSRecordRdataKey(cur) == oldKey {
				oldRec = cur
				break
			}
		}
		if oldRec == nil {
			writeError(w, http.StatusNotFound, "matching old_record not found")
			return
		}
	} else if len(existing) == 1 || rtype == pb.DNSRecordType_CNAME || rtype == pb.DNSRecordType_DYNA {
		oldRec = existing[0]
	} else {
		writeError(w, http.StatusBadRequest, "multiple records exist for this name and type; provide match_id or old_record")
		return
	}

	update := &pb.DNSRecordUpdate{
		OldRecord: oldRec,
		NewRecord: record,
	}
	if err := h.propose(pb.EntryType_DNS_RECORD_UPDATE_EXACT, update); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, recordToResponse(record))
}

func setRecordRdata(record *pb.DNSRecord, rtype pb.DNSRecordType, req RecordRequest) error {
	switch rtype {
	case pb.DNSRecordType_MX:
		if req.Exchange == "" {
			return fmt.Errorf("exchange is required for MX records")
		}
		record.Rdata = &pb.DNSRecord_Mx{Mx: &pb.MXRecord{
			Priority: req.Priority,
			Exchange: req.Exchange,
		}}
	case pb.DNSRecordType_SRV:
		if req.Target == "" {
			return fmt.Errorf("target is required for SRV records")
		}
		record.Rdata = &pb.DNSRecord_Srv{Srv: &pb.SRVRecord{
			Priority: req.Priority,
			Weight:   req.Weight,
			Port:     req.Port,
			Target:   req.Target,
		}}
	case pb.DNSRecordType_DYNA:
		if req.DYNA == nil {
			return fmt.Errorf("dyna payload is required for DYNA records")
		}
		targets := make([]*pb.GeoTarget, 0, len(req.DYNA.Targets))
		for _, t := range req.DYNA.Targets {
			targets = append(targets, &pb.GeoTarget{
				Datacenter: strings.TrimSpace(t.Datacenter),
				Ips:        trimStrings(t.IPs),
				Continents: trimStrings(t.Continents),
				Countries:  trimStrings(t.Countries),
			})
		}
		record.Rdata = &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{
			Targets:     targets,
			FallbackIps: trimStrings(req.DYNA.FallbackIPs),
		}}
	default:
		if req.Value == "" {
			return fmt.Errorf("value is required for %s records", rtype.String())
		}
		record.Rdata = &pb.DNSRecord_Value{Value: req.Value}
	}
	return nil
}

func parseDNSRecordType(s string) (pb.DNSRecordType, bool) {
	v, ok := pb.DNSRecordType_value[strings.ToUpper(s)]
	if !ok || v == 0 {
		return pb.DNSRecordType_DNS_RECORD_TYPE_UNSPECIFIED, false
	}
	return pb.DNSRecordType(v), true
}
