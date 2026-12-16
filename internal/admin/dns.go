package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

// ZoneResponse is the JSON representation of a DNS zone.
type ZoneResponse struct {
	Zone            string   `json:"zone"`
	PrimaryNs       string   `json:"primary_ns,omitempty"`
	AdminEmail      string   `json:"admin_email,omitempty"`
	Serial          uint32   `json:"serial,omitempty"`
	Refresh         uint32   `json:"refresh,omitempty"`
	Retry           uint32   `json:"retry,omitempty"`
	Expire          uint32   `json:"expire,omitempty"`
	MinTTL          uint32   `json:"min_ttl,omitempty"`
	Nameservers     []string `json:"nameservers,omitempty"`
	NameserverGroup string   `json:"nameserver_group,omitempty"`
}

// ZoneRequest is the JSON input for creating/updating a DNS zone.
type ZoneRequest struct {
	Zone        string   `json:"zone"`
	PrimaryNs   string   `json:"primary_ns"`
	AdminEmail  string   `json:"admin_email"`
	Serial      uint32   `json:"serial"`
	Refresh     uint32   `json:"refresh"`
	Retry       uint32   `json:"retry"`
	Expire      uint32   `json:"expire"`
	MinTTL      uint32   `json:"min_ttl"`
	Nameservers []string `json:"nameservers"`
}

// RecordResponse is the JSON representation of a DNS record.
type RecordResponse struct {
	Zone     string `json:"zone"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	TTL      uint32 `json:"ttl"`
	Value    string `json:"value,omitempty"`
	Priority uint32 `json:"priority,omitempty"`
	Exchange string `json:"exchange,omitempty"`
	Weight   uint32 `json:"weight,omitempty"`
	Port     uint32 `json:"port,omitempty"`
	Target   string `json:"target,omitempty"`
}

// RecordRequest is the JSON input for creating/updating a DNS record.
type RecordRequest struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	TTL      uint32 `json:"ttl"`
	Value    string `json:"value,omitempty"`
	Priority uint32 `json:"priority,omitempty"`
	Exchange string `json:"exchange,omitempty"`
	Weight   uint32 `json:"weight,omitempty"`
	Port     uint32 `json:"port,omitempty"`
	Target   string `json:"target,omitempty"`
}

func zoneToResponse(z *pb.ZoneConfig) ZoneResponse {
	return ZoneResponse{
		Zone:            z.Zone,
		PrimaryNs:       z.PrimaryNs,
		AdminEmail:      z.AdminEmail,
		Serial:          z.Serial,
		Refresh:         z.Refresh,
		Retry:           z.Retry,
		Expire:          z.Expire,
		MinTTL:          z.MinTtl,
		Nameservers:     z.Nameservers,
		NameserverGroup: z.NameserverGroup,
	}
}

func recordToResponse(r *pb.DNSRecord) RecordResponse {
	resp := RecordResponse{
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

	zone := &pb.ZoneConfig{
		Zone:        req.Zone,
		PrimaryNs:   req.PrimaryNs,
		AdminEmail:  req.AdminEmail,
		Serial:      req.Serial,
		Refresh:     req.Refresh,
		Retry:       req.Retry,
		Expire:      req.Expire,
		MinTtl:      req.MinTTL,
		Nameservers: req.Nameservers,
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

	records := h.store.GetAllDNSRecordsForZone(zone)
	result := make([]RecordResponse, 0, len(records))
	for _, rec := range records {
		if rec.Type == pb.DNSRecordType_DYNA {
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
	if rtype == pb.DNSRecordType_DYNA {
		writeError(w, http.StatusBadRequest, "DYNA records are managed automatically for proxy domains")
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

	// Empty rdata signals deletion in the FSM.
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
// Only non-zero/non-empty fields are applied.
type ZonePatchRequest struct {
	PrimaryNs       *string  `json:"primary_ns,omitempty"`
	AdminEmail      *string  `json:"admin_email,omitempty"`
	NameserverGroup *string  `json:"nameserver_group,omitempty"`
	Nameservers     []string `json:"nameservers,omitempty"`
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

	var req ZonePatchRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	updated := proto.Clone(existing).(*pb.ZoneConfig)
	updated.Serial = existing.Serial + 1

	if req.PrimaryNs != nil {
		updated.PrimaryNs = *req.PrimaryNs
	}
	if req.AdminEmail != nil {
		updated.AdminEmail = *req.AdminEmail
	}
	if err := h.applyNameserverPatch(updated, req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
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
	if rtype == pb.DNSRecordType_DYNA {
		writeError(w, http.StatusBadRequest, "DYNA records are managed automatically for proxy domains")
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

	if err := h.propose(pb.EntryType_DNS_RECORD_CHANGE, record); err != nil {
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
		if req.Port == 0 {
			return fmt.Errorf("port is required for SRV records")
		}
		record.Rdata = &pb.DNSRecord_Srv{Srv: &pb.SRVRecord{
			Priority: req.Priority,
			Weight:   req.Weight,
			Port:     req.Port,
			Target:   req.Target,
		}}
	default:
		if req.Value == "" {
			return fmt.Errorf("value is required")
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
