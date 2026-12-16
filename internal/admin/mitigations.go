package admin

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

var (
	mitigationIDRe      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	mitigationASNRe     = regexp.MustCompile(`^AS[0-9]{1,10}$`)
	mitigationCountryRe = regexp.MustCompile(`^[A-Z]{2}$`)
)

var validMitigationMatchTypes = map[string]bool{
	"asn":      true,
	"ja4":      true,
	"subnet":   true,
	"ip":       true,
	"country":  true,
	"ua_class": true,
}

var validMitigationActions = map[string]bool{
	"drop":      true,
	"ratelimit": true,
	"challenge": true,
	"bump_pow":  true,
}

var validMitigationUAClasses = map[string]bool{
	"modern_browser":  true,
	"ancient_browser": true,
	"spoofed":         true,
	"cli_library":     true,
	"known_bot":       true,
	"empty":           true,
}

type MitigationRuleRequest struct {
	ID         string `json:"id,omitempty"`
	Domain     string `json:"domain,omitempty"`
	MatchType  string `json:"match_type"`
	MatchValue string `json:"match_value"`
	Action     string `json:"action"`
	PoWBonus   int32  `json:"pow_bonus,omitempty"`
	TTLSeconds int64  `json:"ttl_seconds,omitempty"`
	ExpiresAt  string `json:"expires_at,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

type MitigationRuleResponse struct {
	ID         string `json:"id"`
	Domain     string `json:"domain"`
	MatchType  string `json:"match_type"`
	MatchValue string `json:"match_value"`
	Action     string `json:"action"`
	PoWBonus   int32  `json:"pow_bonus,omitempty"`
	ExpiresAt  string `json:"expires_at,omitempty"`
	Reason     string `json:"reason,omitempty"`
	CreatedBy  string `json:"created_by,omitempty"`
	CreatedAt  string `json:"created_at,omitempty"`
	Expired    bool   `json:"expired"`
}

func mitigationToResponse(r *pb.MitigationRule, now int64) MitigationRuleResponse {
	resp := MitigationRuleResponse{
		ID:         r.GetId(),
		Domain:     r.GetDomain(),
		MatchType:  r.GetMatchType(),
		MatchValue: r.GetMatchValue(),
		Action:     r.GetAction(),
		PoWBonus:   r.GetPowBonus(),
		Reason:     r.GetReason(),
		CreatedBy:  r.GetCreatedBy(),
	}
	if r.GetExpiresAt() > 0 {
		resp.ExpiresAt = time.Unix(r.GetExpiresAt(), 0).UTC().Format(time.RFC3339)
		resp.Expired = r.GetExpiresAt() <= now
	}
	if r.GetCreatedAt() > 0 {
		resp.CreatedAt = time.Unix(r.GetCreatedAt(), 0).UTC().Format(time.RFC3339)
	}
	return resp
}

func normalizeAndValidateMitigationValue(matchType, raw string) (string, string) {
	val := strings.TrimSpace(raw)
	if val == "" {
		return "", "match_value is required"
	}
	if len(val) > 256 {
		return "", "match_value exceeds 256 characters"
	}
	switch matchType {
	case "asn":
		up := strings.ToUpper(val)
		if !strings.HasPrefix(up, "AS") {
			up = "AS" + up
		}
		if !mitigationASNRe.MatchString(up) {
			return "", "asn must be in AS<number> format (e.g. AS15169)"
		}
		return up, ""
	case "country":
		up := strings.ToUpper(val)
		if !mitigationCountryRe.MatchString(up) {
			return "", "country must be a 2-letter ISO code (e.g. US)"
		}
		return up, ""
	case "ip":
		addr, err := netip.ParseAddr(val)
		if err != nil {
			return "", "invalid ip address"
		}
		return addr.Unmap().String(), ""
	case "subnet":
		pfx, err := netip.ParsePrefix(val)
		if err != nil {
			return "", "invalid subnet CIDR (e.g. 198.51.100.0/24 or 2001:db8::/48)"
		}
		return pfx.Masked().String(), ""
	case "ua_class":
		low := strings.ToLower(val)
		if !validMitigationUAClasses[low] {
			return "", "invalid ua_class (modern_browser|ancient_browser|spoofed|cli_library|known_bot|empty)"
		}
		return low, ""
	case "ja4":
		return val, ""
	default:
		return "", "invalid match_type"
	}
}

func generateMitigationID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "mit_" + hex.EncodeToString(b[:])
}

func (h *Handler) handleListMitigations(w http.ResponseWriter, r *http.Request) {
	domainFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	includeExpired := r.URL.Query().Get("include_expired") == "true"
	now := time.Now().Unix()

	rules := h.store.ListMitigations()
	result := make([]MitigationRuleResponse, 0, len(rules))
	for _, rule := range rules {
		expired := rule.GetExpiresAt() > 0 && rule.GetExpiresAt() <= now
		if expired && !includeExpired {
			continue
		}
		if domainFilter != "" && domainFilter != "*" {
			rd := strings.ToLower(rule.GetDomain())
			if rd != "" && rd != "*" && rd != domainFilter {
				continue
			}
		}
		result = append(result, mitigationToResponse(rule, now))
	}

	sort.Slice(result, func(i, j int) bool {
		if result[i].CreatedAt != result[j].CreatedAt {
			return result[i].CreatedAt > result[j].CreatedAt
		}
		return result[i].ID < result[j].ID
	})

	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleCreateMitigation(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	var req MitigationRuleRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	matchType := strings.ToLower(strings.TrimSpace(req.MatchType))
	if !validMitigationMatchTypes[matchType] {
		writeError(w, http.StatusBadRequest, "invalid match_type (asn|ja4|subnet|ip|country|ua_class)")
		return
	}

	matchValue, valErr := normalizeAndValidateMitigationValue(matchType, req.MatchValue)
	if valErr != "" {
		writeError(w, http.StatusBadRequest, valErr)
		return
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	if !validMitigationActions[action] {
		writeError(w, http.StatusBadRequest, "invalid action (drop|ratelimit|challenge|bump_pow)")
		return
	}

	if req.PoWBonus < 0 || req.PoWBonus > 16 {
		writeError(w, http.StatusBadRequest, "pow_bonus must be between 0 and 16")
		return
	}
	if action == "bump_pow" && req.PoWBonus == 0 {
		req.PoWBonus = 4
	}

	domain := strings.ToLower(strings.TrimSpace(req.Domain))
	if domain == "*" {
		domain = ""
	}
	if domain != "" {
		if _, ok := h.store.GetDomain(domain); !ok {
			writeError(w, http.StatusNotFound, "domain not found")
			return
		}
	}

	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = generateMitigationID()
	} else if !mitigationIDRe.MatchString(id) {
		writeError(w, http.StatusBadRequest, "invalid mitigation id")
		return
	}

	now := time.Now().UTC()
	var expiresAt int64
	if req.TTLSeconds < 0 {
		writeError(w, http.StatusBadRequest, "ttl_seconds must be non-negative")
		return
	}
	if req.TTLSeconds > 0 {
		expiresAt = now.Add(time.Duration(req.TTLSeconds) * time.Second).Unix()
	} else if expStr := strings.TrimSpace(req.ExpiresAt); expStr != "" {
		expTime, err := time.Parse(time.RFC3339, expStr)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid expires_at (expected RFC3339)")
			return
		}
		if !expTime.After(now) {
			writeError(w, http.StatusBadRequest, "expires_at must be in the future")
			return
		}
		expiresAt = expTime.Unix()
	}

	reason := strings.TrimSpace(req.Reason)
	if len(reason) > 256 {
		writeError(w, http.StatusBadRequest, "reason exceeds 256 characters")
		return
	}

	info, _ := GetAuthInfoFromRequest(r)
	rule := &pb.MitigationRule{
		Id:         id,
		Domain:     domain,
		MatchType:  matchType,
		MatchValue: matchValue,
		Action:     action,
		PowBonus:   req.PoWBonus,
		ExpiresAt:  expiresAt,
		Reason:     reason,
		CreatedBy:  info.Username,
		CreatedAt:  now.Unix(),
	}

	if err := h.propose(pb.EntryType_MITIGATION_SET, rule); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, mitigationToResponse(rule, now.Unix()))
}

func (h *Handler) handleDeleteMitigation(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "mitigation id required")
		return
	}
	if _, ok := h.store.GetMitigation(id); !ok {
		writeError(w, http.StatusNotFound, "mitigation not found")
		return
	}

	if err := h.propose(pb.EntryType_MITIGATION_DELETE, &pb.MitigationRule{Id: id}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "id": id})
}
