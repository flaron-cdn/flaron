package admin

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/pwstrength"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	domainPasswordSecretPrefix = "flaron_pw_"
	domainPasswordSecretBytes  = 32
)

type DomainPasswordConfigDTO struct {
	Enabled              bool                   `json:"enabled"`
	Policy               *HaloPasswordPolicyDTO `json:"policy,omitempty"`
	CheckBreachedOffline bool                   `json:"check_breached_offline,omitempty"`
	VerifySecret         string                 `json:"verify_secret,omitempty"`
	HasVerifySecret      bool                   `json:"has_verify_secret,omitempty"`
}

func generateDomainPasswordSecret() (string, error) {
	var raw [domainPasswordSecretBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return domainPasswordSecretPrefix + base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func haloPasswordPolicyToDTO(pp *pb.HaloPasswordPolicy) *HaloPasswordPolicyDTO {
	if pp == nil {
		return nil
	}
	return &HaloPasswordPolicyDTO{
		MinLength:         pp.MinLength,
		MinStrength:       pp.MinStrength,
		MinCharClasses:    pp.MinCharClasses,
		MinCharsPerClass:  pp.MinCharsPerClass,
		RequiredClasses:   nonNilStrings(pp.RequiredClasses),
		CombinationMode:   pp.CombinationMode,
		CheckHIBP:         pp.CheckHibp,
		HIBPMinCount:      pp.HibpMinCount,
		RejectUserContext: pp.RejectUserContext,
	}
}

func haloPasswordPolicyFromDTO(pp *HaloPasswordPolicyDTO, checkBreachedOffline bool) (*pb.HaloPasswordPolicy, error) {
	if pp == nil {
		return nil, nil
	}
	reqClasses := make([]string, 0, len(pp.RequiredClasses))
	for _, c := range pp.RequiredClasses {
		v := strings.ToLower(strings.TrimSpace(c))
		if v != "" {
			reqClasses = append(reqClasses, v)
		}
	}
	pbPP := &pb.HaloPasswordPolicy{
		MinLength:         pp.MinLength,
		MinStrength:       pp.MinStrength,
		MinCharClasses:    pp.MinCharClasses,
		MinCharsPerClass:  pp.MinCharsPerClass,
		RequiredClasses:   reqClasses,
		CombinationMode:   strings.ToLower(strings.TrimSpace(pp.CombinationMode)),
		CheckHibp:         pp.CheckHIBP,
		HibpMinCount:      pp.HIBPMinCount,
		RejectUserContext: pp.RejectUserContext,
	}
	if err := pwstrength.ValidatePolicyConfig(pwstrength.Policy{
		MinLength:            int(pbPP.MinLength),
		MinStrength:          int(pbPP.MinStrength),
		MinCharClasses:       int(pbPP.MinCharClasses),
		MinCharsPerClass:     int(pbPP.MinCharsPerClass),
		RequiredClasses:      pbPP.RequiredClasses,
		CombinationMode:      pbPP.CombinationMode,
		CheckBreachedOffline: checkBreachedOffline,
		CheckHIBP:            pbPP.CheckHibp,
		HIBPMinCount:         int(pbPP.HibpMinCount),
		RejectUserContext:    pbPP.RejectUserContext,
	}); err != nil {
		return nil, err
	}
	return pbPP, nil
}

func domainPasswordConfigToDTO(dpc *pb.DomainPasswordConfig) *DomainPasswordConfigDTO {
	if dpc == nil {
		return nil
	}
	return &DomainPasswordConfigDTO{
		Enabled:              dpc.Enabled,
		Policy:               haloPasswordPolicyToDTO(dpc.Policy),
		CheckBreachedOffline: dpc.CheckBreachedOffline,
		HasVerifySecret:      strings.TrimSpace(dpc.VerifySecret) != "",
	}
}

func buildDomainPasswordConfig(in *DomainPasswordConfigDTO, existing *pb.DomainPasswordConfig) (*pb.DomainPasswordConfig, error) {
	if in == nil {
		return nil, nil
	}
	pbPol, err := haloPasswordPolicyFromDTO(in.Policy, in.CheckBreachedOffline)
	if err != nil {
		return nil, err
	}
	secret := strings.TrimSpace(in.VerifySecret)
	if secret != "" && len(secret) < 16 {
		return nil, errors.New("verify_secret must be at least 16 characters")
	}
	if secret == "" && existing != nil {
		secret = strings.TrimSpace(existing.VerifySecret)
	}
	if in.Enabled && secret == "" {
		secret, err = generateDomainPasswordSecret()
		if err != nil {
			return nil, err
		}
	}
	return &pb.DomainPasswordConfig{
		Enabled:              in.Enabled,
		Policy:               pbPol,
		CheckBreachedOffline: in.CheckBreachedOffline,
		VerifySecret:         secret,
	}, nil
}

func (h *Handler) handleGetDomainPasswordPolicy(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}
	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}
	dto := domainPasswordConfigToDTO(d.PasswordConfig)
	if dto == nil {
		dto = &DomainPasswordConfigDTO{}
	}
	writeJSON(w, http.StatusOK, dto)
}

func (h *Handler) handleUpdateDomainPasswordPolicy(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}
	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	var req DomainPasswordConfigDTO
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	pc, err := buildDomainPasswordConfig(&req, d.PasswordConfig)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	updated := proto.Clone(d).(*pb.DomainConfig)
	updated.PasswordConfig = pc
	updated.UpdatedAt = timestamppb.Now()

	if err := h.propose(pb.EntryType_CONFIG_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, domainPasswordConfigToDTO(pc))
}

func (h *Handler) handleRotateDomainPasswordSecret(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}
	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	newSecret, err := generateDomainPasswordSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate verify secret")
		return
	}

	updated := proto.Clone(d).(*pb.DomainConfig)
	if updated.PasswordConfig == nil {
		updated.PasswordConfig = &pb.DomainPasswordConfig{}
	}
	updated.PasswordConfig.VerifySecret = newSecret
	updated.UpdatedAt = timestamppb.Now()

	if err := h.propose(pb.EntryType_CONFIG_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"verify_secret": newSecret})
}
