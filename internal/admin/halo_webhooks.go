package admin

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/halo"
	"google.golang.org/protobuf/proto"
)

const (
	maxHaloWebhookNameLen = 128
	haloWebhookSecretPref = "whsec_"
	haloWebhookSecretSize = 32
)

type HaloWebhookDTO struct {
	ID               string                 `json:"id"`
	RealmID          string                 `json:"realm_id"`
	Name             string                 `json:"name"`
	URL              string                 `json:"url"`
	Events           []string               `json:"events"`
	Enabled          bool                   `json:"enabled"`
	HasSecret        bool                   `json:"has_secret"`
	CreatedAtUnix    int64                  `json:"created_at_unix"`
	UpdatedAtUnix    int64                  `json:"updated_at_unix"`
	RecentDeliveries []halo.WebhookDelivery `json:"recent_deliveries,omitempty"`
}

type HaloWebhookSecretResponse struct {
	HaloWebhookDTO
	Secret string `json:"secret"`
}

type HaloWebhookRequest struct {
	Name    string   `json:"name"`
	URL     string   `json:"url"`
	Events  []string `json:"events"`
	Enabled *bool    `json:"enabled,omitempty"`
}

func (h *Handler) haloWebhookToDTO(wh *pb.HaloWebhook) HaloWebhookDTO {
	dto := HaloWebhookDTO{
		ID:            wh.Id,
		RealmID:       wh.RealmId,
		Name:          wh.Name,
		URL:           wh.Url,
		Events:        nonNilStrings(wh.Events),
		Enabled:       wh.Enabled,
		HasSecret:     len(wh.SecretEncrypted) > 0,
		CreatedAtUnix: wh.CreatedAtUnix,
		UpdatedAtUnix: wh.UpdatedAtUnix,
	}
	if h.haloWebhooks != nil {
		if recent := h.haloWebhooks.RecentDeliveries(wh.RealmId, wh.Id); len(recent) > 0 {
			dto.RecentDeliveries = recent
		}
	}
	return dto
}

func generateHaloWebhookSecret() (string, error) {
	var raw [haloWebhookSecretSize]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate webhook secret: %w", err)
	}
	return haloWebhookSecretPref + base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func validateHaloWebhookEvents(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, errors.New("events must contain at least one event")
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, ev := range raw {
		name := strings.TrimSpace(ev)
		if name == "" {
			continue
		}
		if !halo.IsValidWebhookEvent(name) {
			return nil, fmt.Errorf("invalid webhook event %q", name)
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	if len(out) == 0 {
		return nil, errors.New("events must contain at least one event")
	}
	return out, nil
}

func validateHaloWebhookInput(req *HaloWebhookRequest) (name, endpoint string, events []string, err error) {
	name = strings.TrimSpace(req.Name)
	if name == "" {
		return "", "", nil, errors.New("name is required")
	}
	if len(name) > maxHaloWebhookNameLen {
		return "", "", nil, fmt.Errorf("name cannot exceed %d characters", maxHaloWebhookNameLen)
	}
	endpoint, err = halo.ValidateWebhookURL(req.URL)
	if err != nil {
		return "", "", nil, err
	}
	events, err = validateHaloWebhookEvents(req.Events)
	if err != nil {
		return "", "", nil, err
	}
	return name, endpoint, events, nil
}

func (h *Handler) handleListHaloWebhooks(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	if _, ok := h.store.GetHaloRealm(realmID); !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	hooks := h.store.ListHaloWebhooks(realmID)
	out := make([]HaloWebhookDTO, 0, len(hooks))
	for _, wh := range hooks {
		out = append(out, h.haloWebhookToDTO(wh))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleGetHaloWebhook(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	webhookID := r.PathValue("webhookId")
	if _, ok := h.store.GetHaloRealm(realmID); !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	wh, ok := h.store.GetHaloWebhook(realmID, webhookID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo webhook not found")
		return
	}
	writeJSON(w, http.StatusOK, h.haloWebhookToDTO(wh))
}

func (h *Handler) handleCreateHaloWebhook(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	realm, ok := h.store.GetHaloRealm(realmID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if !h.checkHaloRealmCompliant(w, realm) {
		return
	}
	if !h.ensureHaloWebhookWriteTarget(w, r, realm) {
		return
	}

	var req HaloWebhookRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	name, endpoint, events, err := validateHaloWebhookInput(&req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	plainSecret, err := generateHaloWebhookSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	encSecret, err := halo.EncryptWebhookSecret(plainSecret, realm, h.haloDEKMgr, h.haloClusterSecret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var idBytes [8]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate webhook id")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	now := time.Now().Unix()
	wh := &pb.HaloWebhook{
		Id:              "wh_" + hex.EncodeToString(idBytes[:]),
		RealmId:         realmID,
		Name:            name,
		Url:             endpoint,
		SecretEncrypted: encSecret,
		Events:          events,
		Enabled:         enabled,
		CreatedAtUnix:   now,
		UpdatedAtUnix:   now,
	}

	if err := h.writeHaloWebhookRecord(r.Context(), realm, wh); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, HaloWebhookSecretResponse{
		HaloWebhookDTO: h.haloWebhookToDTO(wh),
		Secret:         plainSecret,
	})
}

func (h *Handler) handleUpdateHaloWebhook(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	realmID := r.PathValue("id")
	webhookID := r.PathValue("webhookId")
	if _, ok := h.store.GetHaloRealm(realmID); !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	existing, ok := h.store.GetHaloWebhook(realmID, webhookID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo webhook not found")
		return
	}

	var req HaloWebhookRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	name, endpoint, events, err := validateHaloWebhookInput(&req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	updated := proto.Clone(existing).(*pb.HaloWebhook)
	updated.Name = name
	updated.Url = endpoint
	updated.Events = events
	if req.Enabled != nil {
		updated.Enabled = *req.Enabled
	}
	updated.UpdatedAtUnix = time.Now().Unix()

	if err := h.propose(pb.EntryType_HALO_WEBHOOK_UPSERT, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, h.haloWebhookToDTO(updated))
}

func (h *Handler) handleDeleteHaloWebhook(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	realmID := r.PathValue("id")
	webhookID := r.PathValue("webhookId")
	if _, ok := h.store.GetHaloRealm(realmID); !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if _, ok := h.store.GetHaloWebhook(realmID, webhookID); !ok {
		writeError(w, http.StatusNotFound, "halo webhook not found")
		return
	}
	if err := h.propose(pb.EntryType_HALO_WEBHOOK_DELETE, &pb.HaloWebhook{RealmId: realmID, Id: webhookID}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "id": webhookID})
}

func (h *Handler) handleRotateHaloWebhookSecret(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	webhookID := r.PathValue("webhookId")
	realm, ok := h.store.GetHaloRealm(realmID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if !h.checkHaloRealmCompliant(w, realm) {
		return
	}
	if !h.ensureHaloWebhookWriteTarget(w, r, realm) {
		return
	}
	existing, ok := h.store.GetHaloWebhook(realmID, webhookID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo webhook not found")
		return
	}

	plainSecret, err := generateHaloWebhookSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	encSecret, err := halo.EncryptWebhookSecret(plainSecret, realm, h.haloDEKMgr, h.haloClusterSecret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	updated := proto.Clone(existing).(*pb.HaloWebhook)
	updated.SecretEncrypted = encSecret
	updated.UpdatedAtUnix = time.Now().Unix()

	if err := h.writeHaloWebhookRecord(r.Context(), realm, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, HaloWebhookSecretResponse{
		HaloWebhookDTO: h.haloWebhookToDTO(updated),
		Secret:         plainSecret,
	})
}

func (h *Handler) handleTestHaloWebhook(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	webhookID := r.PathValue("webhookId")
	realm, ok := h.store.GetHaloRealm(realmID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if !h.checkHaloRealmCompliant(w, realm) {
		return
	}
	wh, ok := h.store.GetHaloWebhook(realmID, webhookID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo webhook not found")
		return
	}
	if h.haloWebhooks == nil {
		writeError(w, http.StatusServiceUnavailable, "halo webhook dispatcher unavailable")
		return
	}
	delivery := h.haloWebhooks.SendTest(r.Context(), realm, wh)
	writeJSON(w, http.StatusOK, delivery)
}
