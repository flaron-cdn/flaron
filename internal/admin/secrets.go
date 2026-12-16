package admin

import (
	"encoding/json"
	"net/http"

	"github.com/flaron-cdn/flaron/internal/secrets"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

// SecretKeyResponse is returned for GET requests — values are never exposed.
type SecretKeyResponse struct {
	Key string `json:"key"`
}

type SecretCreateRequest struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

func (h *Handler) handleListSecrets(w http.ResponseWriter, r *http.Request) {
	if h.secretStore == nil {
		writeError(w, http.StatusServiceUnavailable, "secrets not configured")
		return
	}
	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}

	keys := h.secretStore.ListSecretKeys(domain)
	result := make([]SecretKeyResponse, 0, len(keys))
	for _, k := range keys {
		result = append(result, SecretKeyResponse{Key: k})
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleCreateSecret(w http.ResponseWriter, r *http.Request) {
	if h.secretStore == nil {
		writeError(w, http.StatusServiceUnavailable, "secrets not configured")
		return
	}
	if !h.requireLeader(w, r) {
		return
	}
	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}

	var req SecretCreateRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	if req.Key == "" {
		writeError(w, http.StatusBadRequest, "key is required")
		return
	}
	if req.Value == "" {
		writeError(w, http.StatusBadRequest, "value is required")
		return
	}

	encrypted, err := h.secretStore.Encrypt([]byte(req.Value))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encryption failed")
		return
	}

	payload, err := proto.Marshal(&pb.DomainSecret{
		Domain:         domain,
		Key:            req.Key,
		EncryptedValue: encrypted,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "marshal failed")
		return
	}

	if err := h.proposer.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_DOMAIN_SECRET_CHANGE,
		Payload: payload,
	}, raftTimeout); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Apply locally to secrets store
	h.secretStore.Set(domain, req.Key, req.Value)

	writeJSON(w, http.StatusCreated, SecretKeyResponse{Key: req.Key})
}

func (h *Handler) handleUpdateSecret(w http.ResponseWriter, r *http.Request) {
	if h.secretStore == nil {
		writeError(w, http.StatusServiceUnavailable, "secrets not configured")
		return
	}
	if !h.requireLeader(w, r) {
		return
	}
	domain := r.PathValue("domain")
	key := r.PathValue("key")
	if domain == "" || key == "" {
		writeError(w, http.StatusBadRequest, "domain and key required")
		return
	}

	var req SecretCreateRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.Value == "" {
		writeError(w, http.StatusBadRequest, "value is required")
		return
	}

	encrypted, err := h.secretStore.Encrypt([]byte(req.Value))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encryption failed")
		return
	}

	payload, err := proto.Marshal(&pb.DomainSecret{
		Domain:         domain,
		Key:            key,
		EncryptedValue: encrypted,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "marshal failed")
		return
	}

	if err := h.proposer.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_DOMAIN_SECRET_CHANGE,
		Payload: payload,
	}, raftTimeout); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	h.secretStore.Set(domain, key, req.Value)
	writeJSON(w, http.StatusOK, SecretKeyResponse{Key: key})
}

func (h *Handler) handleDeleteSecret(w http.ResponseWriter, r *http.Request) {
	if h.secretStore == nil {
		writeError(w, http.StatusServiceUnavailable, "secrets not configured")
		return
	}
	if !h.requireLeader(w, r) {
		return
	}
	domain := r.PathValue("domain")
	key := r.PathValue("key")
	if domain == "" || key == "" {
		writeError(w, http.StatusBadRequest, "domain and key required")
		return
	}

	payload, err := proto.Marshal(&pb.DomainSecret{
		Domain:         domain,
		Key:            key,
		EncryptedValue: nil,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "marshal failed")
		return
	}

	if err := h.proposer.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_DOMAIN_SECRET_CHANGE,
		Payload: payload,
	}, raftTimeout); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	h.secretStore.Delete(domain, key)

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// SecretStoreSync syncs the in-memory secrets.Store from the encrypted
// config.Store data. Called at startup and after snapshot restore.
func SecretStoreSync(ss *secrets.Store, configSecrets map[string]map[string][]byte) error {
	for domain, dm := range configSecrets {
		for key, encrypted := range dm {
			plaintext, err := ss.Decrypt(encrypted)
			if err != nil {
				return err
			}
			ss.Set(domain, key, string(plaintext))
		}
	}
	return nil
}
