package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/tunnel"
)

// TunnelStatusProvider returns live cluster-wide tunnel connectivity for an origin.
type TunnelStatusProvider interface {
	OriginStatus(ctx context.Context, originName string) tunnel.OriginTunnelStatus
}

// OriginTunnelTokenResponse describes a tunnel token (plaintext Token is only set on create).
type OriginTunnelTokenResponse struct {
	ID         string `json:"id"`
	OriginName string `json:"origin_name"`
	Label      string `json:"label,omitempty"`
	CreatedAt  string `json:"created_at,omitempty"`
	CreatedBy  string `json:"created_by,omitempty"`
	Token      string `json:"token,omitempty"`
	Command    string `json:"command,omitempty"`
}

// CreateOriginTunnelTokenRequest configures POST /api/v1/origins/{name}/tunnel-tokens.
type CreateOriginTunnelTokenRequest struct {
	Label string `json:"label,omitempty"`
}

func (h *Handler) handleListOriginTunnelTokens(w http.ResponseWriter, r *http.Request) {
	originName := strings.TrimSpace(r.PathValue("name"))
	if _, ok := h.store.GetOrigin(originName); !ok {
		writeError(w, http.StatusNotFound, "origin not found")
		return
	}
	tokens := h.store.ListOriginTunnelTokens(originName)
	out := make([]OriginTunnelTokenResponse, 0, len(tokens))
	for _, tok := range tokens {
		item := OriginTunnelTokenResponse{
			ID:         tok.Id,
			OriginName: tok.OriginName,
			Label:      tok.Label,
			CreatedBy:  tok.CreatedBy,
		}
		if tok.CreatedAt > 0 {
			item.CreatedAt = time.Unix(tok.CreatedAt, 0).UTC().Format(time.RFC3339)
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleCreateOriginTunnelToken(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	originName := strings.TrimSpace(r.PathValue("name"))
	origin, ok := h.store.GetOrigin(originName)
	if !ok {
		writeError(w, http.StatusNotFound, "origin not found")
		return
	}
	var req CreateOriginTunnelTokenRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if r.ContentLength > 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
	}
	info, _ := GetAuthInfoFromRequest(r)
	plaintext, rec, err := tunnel.MintToken(originName, req.Label, info.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := h.propose(pb.EntryType_ORIGIN_TUNNEL_TOKEN_UPSERT, rec); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	discoverHint := "https://example.com/.edge/ips"
	if sans := h.defaultSANsForOrigin(origin); len(sans) > 0 {
		discoverHint = "https://" + strings.TrimPrefix(sans[0], "*.") + "/.edge/ips"
	}
	port := origin.Port
	if port <= 0 {
		if origin.Tls {
			port = 443
		} else {
			port = 80
		}
	}
	scheme := "http"
	if origin.Tls {
		scheme = "https"
	}
	cmd := fmt.Sprintf("flaron-tunnel --token %s --discover %s --upstream %s://127.0.0.1:%d", plaintext, discoverHint, scheme, port)

	writeJSON(w, http.StatusCreated, OriginTunnelTokenResponse{
		ID:         rec.Id,
		OriginName: rec.OriginName,
		Label:      rec.Label,
		CreatedAt:  time.Unix(rec.CreatedAt, 0).UTC().Format(time.RFC3339),
		CreatedBy:  rec.CreatedBy,
		Token:      plaintext,
		Command:    cmd,
	})
}

func (h *Handler) handleDeleteOriginTunnelToken(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	originName := strings.TrimSpace(r.PathValue("name"))
	id := strings.TrimSpace(r.PathValue("id"))
	tok, ok := h.store.GetOriginTunnelToken(id)
	if !ok || tok.OriginName != originName {
		writeError(w, http.StatusNotFound, "tunnel token not found")
		return
	}
	if err := h.propose(pb.EntryType_ORIGIN_TUNNEL_TOKEN_DELETE, &pb.OriginTunnelToken{Id: id}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "id": id})
}

func (h *Handler) handleGetOriginTunnelStatus(w http.ResponseWriter, r *http.Request) {
	originName := strings.TrimSpace(r.PathValue("name"))
	if _, ok := h.store.GetOrigin(originName); !ok {
		writeError(w, http.StatusNotFound, "origin not found")
		return
	}
	if h.tunnelStatus == nil {
		writeJSON(w, http.StatusOK, tunnel.OriginTunnelStatus{
			Origin:         originName,
			ConnectedNodes: []string{},
		})
		return
	}
	writeJSON(w, http.StatusOK, h.tunnelStatus.OriginStatus(r.Context(), originName))
}
