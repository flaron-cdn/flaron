package halo

import (
	"encoding/json"
	"net/http"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

type jwksResponse struct {
	Keys []json.RawMessage `json:"keys"`
}

// BuildJWKS returns the RFC 7517 JWKS JSON payload containing all non-expired
// public signing keys (active + retiring) for realm.
func BuildJWKS(realm *pb.HaloRealm, now time.Time) ([]byte, error) {
	nowUnix := now.Unix()
	keys := make([]json.RawMessage, 0)
	if realm != nil {
		for _, k := range realm.SigningKeys {
			if k == nil || k.PublicJwkJson == "" {
				continue
			}
			if k.RetireAtUnix > 0 && k.RetireAtUnix <= nowUnix {
				continue
			}
			if !json.Valid([]byte(k.PublicJwkJson)) {
				continue
			}
			keys = append(keys, json.RawMessage(k.PublicJwkJson))
		}
	}
	return json.Marshal(jwksResponse{Keys: keys})
}

// ServeJWKS writes the realm's public JWKS document with appropriate caching and CORS headers.
func ServeJWKS(w http.ResponseWriter, r *http.Request, realm *pb.HaloRealm, now time.Time) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte(`{"error":"method not allowed"}`))
		return
	}
	body, err := BuildJWKS(realm, now)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"failed to build jwks"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
	}
}
