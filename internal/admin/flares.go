package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

const maxWasmSize = 5 << 20 // 5MB

var flareIDPattern = regexp.MustCompile(`^[a-zA-Z0-9:._\-]{1,256}$`)

type flareResponse struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Domain            string            `json:"domain"`
	Routes            []flareRouteResp  `json:"routes"`
	Limits            *flareLimitsResp  `json:"limits,omitempty"`
	Env               map[string]string `json:"env,omitempty"`
	Enabled           bool              `json:"enabled"`
	DeployedAt        int64             `json:"deployed_at"`
	DeployedBy        string            `json:"deployed_by"`
	Checksum          string            `json:"checksum"`
	RequiresBody      bool              `json:"requires_body"`
	RequiresRawAuth   bool              `json:"requires_raw_auth"`
	RequiresWebSocket bool              `json:"requires_web_socket"`
	MaxWSConnections  int32             `json:"max_ws_connections,omitempty"`
	WritesAuroraKV    bool              `json:"writes_aurora_kv"`
	WritesSparkKV     bool              `json:"writes_spark_kv"`
	WritesPlasmaKV    bool              `json:"writes_plasma_kv"`
	AllowedSecrets    []string          `json:"allowed_secrets,omitempty"`
}

type flareRouteResp struct {
	Path     string `json:"path"`
	Method   string `json:"method"`
	Priority int32  `json:"priority"`
}

type flareLimitsResp struct {
	MaxMemoryBytes        int64    `json:"max_memory_bytes,omitempty"`
	MaxFuel               int64    `json:"max_fuel,omitempty"`
	MaxDurationMS         int64    `json:"max_duration_ms,omitempty"`
	MaxFetchRequests      int64    `json:"max_fetch_requests,omitempty"`
	MaxTTLSecs            int64    `json:"max_ttl_secs,omitempty"`
	MaxSparkWritesPer     int32    `json:"max_spark_writes_per,omitempty"`
	MaxSparkReadsPer      int32    `json:"max_spark_reads_per,omitempty"`
	MaxPlasmaWritesPer    int32    `json:"max_plasma_writes_per,omitempty"`
	MaxPlasmaReadsPer     int32    `json:"max_plasma_reads_per,omitempty"`
	MaxKVValueBytes       int32    `json:"max_kv_value_bytes,omitempty"`
	MaxSnowflakePer       int32    `json:"max_snowflake_per,omitempty"`
	MaxConcurrent         int32    `json:"max_concurrent,omitempty"`
	PoolMin               int32    `json:"pool_min,omitempty"`
	PoolMax               int32    `json:"pool_max,omitempty"`
	FetchAllowedHosts     []string `json:"fetch_allowed_hosts,omitempty"`
	FetchMaxResponseBytes int64    `json:"fetch_max_response_bytes,omitempty"`
}

type flareDeployRequest struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Domain            string            `json:"domain"`
	Routes            []flareRouteReq   `json:"routes"`
	Limits            *flareLimitsReq   `json:"limits,omitempty"`
	Env               map[string]string `json:"env,omitempty"`
	Enabled           bool              `json:"enabled"`
	Checksum          string            `json:"checksum"`
	RequiresBody      bool              `json:"requires_body"`
	RequiresRawAuth   bool              `json:"requires_raw_auth"`
	RequiresWebSocket bool              `json:"requires_web_socket"`
	MaxWSConnections  int32             `json:"max_ws_connections,omitempty"`
	WritesAuroraKV    bool              `json:"writes_aurora_kv"`
	WritesSparkKV     bool              `json:"writes_spark_kv"`
	WritesPlasmaKV    bool              `json:"writes_plasma_kv"`
	AllowedSecrets    []string          `json:"allowed_secrets,omitempty"`
}

type flareRouteReq struct {
	Path     string `json:"path"`
	Method   string `json:"method"`
	Priority int32  `json:"priority"`
}

type flareLimitsReq struct {
	MaxMemoryBytes        int64    `json:"max_memory_bytes,omitempty"`
	MaxFuel               int64    `json:"max_fuel,omitempty"`
	MaxDurationMS         int64    `json:"max_duration_ms,omitempty"`
	MaxFetchRequests      int64    `json:"max_fetch_requests,omitempty"`
	MaxTTLSecs            int64    `json:"max_ttl_secs,omitempty"`
	MaxSparkWritesPer     int32    `json:"max_spark_writes_per,omitempty"`
	MaxSparkReadsPer      int32    `json:"max_spark_reads_per,omitempty"`
	MaxPlasmaWritesPer    int32    `json:"max_plasma_writes_per,omitempty"`
	MaxPlasmaReadsPer     int32    `json:"max_plasma_reads_per,omitempty"`
	MaxKVValueBytes       int32    `json:"max_kv_value_bytes,omitempty"`
	MaxSnowflakePer       int32    `json:"max_snowflake_per,omitempty"`
	MaxConcurrent         int32    `json:"max_concurrent,omitempty"`
	PoolMin               int32    `json:"pool_min,omitempty"`
	PoolMax               int32    `json:"pool_max,omitempty"`
	FetchAllowedHosts     []string `json:"fetch_allowed_hosts,omitempty"`
	FetchMaxResponseBytes int64    `json:"fetch_max_response_bytes,omitempty"`
}

func toFlareResponse(f *pb.FlareConfig) flareResponse {
	resp := flareResponse{
		ID:                f.Id,
		Name:              f.Name,
		Domain:            f.Domain,
		Enabled:           f.Enabled,
		DeployedAt:        f.DeployedAt,
		DeployedBy:        f.DeployedBy,
		Checksum:          f.Checksum,
		RequiresBody:      f.RequiresBody,
		RequiresRawAuth:   f.RequiresRawAuth,
		RequiresWebSocket: f.RequiresWebSocket,
		MaxWSConnections:  f.MaxWsConnections,
		WritesAuroraKV:    f.WritesAuroraKv,
		WritesSparkKV:     f.WritesSparkKv,
		WritesPlasmaKV:    f.WritesPlasmaKv,
		AllowedSecrets:    f.AllowedSecrets,
		Env:               f.Env,
	}
	for _, r := range f.Routes {
		resp.Routes = append(resp.Routes, flareRouteResp{
			Path: r.Path, Method: r.Method, Priority: r.Priority,
		})
	}
	if f.Limits != nil {
		resp.Limits = &flareLimitsResp{
			MaxMemoryBytes:        f.Limits.MaxMemoryBytes,
			MaxFuel:               f.Limits.MaxFuel,
			MaxDurationMS:         f.Limits.MaxDurationMs,
			MaxFetchRequests:      f.Limits.MaxFetchRequests,
			MaxTTLSecs:            f.Limits.MaxTtlSecs,
			MaxSparkWritesPer:     f.Limits.MaxSparkWritesPer,
			MaxSparkReadsPer:      f.Limits.MaxSparkReadsPer,
			MaxPlasmaWritesPer:    f.Limits.MaxPlasmaWritesPer,
			MaxPlasmaReadsPer:     f.Limits.MaxPlasmaReadsPer,
			MaxKVValueBytes:       f.Limits.MaxKvValueBytes,
			MaxSnowflakePer:       f.Limits.MaxSnowflakePer,
			MaxConcurrent:         f.Limits.MaxConcurrent,
			PoolMin:               f.Limits.PoolMin,
			PoolMax:               f.Limits.PoolMax,
			FetchAllowedHosts:     f.Limits.FetchAllowedHosts,
			FetchMaxResponseBytes: f.Limits.FetchMaxResponseBytes,
		}
	}
	return resp
}

func (h *Handler) handleListFlares(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	flares := h.store.ListFlares()
	result := make([]flareResponse, 0, len(flares))
	for _, f := range flares {
		if info.IsAdmin() || info.CanAccessDomain(f.Domain) {
			result = append(result, toFlareResponse(f))
		}
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleGetFlare(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	id := r.PathValue("id")
	f, ok := h.store.GetFlare(id)
	if !ok || (!info.IsAdmin() && !info.CanAccessDomain(f.Domain)) {
		writeError(w, http.StatusNotFound, "flare not found")
		return
	}
	writeJSON(w, http.StatusOK, toFlareResponse(f))
}

func (h *Handler) handleDeployFlare(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxWasmSize+MaxAPIBodySize)
	if err := r.ParseMultipartForm(maxWasmSize + MaxAPIBodySize); err != nil {
		writeError(w, http.StatusBadRequest, "invalid multipart form")
		return
	}

	configPart := r.FormValue("config")
	if configPart == "" {
		writeError(w, http.StatusBadRequest, "missing config field")
		return
	}

	var req flareDeployRequest
	if err := json.Unmarshal([]byte(configPart), &req); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid config JSON: %v", err))
		return
	}

	if err := validateFlareRequest(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if _, ok := h.store.GetDomain(req.Domain); !ok {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("domain %q not found", req.Domain))
		return
	}

	wasmFile, _, err := r.FormFile("wasm")
	if err != nil {
		writeError(w, http.StatusBadRequest, "missing wasm file upload")
		return
	}
	defer func() { _ = wasmFile.Close() }()

	wasmBytes, err := io.ReadAll(io.LimitReader(wasmFile, maxWasmSize+1))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read wasm binary")
		return
	}
	if len(wasmBytes) > maxWasmSize {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("wasm binary exceeds %d byte limit", maxWasmSize))
		return
	}

	checksum := sha256.Sum256(wasmBytes)
	checksumHex := hex.EncodeToString(checksum[:])
	if req.Checksum != "" && req.Checksum != checksumHex {
		writeError(w, http.StatusBadRequest, "checksum mismatch")
		return
	}

	info, _ := GetAuthInfoFromRequest(r)

	fc := buildFlareConfig(&req, wasmBytes, checksumHex, info.Username)

	if err := h.propose(pb.EntryType_FLARE_DEPLOY, fc); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("raft propose: %v", err))
		return
	}

	writeJSON(w, http.StatusCreated, toFlareResponse(fc))
}

func (h *Handler) handleUpdateFlare(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	id := r.PathValue("id")
	existing, ok := h.store.GetFlare(id)
	if !ok {
		writeError(w, http.StatusNotFound, "flare not found")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxWasmSize+MaxAPIBodySize)
	if err := r.ParseMultipartForm(maxWasmSize + MaxAPIBodySize); err != nil {
		writeError(w, http.StatusBadRequest, "invalid multipart form")
		return
	}

	configPart := r.FormValue("config")
	if configPart == "" {
		writeError(w, http.StatusBadRequest, "missing config field")
		return
	}

	var req flareDeployRequest
	if err := json.Unmarshal([]byte(configPart), &req); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid config JSON: %v", err))
		return
	}
	req.ID = id

	if err := validateFlareRequest(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if _, ok := h.store.GetDomain(req.Domain); !ok {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("domain %q not found", req.Domain))
		return
	}

	var wasmBytes []byte
	var checksumHex string

	wasmFile, _, err := r.FormFile("wasm")
	if err == nil {
		defer func() { _ = wasmFile.Close() }()
		wasmBytes, err = io.ReadAll(io.LimitReader(wasmFile, maxWasmSize+1))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to read wasm binary")
			return
		}
		if len(wasmBytes) > maxWasmSize {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("wasm binary exceeds %d byte limit", maxWasmSize))
			return
		}
		checksum := sha256.Sum256(wasmBytes)
		checksumHex = hex.EncodeToString(checksum[:])
		if req.Checksum != "" && req.Checksum != checksumHex {
			writeError(w, http.StatusBadRequest, "checksum mismatch")
			return
		}
	} else {
		wasmBytes = existing.WasmBytes
		checksumHex = existing.Checksum
	}

	info, _ := GetAuthInfoFromRequest(r)
	fc := buildFlareConfig(&req, wasmBytes, checksumHex, info.Username)

	if err := h.propose(pb.EntryType_FLARE_DEPLOY, fc); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("raft propose: %v", err))
		return
	}

	writeJSON(w, http.StatusOK, toFlareResponse(fc))
}

func (h *Handler) handleDeleteFlare(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	id := r.PathValue("id")
	if _, ok := h.store.GetFlare(id); !ok {
		writeError(w, http.StatusNotFound, "flare not found")
		return
	}

	fc := &pb.FlareConfig{Id: id}
	if err := h.propose(pb.EntryType_FLARE_DELETE, fc); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("raft propose: %v", err))
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
}

func (h *Handler) handleEnableFlare(w http.ResponseWriter, r *http.Request) {
	h.setFlareEnabled(w, r, true)
}

func (h *Handler) handleDisableFlare(w http.ResponseWriter, r *http.Request) {
	h.setFlareEnabled(w, r, false)
}

func (h *Handler) setFlareEnabled(w http.ResponseWriter, r *http.Request, enabled bool) {
	if !h.requireLeader(w, r) {
		return
	}

	id := r.PathValue("id")
	existing, ok := h.store.GetFlare(id)
	if !ok {
		writeError(w, http.StatusNotFound, "flare not found")
		return
	}

	fc := proto.Clone(existing).(*pb.FlareConfig)
	fc.Enabled = enabled

	info, _ := GetAuthInfoFromRequest(r)
	fc.DeployedBy = info.Username
	fc.DeployedAt = time.Now().Unix()

	if err := h.propose(pb.EntryType_FLARE_DEPLOY, fc); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("raft propose: %v", err))
		return
	}

	writeJSON(w, http.StatusOK, toFlareResponse(fc))
}

func validateFlareRequest(req *flareDeployRequest) error {
	if !flareIDPattern.MatchString(req.ID) {
		return fmt.Errorf("invalid flare ID %q: must match [a-zA-Z0-9:._-]{1,256}", req.ID)
	}
	if req.Name == "" {
		return fmt.Errorf("flare name is required")
	}
	if req.Domain == "" {
		return fmt.Errorf("flare domain is required")
	}
	if len(req.Routes) == 0 {
		return fmt.Errorf("at least one route is required")
	}
	for i, route := range req.Routes {
		if route.Path == "" {
			return fmt.Errorf("route %d: path is required", i)
		}
		if route.Method == "" {
			return fmt.Errorf("route %d: method is required", i)
		}
	}
	if req.Limits != nil {
		if req.Limits.FetchMaxResponseBytes < 0 {
			return fmt.Errorf("limits.fetch_max_response_bytes must be >= 0")
		}
		hosts, err := sanitizeHostList(req.Limits.FetchAllowedHosts)
		if err != nil {
			return fmt.Errorf("limits.fetch_allowed_hosts: %w", err)
		}
		req.Limits.FetchAllowedHosts = hosts
	}
	return nil
}

func buildFlareConfig(req *flareDeployRequest, wasmBytes []byte, checksum, deployedBy string) *pb.FlareConfig {
	fc := &pb.FlareConfig{
		Id:                req.ID,
		Name:              req.Name,
		WasmBytes:         wasmBytes,
		Domain:            req.Domain,
		Env:               req.Env,
		Enabled:           req.Enabled,
		DeployedAt:        time.Now().Unix(),
		DeployedBy:        deployedBy,
		Checksum:          checksum,
		RequiresBody:      req.RequiresBody,
		RequiresRawAuth:   req.RequiresRawAuth,
		RequiresWebSocket: req.RequiresWebSocket,
		MaxWsConnections:  req.MaxWSConnections,
		WritesAuroraKv:    req.WritesAuroraKV,
		WritesSparkKv:     req.WritesSparkKV,
		WritesPlasmaKv:    req.WritesPlasmaKV,
		AllowedSecrets:    req.AllowedSecrets,
	}
	for _, r := range req.Routes {
		fc.Routes = append(fc.Routes, &pb.FlareRoute{
			Path: r.Path, Method: r.Method, Priority: r.Priority,
		})
	}
	if req.Limits != nil {
		fc.Limits = &pb.FlareResourceLimits{
			MaxMemoryBytes:        req.Limits.MaxMemoryBytes,
			MaxFuel:               req.Limits.MaxFuel,
			MaxDurationMs:         req.Limits.MaxDurationMS,
			MaxFetchRequests:      req.Limits.MaxFetchRequests,
			MaxTtlSecs:            req.Limits.MaxTTLSecs,
			MaxSparkWritesPer:     req.Limits.MaxSparkWritesPer,
			MaxSparkReadsPer:      req.Limits.MaxSparkReadsPer,
			MaxPlasmaWritesPer:    req.Limits.MaxPlasmaWritesPer,
			MaxPlasmaReadsPer:     req.Limits.MaxPlasmaReadsPer,
			MaxKvValueBytes:       req.Limits.MaxKVValueBytes,
			MaxSnowflakePer:       req.Limits.MaxSnowflakePer,
			MaxConcurrent:         req.Limits.MaxConcurrent,
			PoolMin:               req.Limits.PoolMin,
			PoolMax:               req.Limits.PoolMax,
			FetchAllowedHosts:     req.Limits.FetchAllowedHosts,
			FetchMaxResponseBytes: req.Limits.FetchMaxResponseBytes,
		}
	}
	return fc
}
