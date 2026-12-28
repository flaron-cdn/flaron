package halo

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/flaron-cdn/flaron/internal/acme"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

// InternalKeysPrefix is the cluster-internal mTLS endpoint prefix used to sync
// sovereignty-scoped Halo realm DEKs among compliant edge nodes.
const InternalKeysPrefix = "/internal/halo/keys/"

const (
	dekSizeBytes         = 32
	dekNonceBytes        = 12
	maxDEKBodyBytes      = 64 * 1024
	webhookSecretV0Plain = byte(0) // clusterSecret-encrypted
	webhookSecretV1DEK   = byte(1) // realm DEK-encrypted
)

var (
	// ErrDEKUnavailable indicates the required realm DEK is not held by this node
	// (for example, because this PoP is excluded by realm sovereignty policy or has
	// not yet synced the key).
	ErrDEKUnavailable = errors.New("halo dek: key unavailable on this node")
	// ErrDEKVersionConflict indicates an attempt to overwrite an existing DEK version
	// with different key material.
	ErrDEKVersionConflict = errors.New("halo dek: key version already exists with different material")
)

var validRealmIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// DEKPeer identifies a cluster peer reachable on the internal mTLS port.
type DEKPeer struct {
	ID           string
	InternalAddr string
}

// DEKSovereigntyStore provides Halo realm lookups and node sovereignty compliance checks.
type DEKSovereigntyStore interface {
	GetHaloRealm(id string) (*pb.HaloRealm, bool)
	ListHaloRealms() []*pb.HaloRealm
	IsNodeIDCompliantForHaloRealm(realm *pb.HaloRealm, nodeID string) (bool, config.EffectiveSovereignty)
}

// DEKManagerConfig configures a sovereignty-scoped Halo DEKManager.
type DEKManagerConfig struct {
	DataDir    string
	NodeID     string
	Store      DEKSovereigntyStore
	PeerClient *http.Client
	PeersFn    func() []DEKPeer
	Logger     *slog.Logger
}

type dekFilePayload struct {
	RealmID  string            `json:"realm_id"`
	Versions map[string]string `json:"versions"`
}

type dekGenerateRequest struct {
	Version uint32 `json:"version"`
}

type dekGenerateResponse struct {
	RealmID    string `json:"realm_id"`
	DEKVersion uint32 `json:"dek_version"`
}

// DEKManager stores, rotates, distributes, and purges per-realm AES-256-GCM data
// encryption keys strictly within each realm's sovereignty-compliant edge PoPs.
type DEKManager struct {
	keysDir    string
	nodeID     string
	store      DEKSovereigntyStore
	peerClient *http.Client
	peersFn    func() []DEKPeer
	logger     *slog.Logger

	mu        sync.RWMutex
	keys      map[string]map[uint32][]byte // realmID -> version -> 32-byte key
	listeners []func(realmID string)
}

// NewDEKManager creates a DEKManager and loads any persisted per-realm key files.
func NewDEKManager(cfg DEKManagerConfig) (*DEKManager, error) {
	if strings.TrimSpace(cfg.DataDir) == "" {
		return nil, errors.New("halo dek: data dir is required")
	}
	keysDir := filepath.Join(cfg.DataDir, "halo-keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		return nil, fmt.Errorf("halo dek: create keys dir: %w", err)
	}
	client := cfg.PeerClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	dm := &DEKManager{
		keysDir:    keysDir,
		nodeID:     strings.TrimSpace(cfg.NodeID),
		store:      cfg.Store,
		peerClient: client,
		peersFn:    cfg.PeersFn,
		logger:     logger,
		keys:       make(map[string]map[uint32][]byte),
	}
	if err := dm.loadAllFromDisk(); err != nil {
		return nil, err
	}
	return dm, nil
}

func isValidDEKRealmID(id string) bool {
	return validRealmIDRe.MatchString(id)
}

func (dm *DEKManager) keyFilePath(realmID string) (string, error) {
	if !isValidDEKRealmID(realmID) {
		return "", fmt.Errorf("halo dek: invalid realm id %q", realmID)
	}
	return filepath.Join(dm.keysDir, realmID+".json"), nil
}

func (dm *DEKManager) loadAllFromDisk() error {
	entries, err := os.ReadDir(dm.keysDir)
	if err != nil {
		return fmt.Errorf("halo dek: read keys dir: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		realmID := strings.TrimSuffix(entry.Name(), ".json")
		if !isValidDEKRealmID(realmID) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dm.keysDir, entry.Name()))
		if err != nil {
			return fmt.Errorf("halo dek: read key file for %s: %w", realmID, err)
		}
		var payload dekFilePayload
		if err := json.Unmarshal(raw, &payload); err != nil {
			return fmt.Errorf("halo dek: parse key file for %s: %w", realmID, err)
		}
		vers, err := decodeDEKVersions(payload.Versions)
		if err != nil {
			return fmt.Errorf("halo dek: invalid key file for %s: %w", realmID, err)
		}
		if len(vers) > 0 {
			dm.keys[realmID] = vers
		}
	}
	return nil
}

func encodeDEKVersions(vers map[uint32][]byte) map[string]string {
	out := make(map[string]string, len(vers))
	for v, k := range vers {
		out[strconv.FormatUint(uint64(v), 10)] = base64.StdEncoding.EncodeToString(k)
	}
	return out
}

func decodeDEKVersions(raw map[string]string) (map[uint32][]byte, error) {
	out := make(map[uint32][]byte, len(raw))
	for vStr, b64 := range raw {
		v64, err := strconv.ParseUint(vStr, 10, 32)
		if err != nil || v64 == 0 {
			return nil, fmt.Errorf("invalid dek version %q", vStr)
		}
		key, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(key) != dekSizeBytes {
			return nil, fmt.Errorf("dek version %d must be 32 bytes", v64)
		}
		out[uint32(v64)] = key
	}
	return out, nil
}

func (dm *DEKManager) persistLocked(realmID string, vers map[uint32][]byte) error {
	path, err := dm.keyFilePath(realmID)
	if err != nil {
		return err
	}
	payload := dekFilePayload{
		RealmID:  realmID,
		Versions: encodeDEKVersions(vers),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("halo dek: marshal key file: %w", err)
	}
	tmp, err := os.CreateTemp(dm.keysDir, ".halo-dek-*.tmp")
	if err != nil {
		return fmt.Errorf("halo dek: create temp key file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("halo dek: chmod temp key file: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("halo dek: write temp key file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("halo dek: sync temp key file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("halo dek: close temp key file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("halo dek: rename key file: %w", err)
	}
	cleanup = false
	return nil
}

// OnKeyChange registers a listener invoked whenever keys for a realm are added,
// rotated, synced, or purged locally.
func (dm *DEKManager) OnKeyChange(fn func(realmID string)) {
	if fn == nil {
		return
	}
	dm.mu.Lock()
	dm.listeners = append(dm.listeners, fn)
	dm.mu.Unlock()
}

func (dm *DEKManager) notifyKeyChange(realmID string) {
	dm.mu.RLock()
	ls := make([]func(string), len(dm.listeners))
	copy(ls, dm.listeners)
	dm.mu.RUnlock()
	for _, fn := range ls {
		fn(realmID)
	}
}

// GetDEK returns a copy of the 32-byte AES-256 key for (realmID, version).
func (dm *DEKManager) GetDEK(realmID string, version uint32) ([]byte, bool) {
	dm.mu.RLock()
	defer dm.mu.RUnlock()
	vers, ok := dm.keys[realmID]
	if !ok {
		return nil, false
	}
	k, ok := vers[version]
	if !ok || len(k) != dekSizeBytes {
		return nil, false
	}
	cp := make([]byte, len(k))
	copy(cp, k)
	return cp, true
}

// ActiveDEK returns the highest available key version and a copy of its 32-byte key.
func (dm *DEKManager) ActiveDEK(realmID string) (uint32, []byte, bool) {
	dm.mu.RLock()
	defer dm.mu.RUnlock()
	vers, ok := dm.keys[realmID]
	if !ok || len(vers) == 0 {
		return 0, nil, false
	}
	var bestVer uint32
	var bestKey []byte
	for v, k := range vers {
		if len(k) == dekSizeBytes && v > bestVer {
			bestVer = v
			bestKey = k
		}
	}
	if bestVer == 0 {
		return 0, nil, false
	}
	cp := make([]byte, len(bestKey))
	copy(cp, bestKey)
	return bestVer, cp, true
}

func (dm *DEKManager) isNodeCompliant(realm *pb.HaloRealm, nodeID string) bool {
	if dm.store == nil {
		return true
	}
	ok, _ := dm.store.IsNodeIDCompliantForHaloRealm(realm, nodeID)
	return ok
}

func (dm *DEKManager) peers() []DEKPeer {
	if dm.peersFn == nil {
		return nil
	}
	return dm.peersFn()
}

func normalizePeerBaseURL(addr string) string {
	addr = strings.TrimRight(strings.TrimSpace(addr), "/")
	if addr == "" {
		return ""
	}
	if strings.HasPrefix(addr, "https://") || strings.HasPrefix(addr, "http://") {
		return addr
	}
	return "https://" + addr
}

func (dm *DEKManager) generateLocalVersion(realmID string, version uint32) (map[uint32][]byte, error) {
	if !isValidDEKRealmID(realmID) {
		return nil, fmt.Errorf("halo dek: invalid realm id %q", realmID)
	}
	if version == 0 {
		return nil, errors.New("halo dek: version must be >= 1")
	}
	newKey := make([]byte, dekSizeBytes)
	if _, err := rand.Read(newKey); err != nil {
		return nil, fmt.Errorf("halo dek: generate random key: %w", err)
	}

	dm.mu.Lock()
	vers := dm.keys[realmID]
	if vers == nil {
		vers = make(map[uint32][]byte)
	}
	if existing, exists := vers[version]; exists && len(existing) > 0 {
		dm.mu.Unlock()
		return nil, ErrDEKVersionConflict
	}
	merged := make(map[uint32][]byte, len(vers)+1)
	for v, k := range vers {
		cp := make([]byte, len(k))
		copy(cp, k)
		merged[v] = cp
	}
	merged[version] = newKey
	if err := dm.persistLocked(realmID, merged); err != nil {
		dm.mu.Unlock()
		return nil, err
	}
	dm.keys[realmID] = merged
	snapshot := cloneDEKMap(merged)
	dm.mu.Unlock()

	dm.notifyKeyChange(realmID)
	return snapshot, nil
}

func cloneDEKMap(src map[uint32][]byte) map[uint32][]byte {
	out := make(map[uint32][]byte, len(src))
	for v, k := range src {
		cp := make([]byte, len(k))
		copy(cp, k)
		out[v] = cp
	}
	return out
}

func (dm *DEKManager) snapshotVersions(realmID string) map[uint32][]byte {
	dm.mu.RLock()
	defer dm.mu.RUnlock()
	src := dm.keys[realmID]
	if len(src) == 0 {
		return nil
	}
	return cloneDEKMap(src)
}

func (dm *DEKManager) mergeAndPersist(realmID string, incoming map[uint32][]byte) error {
	if !isValidDEKRealmID(realmID) {
		return fmt.Errorf("halo dek: invalid realm id %q", realmID)
	}
	if len(incoming) == 0 {
		return errors.New("halo dek: empty key set")
	}
	dm.mu.Lock()
	merged := make(map[uint32][]byte, len(dm.keys[realmID])+len(incoming))
	for v, k := range dm.keys[realmID] {
		cp := make([]byte, len(k))
		copy(cp, k)
		merged[v] = cp
	}
	for v, k := range incoming {
		if v == 0 || len(k) != dekSizeBytes {
			dm.mu.Unlock()
			return fmt.Errorf("halo dek: invalid key material for version %d", v)
		}
		if existing, exists := dm.keys[realmID][v]; exists {
			if subtle.ConstantTimeCompare(existing, k) == 1 {
				continue
			}
			dm.mu.Unlock()
			return ErrDEKVersionConflict
		}
		cp := make([]byte, len(k))
		copy(cp, k)
		merged[v] = cp
	}
	if err := dm.persistLocked(realmID, merged); err != nil {
		dm.mu.Unlock()
		return err
	}
	dm.keys[realmID] = merged
	dm.mu.Unlock()

	dm.notifyKeyChange(realmID)
	return nil
}

// GenerateAndDistribute generates version for realm and distributes it only to
// compliant peers while purging excluded peers. If the local node is excluded,
// it delegates key generation to a compliant peer without receiving raw key bytes.
func (dm *DEKManager) GenerateAndDistribute(ctx context.Context, realm *pb.HaloRealm, version uint32) error {
	if realm == nil || !isValidDEKRealmID(realm.Id) {
		return errors.New("halo dek: valid realm is required")
	}
	if version == 0 {
		return errors.New("halo dek: version must be >= 1")
	}

	if dm.isNodeCompliant(realm, dm.nodeID) {
		vers, err := dm.generateLocalVersion(realm.Id, version)
		if err != nil {
			return err
		}
		if err := dm.pushVersionsToCompliant(ctx, realm, vers); err != nil && dm.logger != nil {
			dm.logger.Warn("halo dek distribution incomplete", "realm_id", realm.Id, "version", version, "error", err)
		}
		dm.PurgeFromExcludedPeers(ctx, realm)
		return nil
	}

	// Local node is excluded: delegate to the first reachable compliant peer.
	reqBody, err := json.Marshal(dekGenerateRequest{Version: version})
	if err != nil {
		return err
	}
	var lastErr error
	for _, peer := range dm.peers() {
		if peer.ID == dm.nodeID || !dm.isNodeCompliant(realm, peer.ID) {
			continue
		}
		base := normalizePeerBaseURL(peer.InternalAddr)
		if base == "" {
			continue
		}
		url := base + InternalKeysPrefix + realm.Id + "/generate"
		const maxGenAttempts = 5
		for attempt := 0; attempt < maxGenAttempts; attempt++ {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(reqBody))
			if err != nil {
				lastErr = err
				break
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := dm.peerClient.Do(req)
			if err != nil {
				lastErr = err
				break
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			lastErr = fmt.Errorf("halo dek: peer %s returned status %d", peer.ID, resp.StatusCode)
			if resp.StatusCode != http.StatusNotFound || attempt == maxGenAttempts-1 {
				break
			}
			timer := time.NewTimer(50 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	if lastErr != nil {
		return fmt.Errorf("halo dek: delegated generation failed: %w", lastErr)
	}
	return errors.New("halo dek: no compliant peer available to generate key")
}

// DistributeToCompliantPeers pushes all locally held key versions for realm to
// all other compliant peers.
func (dm *DEKManager) DistributeToCompliantPeers(ctx context.Context, realm *pb.HaloRealm) error {
	if realm == nil || !isValidDEKRealmID(realm.Id) {
		return errors.New("halo dek: valid realm is required")
	}
	vers := dm.snapshotVersions(realm.Id)
	if len(vers) == 0 {
		return nil
	}
	return dm.pushVersionsToCompliant(ctx, realm, vers)
}

func (dm *DEKManager) pushVersionsToCompliant(ctx context.Context, realm *pb.HaloRealm, vers map[uint32][]byte) error {
	body, err := json.Marshal(dekFilePayload{
		RealmID:  realm.Id,
		Versions: encodeDEKVersions(vers),
	})
	if err != nil {
		return err
	}
	var firstErr error
	for _, peer := range dm.peers() {
		if peer.ID == dm.nodeID || !dm.isNodeCompliant(realm, peer.ID) {
			continue
		}
		base := normalizePeerBaseURL(peer.InternalAddr)
		if base == "" {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, base+InternalKeysPrefix+realm.Id, bytes.NewReader(body))
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := dm.peerClient.Do(req)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			dm.logger.Warn("halo dek push failed", "realm_id", realm.Id, "peer_id", peer.ID, "error", err)
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK && firstErr == nil {
			firstErr = fmt.Errorf("halo dek: peer %s rejected push with status %d", peer.ID, resp.StatusCode)
		}
	}
	return firstErr
}

// PurgeFromExcludedPeers instructs every non-compliant peer to purge realm's DEKs.
func (dm *DEKManager) PurgeFromExcludedPeers(ctx context.Context, realm *pb.HaloRealm) {
	if realm == nil || !isValidDEKRealmID(realm.Id) {
		return
	}
	for _, peer := range dm.peers() {
		if peer.ID == dm.nodeID || dm.isNodeCompliant(realm, peer.ID) {
			continue
		}
		dm.sendDelete(ctx, peer, realm.Id)
	}
}

func (dm *DEKManager) sendDelete(ctx context.Context, peer DEKPeer, realmID string) {
	base := normalizePeerBaseURL(peer.InternalAddr)
	if base == "" {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, base+InternalKeysPrefix+realmID, nil)
	if err != nil {
		return
	}
	resp, err := dm.peerClient.Do(req)
	if err != nil {
		dm.logger.Warn("halo dek purge failed", "realm_id", realmID, "peer_id", peer.ID, "error", err)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
}

// PurgeRealm zeroes all key bytes for realmID in RAM, overwrites the persisted
// key file with zeros before removing it, and triggers OnKeyChange listeners.
func (dm *DEKManager) PurgeRealm(realmID string) {
	dm.mu.Lock()
	vers, hadMem := dm.keys[realmID]
	if hadMem {
		for _, k := range vers {
			clear(k)
		}
		delete(dm.keys, realmID)
	}
	path, err := dm.keyFilePath(realmID)
	dm.mu.Unlock()

	hadDisk := false
	if err == nil {
		if info, statErr := os.Stat(path); statErr == nil && !info.IsDir() {
			hadDisk = true
			if size := info.Size(); size > 0 && size <= maxDEKBodyBytes*2 {
				zeros := make([]byte, size)
				if f, openErr := os.OpenFile(path, os.O_WRONLY, 0o600); openErr == nil {
					_, _ = f.Write(zeros)
					_ = f.Sync()
					_ = f.Close()
				}
			}
			_ = os.Remove(path)
		}
	}

	if hadMem || hadDisk {
		dm.notifyKeyChange(realmID)
	}
}

// DeleteRealmEverywhere purges realmID locally and asks every peer to purge it too.
func (dm *DEKManager) DeleteRealmEverywhere(ctx context.Context, realmID string) {
	dm.PurgeRealm(realmID)
	if !isValidDEKRealmID(realmID) {
		return
	}
	for _, peer := range dm.peers() {
		if peer.ID == dm.nodeID {
			continue
		}
		dm.sendDelete(ctx, peer, realmID)
	}
}

// Reconcile enforces sovereignty residency for every encrypted realm: excluded
// nodes purge local keys, while compliant nodes pull missing active versions
// from compliant peers.
func (dm *DEKManager) Reconcile(ctx context.Context) {
	if dm.store == nil {
		return
	}
	realms := dm.store.ListHaloRealms()
	activeEncrypted := make(map[string]struct{}, len(realms))
	for _, realm := range realms {
		if realm == nil || !realm.EncryptUsersAtRest || !isValidDEKRealmID(realm.Id) {
			continue
		}
		activeEncrypted[realm.Id] = struct{}{}
		if !dm.isNodeCompliant(realm, dm.nodeID) {
			dm.PurgeRealm(realm.Id)
			continue
		}
		if realm.DekVersion > 0 {
			if _, ok := dm.GetDEK(realm.Id, realm.DekVersion); ok {
				continue
			}
		} else if _, _, ok := dm.ActiveDEK(realm.Id); ok {
			continue
		}
		dm.pullFromCompliantPeers(ctx, realm)
	}

	// Purge orphan local DEKs for deleted or unencrypted realms (both RAM and disk).
	orphans := make(map[string]struct{})
	dm.mu.RLock()
	for id := range dm.keys {
		if _, ok := activeEncrypted[id]; !ok {
			orphans[id] = struct{}{}
		}
	}
	dm.mu.RUnlock()
	if entries, err := os.ReadDir(dm.keysDir); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			id := strings.TrimSuffix(entry.Name(), ".json")
			if isValidDEKRealmID(id) {
				if _, ok := activeEncrypted[id]; !ok {
					orphans[id] = struct{}{}
				}
			}
		}
	}
	for id := range orphans {
		dm.PurgeRealm(id)
	}
}

func (dm *DEKManager) pullFromCompliantPeers(ctx context.Context, realm *pb.HaloRealm) {
	for _, peer := range dm.peers() {
		if peer.ID == dm.nodeID || !dm.isNodeCompliant(realm, peer.ID) {
			continue
		}
		base := normalizePeerBaseURL(peer.InternalAddr)
		if base == "" {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+InternalKeysPrefix+realm.Id, nil)
		if err != nil {
			continue
		}
		resp, err := dm.peerClient.Do(req)
		if err != nil {
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxDEKBodyBytes))
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		var payload dekFilePayload
		if err := json.Unmarshal(body, &payload); err != nil {
			continue
		}
		vers, err := decodeDEKVersions(payload.Versions)
		if err != nil || len(vers) == 0 {
			continue
		}
		if err := dm.mergeAndPersist(realm.Id, vers); err == nil {
			return
		}
	}
}

// ServeInternalKey handles cluster-internal mTLS requests under /internal/halo/keys/.
func (dm *DEKManager) ServeInternalKey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	rel := strings.TrimPrefix(r.URL.Path, InternalKeysPrefix)
	if rel == "" {
		writeDEKJSON(w, http.StatusBadRequest, map[string]string{"error": "realm id required"})
		return
	}

	var realmID string
	isGenerate := false
	if strings.HasSuffix(rel, "/generate") {
		realmID = strings.TrimSuffix(rel, "/generate")
		isGenerate = true
	} else {
		realmID = rel
	}
	if strings.Contains(realmID, "/") || !isValidDEKRealmID(realmID) {
		writeDEKJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid realm id"})
		return
	}

	if isGenerate {
		if r.Method != http.MethodPost {
			writeDEKJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		realm, ok := dm.lookupRealm(realmID)
		if !ok {
			writeDEKJSON(w, http.StatusNotFound, map[string]string{"error": "realm not found"})
			return
		}
		if !dm.isNodeCompliant(realm, dm.nodeID) {
			writeDEKJSON(w, http.StatusForbidden, map[string]string{"error": "node excluded by realm sovereignty policy"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxDEKBodyBytes)
		var req dekGenerateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Version == 0 {
			writeDEKJSON(w, http.StatusBadRequest, map[string]string{"error": "valid version >= 1 required"})
			return
		}
		vers, err := dm.generateLocalVersion(realmID, req.Version)
		if err != nil {
			if errors.Is(err, ErrDEKVersionConflict) {
				writeDEKJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
				return
			}
			writeDEKJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to generate realm dek"})
			return
		}
		if err := dm.pushVersionsToCompliant(r.Context(), realm, vers); err != nil && dm.logger != nil {
			dm.logger.Warn("halo dek distribution incomplete", "realm_id", realmID, "version", req.Version, "error", err)
		}
		dm.PurgeFromExcludedPeers(r.Context(), realm)
		writeDEKJSON(w, http.StatusOK, dekGenerateResponse{RealmID: realmID, DEKVersion: req.Version})
		return
	}

	switch r.Method {
	case http.MethodGet:
		realm, ok := dm.lookupRealm(realmID)
		if !ok {
			writeDEKJSON(w, http.StatusNotFound, map[string]string{"error": "realm not found"})
			return
		}
		if !dm.isNodeCompliant(realm, dm.nodeID) {
			writeDEKJSON(w, http.StatusForbidden, map[string]string{"error": "node excluded by realm sovereignty policy"})
			return
		}
		peerID := strings.TrimSpace(acme.PeerIDFromRequest(r))
		if peerID == "" || !dm.isNodeCompliant(realm, peerID) {
			writeDEKJSON(w, http.StatusForbidden, map[string]string{"error": "peer excluded by realm sovereignty policy"})
			return
		}
		vers := dm.snapshotVersions(realmID)
		if len(vers) == 0 {
			writeDEKJSON(w, http.StatusNotFound, map[string]string{"error": "realm dek not found"})
			return
		}
		writeDEKJSON(w, http.StatusOK, dekFilePayload{
			RealmID:  realmID,
			Versions: encodeDEKVersions(vers),
		})

	case http.MethodPut:
		realm, ok := dm.lookupRealm(realmID)
		if !ok {
			writeDEKJSON(w, http.StatusNotFound, map[string]string{"error": "realm not found"})
			return
		}
		if !dm.isNodeCompliant(realm, dm.nodeID) {
			writeDEKJSON(w, http.StatusForbidden, map[string]string{"error": "node excluded by realm sovereignty policy"})
			return
		}
		peerID := strings.TrimSpace(acme.PeerIDFromRequest(r))
		if peerID == "" || !dm.isNodeCompliant(realm, peerID) {
			writeDEKJSON(w, http.StatusForbidden, map[string]string{"error": "peer excluded by realm sovereignty policy"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxDEKBodyBytes)
		var payload dekFilePayload
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			writeDEKJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
			return
		}
		vers, err := decodeDEKVersions(payload.Versions)
		if err != nil || len(vers) == 0 {
			writeDEKJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid dek versions"})
			return
		}
		if err := dm.mergeAndPersist(realmID, vers); err != nil {
			if errors.Is(err, ErrDEKVersionConflict) {
				writeDEKJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
				return
			}
			writeDEKJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to store realm dek"})
			return
		}
		writeDEKJSON(w, http.StatusOK, map[string]any{"ok": true})

	case http.MethodDelete:
		dm.PurgeRealm(realmID)
		writeDEKJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		writeDEKJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (dm *DEKManager) lookupRealm(realmID string) (*pb.HaloRealm, bool) {
	if dm.store == nil {
		return nil, false
	}
	return dm.store.GetHaloRealm(realmID)
}

func writeDEKJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// --- Envelope Encryption Helpers (AES-256-GCM) ---

func sealAESGCM(key, plaintext, aad []byte) ([]byte, error) {
	if len(key) != dekSizeBytes {
		return nil, errors.New("halo dek: key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("halo dek: init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("halo dek: init gcm cipher: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("halo dek: generate nonce: %w", err)
	}
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

func openAESGCM(key, sealed, aad []byte) ([]byte, error) {
	if len(key) != dekSizeBytes {
		return nil, errors.New("halo dek: key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("halo dek: init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("halo dek: init gcm cipher: %w", err)
	}
	if len(sealed) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errors.New("halo dek: ciphertext too short")
	}
	nonce, ct := sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, errors.New("halo dek: authentication failed")
	}
	return plain, nil
}

func userEnvelopeAAD(realmID, userID string, version uint32) []byte {
	return []byte("flaron-halo-user-v1:" + realmID + ":" + userID + ":v" + strconv.FormatUint(uint64(version), 10))
}

func tokenEnvelopeAAD(realmID, tokenHash string, version uint32) []byte {
	return []byte("flaron-halo-token-v1:" + realmID + ":" + tokenHash + ":v" + strconv.FormatUint(uint64(version), 10))
}

func webhookSecretAAD(realmID string) []byte {
	return []byte("flaron-halo-webhook-secret-v1:" + realmID)
}

// SealUserRecord encrypts sensitive PII and credential fields of user into an
// envelope record containing only cleartext operational metadata plus EncryptedPayload.
func SealUserRecord(user *pb.HaloUserRecord, dek []byte, dekVersion uint32) (*pb.HaloUserRecord, error) {
	if user == nil || user.RealmId == "" || user.Id == "" {
		return nil, errors.New("halo dek: user realm_id and id required")
	}
	if dekVersion == 0 {
		return nil, errors.New("halo dek: dek version must be >= 1")
	}
	inner := proto.Clone(user).(*pb.HaloUserRecord)
	inner.EncryptedPayload = nil
	inner.DekVersion = 0
	plain, err := proto.Marshal(inner)
	if err != nil {
		return nil, fmt.Errorf("halo dek: marshal user record: %w", err)
	}
	ct, err := sealAESGCM(dek, plain, userEnvelopeAAD(user.RealmId, user.Id, dekVersion))
	if err != nil {
		return nil, err
	}
	return &pb.HaloUserRecord{
		Id:               user.Id,
		RealmId:          user.RealmId,
		Disabled:         user.Disabled,
		SessionEpoch:     user.SessionEpoch,
		CreatedAtUnix:    user.CreatedAtUnix,
		UpdatedAtUnix:    user.UpdatedAtUnix,
		LastLoginAtUnix:  user.LastLoginAtUnix,
		EncryptedPayload: ct,
		DekVersion:       dekVersion,
	}, nil
}

// OpenUserRecord decrypts a sealed HaloUserRecord using getDEK, overlaying
// authoritative cleartext envelope fields onto the decrypted record.
func OpenUserRecord(sealed *pb.HaloUserRecord, getDEK func(realmID string, version uint32) ([]byte, bool)) (*pb.HaloUserRecord, error) {
	if sealed == nil {
		return nil, nil
	}
	if len(sealed.EncryptedPayload) == 0 {
		return proto.Clone(sealed).(*pb.HaloUserRecord), nil
	}
	if getDEK == nil {
		return nil, ErrDEKUnavailable
	}
	dek, ok := getDEK(sealed.RealmId, sealed.DekVersion)
	if !ok {
		return nil, ErrDEKUnavailable
	}
	plain, err := openAESGCM(dek, sealed.EncryptedPayload, userEnvelopeAAD(sealed.RealmId, sealed.Id, sealed.DekVersion))
	if err != nil {
		return nil, err
	}
	var out pb.HaloUserRecord
	if err := proto.Unmarshal(plain, &out); err != nil {
		return nil, fmt.Errorf("halo dek: unmarshal user record: %w", err)
	}
	// Cleartext envelope fields are authoritative (e.g. session_epoch bumped on excluded leader).
	out.Id = sealed.Id
	out.RealmId = sealed.RealmId
	out.Disabled = sealed.Disabled
	out.SessionEpoch = sealed.SessionEpoch
	out.CreatedAtUnix = sealed.CreatedAtUnix
	out.UpdatedAtUnix = sealed.UpdatedAtUnix
	out.LastLoginAtUnix = sealed.LastLoginAtUnix
	out.EncryptedPayload = nil
	out.DekVersion = sealed.DekVersion
	return &out, nil
}

// SealTokenRecord encrypts sensitive token fields (email, roles, groups) while
// leaving routing and expiry metadata readable in cleartext.
func SealTokenRecord(tok *pb.HaloTokenRecord, dek []byte, dekVersion uint32) (*pb.HaloTokenRecord, error) {
	if tok == nil || tok.RealmId == "" || tok.TokenHash == "" {
		return nil, errors.New("halo dek: token realm_id and token_hash required")
	}
	if dekVersion == 0 {
		return nil, errors.New("halo dek: dek version must be >= 1")
	}
	inner := &pb.HaloTokenRecord{
		Email:        tok.Email,
		Roles:        append([]string(nil), tok.Roles...),
		Groups:       append([]string(nil), tok.Groups...),
		Username:     tok.Username,
		DisplayName:  tok.DisplayName,
		RealmRole:    tok.RealmRole,
		CreatedBy:    tok.CreatedBy,
		LockUsername: tok.LockUsername,
		MetadataJson: tok.MetadataJson,
	}
	plain, err := proto.Marshal(inner)
	if err != nil {
		return nil, fmt.Errorf("halo dek: marshal token record: %w", err)
	}
	ct, err := sealAESGCM(dek, plain, tokenEnvelopeAAD(tok.RealmId, tok.TokenHash, dekVersion))
	if err != nil {
		return nil, err
	}
	env := proto.Clone(tok).(*pb.HaloTokenRecord)
	env.Email = ""
	env.Roles = nil
	env.Groups = nil
	env.Username = ""
	env.DisplayName = ""
	env.RealmRole = ""
	env.CreatedBy = ""
	env.LockUsername = false
	env.MetadataJson = ""
	env.EncryptedPayload = ct
	env.DekVersion = dekVersion
	return env, nil
}

// OpenTokenRecord decrypts a sealed HaloTokenRecord using getDEK.
func OpenTokenRecord(sealed *pb.HaloTokenRecord, getDEK func(realmID string, version uint32) ([]byte, bool)) (*pb.HaloTokenRecord, error) {
	if sealed == nil {
		return nil, nil
	}
	if len(sealed.EncryptedPayload) == 0 {
		return proto.Clone(sealed).(*pb.HaloTokenRecord), nil
	}
	if getDEK == nil {
		return nil, ErrDEKUnavailable
	}
	dek, ok := getDEK(sealed.RealmId, sealed.DekVersion)
	if !ok {
		return nil, ErrDEKUnavailable
	}
	plain, err := openAESGCM(dek, sealed.EncryptedPayload, tokenEnvelopeAAD(sealed.RealmId, sealed.TokenHash, sealed.DekVersion))
	if err != nil {
		return nil, err
	}
	var inner pb.HaloTokenRecord
	if err := proto.Unmarshal(plain, &inner); err != nil {
		return nil, fmt.Errorf("halo dek: unmarshal token record: %w", err)
	}
	out := proto.Clone(sealed).(*pb.HaloTokenRecord)
	out.Email = inner.Email
	out.Roles = inner.Roles
	out.Groups = inner.Groups
	out.Username = inner.Username
	out.DisplayName = inner.DisplayName
	out.RealmRole = inner.RealmRole
	out.CreatedBy = inner.CreatedBy
	out.LockUsername = inner.LockUsername
	out.MetadataJson = inner.MetadataJson
	out.EncryptedPayload = nil
	out.DekVersion = sealed.DekVersion
	return out, nil
}

// EncryptWebhookSecret seals a webhook HMAC signing secret with the realm DEK
// when realm.EncryptUsersAtRest is enabled, or SHA-256(clusterSecret) otherwise.
func EncryptWebhookSecret(plaintext string, realm *pb.HaloRealm, dekMgr *DEKManager, clusterSecret []byte) ([]byte, error) {
	if realm == nil || realm.Id == "" {
		return nil, errors.New("halo dek: realm is required")
	}
	aad := webhookSecretAAD(realm.Id)
	if realm.EncryptUsersAtRest {
		if dekMgr == nil {
			return nil, ErrDEKUnavailable
		}
		var (
			ver uint32
			dek []byte
			ok  bool
		)
		if realm.DekVersion > 0 {
			ver = realm.DekVersion
			dek, ok = dekMgr.GetDEK(realm.Id, ver)
		} else {
			ver, dek, ok = dekMgr.ActiveDEK(realm.Id)
		}
		if !ok {
			return nil, ErrDEKUnavailable
		}
		ct, err := sealAESGCM(dek, []byte(plaintext), aad)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 1+4+len(ct))
		out[0] = webhookSecretV1DEK
		binary.BigEndian.PutUint32(out[1:5], ver)
		copy(out[5:], ct)
		return out, nil
	}

	sum := sha256.Sum256(clusterSecret)
	ct, err := sealAESGCM(sum[:], []byte(plaintext), aad)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 1+len(ct))
	out[0] = webhookSecretV0Plain
	copy(out[1:], ct)
	return out, nil
}

// DecryptWebhookSecret opens a webhook HMAC signing secret sealed by EncryptWebhookSecret.
func DecryptWebhookSecret(ciphertext []byte, realm *pb.HaloRealm, dekMgr *DEKManager, clusterSecret []byte) (string, error) {
	if realm == nil || realm.Id == "" {
		return "", errors.New("halo dek: realm is required")
	}
	if len(ciphertext) < 1+dekNonceBytes {
		return "", errors.New("halo dek: webhook secret ciphertext too short")
	}
	aad := webhookSecretAAD(realm.Id)
	switch ciphertext[0] {
	case webhookSecretV1DEK:
		if len(ciphertext) < 1+4+dekNonceBytes {
			return "", errors.New("halo dek: webhook secret ciphertext truncated")
		}
		if dekMgr == nil {
			return "", ErrDEKUnavailable
		}
		ver := binary.BigEndian.Uint32(ciphertext[1:5])
		dek, ok := dekMgr.GetDEK(realm.Id, ver)
		if !ok {
			return "", ErrDEKUnavailable
		}
		plain, err := openAESGCM(dek, ciphertext[5:], aad)
		if err != nil {
			return "", err
		}
		return string(plain), nil
	case webhookSecretV0Plain:
		sum := sha256.Sum256(clusterSecret)
		plain, err := openAESGCM(sum[:], ciphertext[1:], aad)
		if err != nil {
			return "", err
		}
		return string(plain), nil
	default:
		return "", fmt.Errorf("halo dek: unknown webhook secret envelope version %d", ciphertext[0])
	}
}
