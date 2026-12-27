package halo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

// InternalMutatePath is the cluster-internal mTLS endpoint served on the Raft leader
// to apply Halo AAA mutations forwarded from follower edge nodes.
const InternalMutatePath = "/internal/halo/mutate"

const maxMutateBodyBytes = 1 << 20 // 1 MiB

var (
	// ErrMutatorNotFound indicates the target user/credential was not found.
	ErrMutatorNotFound = errors.New("halo mutator: target not found")
	// ErrMutatorConflict indicates a replay or monotonicity violation (e.g. TOTP step or passkey sign_count).
	ErrMutatorConflict = errors.New("halo mutator: replay or monotonic counter conflict")
	// ErrMutatorNotLeader indicates the receiving node is not currently the Raft leader.
	ErrMutatorNotLeader = errors.New("halo mutator: node is not raft leader")
)

// MutateOp enumerates the supported Halo AAA mutation operations.
type MutateOp string

const (
	MutateOpApplyRealm             MutateOp = "apply_realm"
	MutateOpUpsertUser             MutateOp = "upsert_user"
	MutateOpDeleteUser             MutateOp = "delete_user"
	MutateOpUpsertToken            MutateOp = "upsert_token"
	MutateOpDeleteToken            MutateOp = "delete_token"
	MutateOpConsumeToken           MutateOp = "consume_token"
	MutateOpBumpSessionEpoch       MutateOp = "bump_session_epoch"
	MutateOpUpdatePasskeySignCount MutateOp = "update_passkey_sign_count"
	MutateOpUpdateTOTPUsedStep     MutateOp = "update_totp_used_step"
	MutateOpUpdateLastLogin        MutateOp = "update_last_login"
	MutateOpConsumeOIDCCode        MutateOp = "consume_oidc_code"
	MutateOpRevokeOIDCToken        MutateOp = "revoke_oidc_token"
	MutateOpCheckOIDCRevoked       MutateOp = "check_oidc_revoked"
	MutateOpUpsertWebhook          MutateOp = "upsert_webhook"
)

const maxOIDCEphemeralEntries = 100000

// MutateRequest is the JSON wire payload for POST /internal/halo/mutate.
type MutateRequest struct {
	Op            MutateOp `json:"op"`
	RealmID       string   `json:"realm_id,omitempty"`
	UserID        string   `json:"user_id,omitempty"`
	TokenHash     string   `json:"token_hash,omitempty"`
	Purpose       string   `json:"purpose,omitempty"`
	CredID        string   `json:"cred_id,omitempty"`
	SignCount     uint32   `json:"sign_count,omitempty"`
	Step          int64    `json:"step,omitempty"`
	TimestampUnix int64    `json:"timestamp_unix,omitempty"`
	Payload       []byte   `json:"payload,omitempty"` // marshaled proto for realm/user/token upserts
}

// MutateResponse is the JSON wire response for POST /internal/halo/mutate.
type MutateResponse struct {
	OK           bool   `json:"ok"`
	Revoked      bool   `json:"revoked,omitempty"`
	SessionEpoch uint64 `json:"session_epoch,omitempty"`
	Payload      []byte `json:"payload,omitempty"`
	Error        string `json:"error,omitempty"`
	Code         string `json:"code,omitempty"` // "not_found" | "conflict" | "not_leader" | "bad_request"
}

// Mutator applies Halo AAA state transitions via Raft (locally on the leader or
// forwarded over cluster mTLS from follower edge nodes).
type Mutator interface {
	ApplyRealm(ctx context.Context, realm *pb.HaloRealm) error
	UpsertUser(ctx context.Context, user *pb.HaloUserRecord) error
	DeleteUser(ctx context.Context, realmID, userID string) error
	UpsertToken(ctx context.Context, token *pb.HaloTokenRecord) error
	DeleteToken(ctx context.Context, realmID, tokenHash string) error
	ConsumeToken(ctx context.Context, realmID, purpose, tokenHash string, nowUnix int64) (*pb.HaloTokenRecord, error)
	BumpSessionEpoch(ctx context.Context, realmID, userID string) (uint64, error)
	UpdatePasskeySignCount(ctx context.Context, realmID, userID, credID string, signCount uint32, lastUsedUnix int64) error
	UpdateTOTPUsedStep(ctx context.Context, realmID, userID string, step int64) error
	UpdateLastLogin(ctx context.Context, realmID, userID string, lastLoginUnix int64) error
	ConsumeOIDCCode(ctx context.Context, realmID, jti string, expiresAtUnix int64) error
	RevokeOIDCToken(ctx context.Context, realmID, jti string, expiresAtUnix int64) error
	IsOIDCTokenRevoked(ctx context.Context, realmID, jti string) (bool, error)
	UpsertWebhook(ctx context.Context, wh *pb.HaloWebhook) error
}

// Proposer submits a Raft log entry on the local leader node.
type Proposer interface {
	Propose(entryType pb.EntryType, msg proto.Message) error
}

// RawUserStore provides raw (potentially encrypted) Raft-backed Halo record lookups
// so an excluded leader can preserve EncryptedPayload during cleartext metadata updates.
type RawUserStore interface {
	GetHaloUserRecord(realmID, userID string) (*pb.HaloUserRecord, bool)
	GetHaloToken(realmID, tokenHash string) (*pb.HaloTokenRecord, bool)
}

// LocalMutator applies Halo mutations directly through the local Raft leader proposer,
// serializing read-modify-write user transitions so concurrent logins never clobber
// sibling fields (passkeys, TOTP step, session_epoch, last_login).
type LocalMutator struct {
	store    *Store
	proposer Proposer
	isLeader func() bool
	mu       sync.Mutex
	dekMgr   *DEKManager
	rawStore RawUserStore

	oidcMu           sync.Mutex
	consumedCodes    map[string]int64
	consumedRefresh  map[string]int64
	revokedTokens    map[string]int64
	oidcLastSweepSec int64
}

// NewLocalMutator creates a LocalMutator backed by store and a Raft proposer.
// If isLeader is nil, the node is assumed to be leader (useful for tests).
func NewLocalMutator(store *Store, proposer Proposer, isLeader func() bool) *LocalMutator {
	return &LocalMutator{
		store:           store,
		proposer:        proposer,
		isLeader:        isLeader,
		consumedCodes:   make(map[string]int64),
		consumedRefresh: make(map[string]int64),
		revokedTokens:   make(map[string]int64),
	}
}

// SetDEKManager attaches the sovereignty-scoped DEK manager used to seal user and
// token records for realms with EncryptUsersAtRest enabled.
func (m *LocalMutator) SetDEKManager(dm *DEKManager) {
	m.mu.Lock()
	m.dekMgr = dm
	m.mu.Unlock()
}

// SetRawStore attaches the Raft-backed raw config store so an excluded leader can
// update cleartext envelope fields (session_epoch, last_login_at_unix) without DEKs.
func (m *LocalMutator) SetRawStore(rs RawUserStore) {
	m.mu.Lock()
	m.rawStore = rs
	m.mu.Unlock()
}

func (m *LocalMutator) realmEncryptsAtRest(realmID string) (*pb.HaloRealm, bool) {
	var realm *pb.HaloRealm
	if m.store != nil {
		realm, _ = m.store.GetRealm(realmID)
	}
	if realm == nil && m.dekMgr != nil {
		realm, _ = m.dekMgr.lookupRealm(realmID)
	}
	if realm != nil && realm.EncryptUsersAtRest {
		return realm, true
	}
	return realm, false
}

func sealUserForRealm(user *pb.HaloUserRecord, realm *pb.HaloRealm, dm *DEKManager) (*pb.HaloUserRecord, error) {
	if realm == nil || !realm.EncryptUsersAtRest || len(user.EncryptedPayload) > 0 {
		return proto.Clone(user).(*pb.HaloUserRecord), nil
	}
	if dm == nil {
		return nil, ErrDEKUnavailable
	}
	var (
		ver uint32
		dek []byte
		ok  bool
	)
	if realm.DekVersion > 0 {
		ver = realm.DekVersion
		dek, ok = dm.GetDEK(realm.Id, ver)
	} else {
		ver, dek, ok = dm.ActiveDEK(realm.Id)
	}
	if !ok {
		return nil, ErrDEKUnavailable
	}
	return SealUserRecord(user, dek, ver)
}

func sealTokenForRealm(tok *pb.HaloTokenRecord, realm *pb.HaloRealm, dm *DEKManager) (*pb.HaloTokenRecord, error) {
	if realm == nil || !realm.EncryptUsersAtRest || len(tok.EncryptedPayload) > 0 {
		return proto.Clone(tok).(*pb.HaloTokenRecord), nil
	}
	if dm == nil {
		return nil, ErrDEKUnavailable
	}
	var (
		ver uint32
		dek []byte
		ok  bool
	)
	if realm.DekVersion > 0 {
		ver = realm.DekVersion
		dek, ok = dm.GetDEK(realm.Id, ver)
	} else {
		ver, dek, ok = dm.ActiveDEK(realm.Id)
	}
	if !ok {
		return nil, ErrDEKUnavailable
	}
	return SealTokenRecord(tok, dek, ver)
}

func (m *LocalMutator) checkLeader() error {
	if m.isLeader != nil && !m.isLeader() {
		return ErrMutatorNotLeader
	}
	if m.proposer == nil {
		return fmt.Errorf("halo mutator: proposer not initialized")
	}
	return nil
}

func (m *LocalMutator) ApplyRealm(_ context.Context, realm *pb.HaloRealm) error {
	if realm == nil || realm.Id == "" {
		return fmt.Errorf("halo mutator: realm id required")
	}
	if err := m.checkLeader(); err != nil {
		return err
	}
	cp := proto.Clone(realm).(*pb.HaloRealm)
	if err := m.proposer.Propose(pb.EntryType_HALO_REALM_UPSERT, cp); err != nil {
		return err
	}
	if m.store != nil {
		m.store.SyncRealm(cp)
	}
	return nil
}

func (m *LocalMutator) UpsertUser(_ context.Context, user *pb.HaloUserRecord) error {
	if user == nil || user.RealmId == "" || user.Id == "" {
		return fmt.Errorf("halo mutator: user realm_id and id required")
	}
	if err := m.checkLeader(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	realm, encrypt := m.realmEncryptsAtRest(user.RealmId)
	alreadySealed := len(user.EncryptedPayload) > 0
	if m.store != nil && !alreadySealed {
		// Enforce per-realm case-insensitive username/email uniqueness under lock.
		if uname := strings.ToLower(strings.TrimSpace(user.Username)); uname != "" {
			if other, ok := m.store.GetUserByUsername(user.RealmId, uname); ok && other.Id != user.Id {
				return fmt.Errorf("%w: username already in use", ErrMutatorConflict)
			}
		}
		if email := strings.ToLower(strings.TrimSpace(user.Email)); email != "" {
			if other, ok := m.store.GetUserByEmail(user.RealmId, email); ok && other.Id != user.Id {
				return fmt.Errorf("%w: email already in use", ErrMutatorConflict)
			}
		}
		// Enforce monotonic security counters so stale snapshots cannot roll them backward.
		if existing, ok := m.store.GetUserByID(user.RealmId, user.Id); ok && existing != nil {
			if user.SessionEpoch < existing.SessionEpoch {
				return fmt.Errorf("%w: session_epoch rollback (%d < %d)", ErrMutatorConflict, user.SessionEpoch, existing.SessionEpoch)
			}
			if existing.Totp != nil && user.Totp != nil &&
				bytes.Equal(existing.Totp.Secret, user.Totp.Secret) &&
				user.Totp.LastUsedStep < existing.Totp.LastUsedStep {
				return fmt.Errorf("%w: totp last_used_step rollback (%d < %d)", ErrMutatorConflict, user.Totp.LastUsedStep, existing.Totp.LastUsedStep)
			}
			if len(existing.Passkeys) > 0 && len(user.Passkeys) > 0 {
				existingSignCounts := make(map[string]uint32, len(existing.Passkeys))
				for _, pk := range existing.Passkeys {
					if pk != nil && pk.Id != "" {
						existingSignCounts[pk.Id] = pk.SignCount
					}
				}
				for _, pk := range user.Passkeys {
					if pk == nil || pk.Id == "" {
						continue
					}
					if prev, exists := existingSignCounts[pk.Id]; exists && pk.SignCount < prev {
						return fmt.Errorf("%w: passkey %s sign_count rollback (%d < %d)", ErrMutatorConflict, pk.Id, pk.SignCount, prev)
					}
				}
			}
		}
	} else if alreadySealed {
		var existing *pb.HaloUserRecord
		if m.store != nil {
			existing, _ = m.store.GetUserByID(user.RealmId, user.Id)
		}
		if existing == nil && m.rawStore != nil {
			existing, _ = m.rawStore.GetHaloUserRecord(user.RealmId, user.Id)
		}
		if existing != nil && user.SessionEpoch < existing.SessionEpoch {
			return fmt.Errorf("%w: session_epoch rollback (%d < %d)", ErrMutatorConflict, user.SessionEpoch, existing.SessionEpoch)
		}
	}
	var toStore *pb.HaloUserRecord
	if encrypt && !alreadySealed {
		var err error
		toStore, err = sealUserForRealm(user, realm, m.dekMgr)
		if err != nil {
			return err
		}
	} else {
		toStore = proto.Clone(user).(*pb.HaloUserRecord)
	}
	if err := m.proposer.Propose(pb.EntryType_HALO_USER_UPSERT, toStore); err != nil {
		return err
	}
	if m.store != nil {
		m.store.SyncUser(toStore)
	}
	return nil
}

func (m *LocalMutator) DeleteUser(_ context.Context, realmID, userID string) error {
	if realmID == "" || userID == "" {
		return fmt.Errorf("halo mutator: realm_id and user_id required")
	}
	if err := m.checkLeader(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.proposer.Propose(pb.EntryType_HALO_USER_DELETE, &pb.HaloUserRecord{
		RealmId: realmID,
		Id:      userID,
	}); err != nil {
		return err
	}
	if m.store != nil {
		m.store.DeleteUser(realmID, userID)
	}
	return nil
}

func (m *LocalMutator) UpsertToken(_ context.Context, token *pb.HaloTokenRecord) error {
	if token == nil || token.RealmId == "" || token.TokenHash == "" {
		return fmt.Errorf("halo mutator: token realm_id and token_hash required")
	}
	if err := m.checkLeader(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	realm, encrypt := m.realmEncryptsAtRest(token.RealmId)
	var (
		toStore *pb.HaloTokenRecord
		err     error
	)
	if encrypt && len(token.EncryptedPayload) == 0 {
		toStore, err = sealTokenForRealm(token, realm, m.dekMgr)
		if err != nil {
			return err
		}
	} else {
		toStore = proto.Clone(token).(*pb.HaloTokenRecord)
	}
	if err := m.proposer.Propose(pb.EntryType_HALO_TOKEN_UPSERT, toStore); err != nil {
		return err
	}
	if m.store != nil {
		m.store.SyncToken(toStore)
	}
	return nil
}

func (m *LocalMutator) DeleteToken(_ context.Context, realmID, tokenHash string) error {
	if realmID == "" || tokenHash == "" {
		return fmt.Errorf("halo mutator: token realm_id and token_hash required")
	}
	if err := m.checkLeader(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.proposer.Propose(pb.EntryType_HALO_TOKEN_DELETE, &pb.HaloTokenRecord{
		RealmId:   realmID,
		TokenHash: tokenHash,
	}); err != nil {
		return err
	}
	if m.store != nil {
		m.store.DeleteToken(realmID, tokenHash)
	}
	return nil
}

func (m *LocalMutator) UpsertWebhook(_ context.Context, wh *pb.HaloWebhook) error {
	if wh == nil || wh.RealmId == "" || wh.Id == "" {
		return fmt.Errorf("halo mutator: webhook realm_id and id required")
	}
	if err := m.checkLeader(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := proto.Clone(wh).(*pb.HaloWebhook)
	if err := m.proposer.Propose(pb.EntryType_HALO_WEBHOOK_UPSERT, cp); err != nil {
		return err
	}
	if m.store != nil {
		m.store.SyncWebhook(cp)
	}
	return nil
}

type rawTokenConsumer interface {
	consumeTokenRaw(ctx context.Context, realmID, purpose, tokenHash string, nowUnix int64) (*pb.HaloTokenRecord, error)
}

func (m *LocalMutator) consumeTokenRaw(_ context.Context, realmID, purpose, tokenHash string, nowUnix int64) (*pb.HaloTokenRecord, error) {
	if realmID == "" || tokenHash == "" {
		return nil, fmt.Errorf("halo mutator: token realm_id and token_hash required")
	}
	if err := m.checkLeader(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	// Prefer rawStore so encrypted realms validate cleartext Purpose/ExpiresAtUnix
	// and always return the sealed envelope over /internal/halo/mutate without DEKs.
	var (
		tok *pb.HaloTokenRecord
		ok  bool
	)
	if m.rawStore != nil {
		tok, ok = m.rawStore.GetHaloToken(realmID, tokenHash)
	}
	if (!ok || tok == nil) && m.store != nil {
		tok, ok = m.store.GetToken(realmID, tokenHash)
	}
	if !ok || tok == nil {
		return nil, ErrMutatorNotFound
	}
	if purpose != "" && tok.Purpose != purpose {
		return nil, fmt.Errorf("%w: token purpose mismatch", ErrMutatorConflict)
	}
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	if tok.ExpiresAtUnix > 0 && nowUnix > tok.ExpiresAtUnix {
		return nil, fmt.Errorf("%w: token expired", ErrMutatorConflict)
	}
	cp := proto.Clone(tok).(*pb.HaloTokenRecord)
	if err := m.proposer.Propose(pb.EntryType_HALO_TOKEN_DELETE, &pb.HaloTokenRecord{
		RealmId:   realmID,
		TokenHash: tokenHash,
	}); err != nil {
		return nil, err
	}
	if m.store != nil {
		m.store.DeleteToken(realmID, tokenHash)
	}
	return cp, nil
}

func (m *LocalMutator) ConsumeToken(ctx context.Context, realmID, purpose, tokenHash string, nowUnix int64) (*pb.HaloTokenRecord, error) {
	rawTok, err := m.consumeTokenRaw(ctx, realmID, purpose, tokenHash, nowUnix)
	if err != nil {
		return nil, err
	}
	if len(rawTok.EncryptedPayload) > 0 {
		var getDEK func(string, uint32) ([]byte, bool)
		if m.dekMgr != nil {
			getDEK = m.dekMgr.GetDEK
		} else if m.store != nil {
			getDEK = m.store.getDEKFunc()
		}
		return OpenTokenRecord(rawTok, getDEK)
	}
	return rawTok, nil
}

func (m *LocalMutator) BumpSessionEpoch(_ context.Context, realmID, userID string) (uint64, error) {
	if realmID == "" || userID == "" {
		return 0, fmt.Errorf("halo mutator: realm_id and user_id required")
	}
	if err := m.checkLeader(); err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	var existing *pb.HaloUserRecord
	var ok bool
	if m.store != nil {
		existing, ok = m.store.GetUserByID(realmID, userID)
	}
	fromRaw := false
	if !ok && m.rawStore != nil {
		existing, ok = m.rawStore.GetHaloUserRecord(realmID, userID)
		fromRaw = ok
	}
	if !ok || existing == nil {
		return 0, ErrMutatorNotFound
	}
	cp := proto.Clone(existing).(*pb.HaloUserRecord)
	cp.SessionEpoch++
	cp.UpdatedAtUnix = time.Now().Unix()

	toStore := cp
	if !fromRaw {
		if realm, encrypt := m.realmEncryptsAtRest(realmID); encrypt {
			var err error
			toStore, err = sealUserForRealm(cp, realm, m.dekMgr)
			if err != nil {
				return 0, err
			}
		}
	}
	if err := m.proposer.Propose(pb.EntryType_HALO_USER_UPSERT, toStore); err != nil {
		return 0, err
	}
	if m.store != nil {
		m.store.SyncUser(toStore)
	}
	return cp.SessionEpoch, nil
}

func (m *LocalMutator) UpdatePasskeySignCount(_ context.Context, realmID, userID, credID string, signCount uint32, lastUsedUnix int64) error {
	if realmID == "" || userID == "" || credID == "" {
		return fmt.Errorf("halo mutator: realm_id, user_id, and cred_id required")
	}
	if err := m.checkLeader(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	var existing *pb.HaloUserRecord
	var ok bool
	if m.store != nil {
		existing, ok = m.store.GetUserByID(realmID, userID)
	}
	if !ok {
		if m.rawStore != nil {
			if raw, rawOK := m.rawStore.GetHaloUserRecord(realmID, userID); rawOK && raw != nil && len(raw.EncryptedPayload) > 0 {
				return ErrDEKUnavailable
			}
		}
		return ErrMutatorNotFound
	}
	cp := proto.Clone(existing).(*pb.HaloUserRecord)
	var target *pb.HaloPasskeyCredential
	for _, pk := range cp.Passkeys {
		if pk != nil && pk.Id == credID {
			target = pk
			break
		}
	}
	if target == nil {
		return ErrMutatorNotFound
	}
	// WebAuthn spec §7.2: if either stored or reported signCount is non-zero,
	// signCount must strictly increase; otherwise authenticator may be cloned.
	if (target.SignCount > 0 || signCount > 0) && signCount <= target.SignCount {
		return fmt.Errorf("%w: passkey sign_count %d <= stored %d", ErrMutatorConflict, signCount, target.SignCount)
	}
	target.SignCount = signCount
	if lastUsedUnix <= 0 {
		lastUsedUnix = time.Now().Unix()
	}
	target.LastUsedAtUnix = lastUsedUnix
	cp.UpdatedAtUnix = lastUsedUnix
	toStore := cp
	if realm, encrypt := m.realmEncryptsAtRest(realmID); encrypt {
		var err error
		toStore, err = sealUserForRealm(cp, realm, m.dekMgr)
		if err != nil {
			return err
		}
	}
	if err := m.proposer.Propose(pb.EntryType_HALO_USER_UPSERT, toStore); err != nil {
		return err
	}
	if m.store != nil {
		m.store.SyncUser(toStore)
	}
	return nil
}

func (m *LocalMutator) UpdateTOTPUsedStep(_ context.Context, realmID, userID string, step int64) error {
	if realmID == "" || userID == "" || step <= 0 {
		return fmt.Errorf("halo mutator: realm_id, user_id, and positive step required")
	}
	if err := m.checkLeader(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	var existing *pb.HaloUserRecord
	var ok bool
	if m.store != nil {
		existing, ok = m.store.GetUserByID(realmID, userID)
	}
	if !ok {
		if m.rawStore != nil {
			if raw, rawOK := m.rawStore.GetHaloUserRecord(realmID, userID); rawOK && raw != nil && len(raw.EncryptedPayload) > 0 {
				return ErrDEKUnavailable
			}
		}
		return ErrMutatorNotFound
	}
	if existing.Totp == nil {
		return ErrMutatorNotFound
	}
	if step <= existing.Totp.LastUsedStep {
		return fmt.Errorf("%w: totp step %d already consumed", ErrMutatorConflict, step)
	}
	cp := proto.Clone(existing).(*pb.HaloUserRecord)
	cp.Totp.LastUsedStep = step
	cp.UpdatedAtUnix = time.Now().Unix()
	toStore := cp
	if realm, encrypt := m.realmEncryptsAtRest(realmID); encrypt {
		var err error
		toStore, err = sealUserForRealm(cp, realm, m.dekMgr)
		if err != nil {
			return err
		}
	}
	if err := m.proposer.Propose(pb.EntryType_HALO_USER_UPSERT, toStore); err != nil {
		return err
	}
	if m.store != nil {
		m.store.SyncUser(toStore)
	}
	return nil
}

func (m *LocalMutator) UpdateLastLogin(_ context.Context, realmID, userID string, lastLoginUnix int64) error {
	if realmID == "" || userID == "" {
		return fmt.Errorf("halo mutator: realm_id and user_id required")
	}
	if err := m.checkLeader(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	var existing *pb.HaloUserRecord
	var ok bool
	if m.store != nil {
		existing, ok = m.store.GetUserByID(realmID, userID)
	}
	fromRaw := false
	if !ok && m.rawStore != nil {
		existing, ok = m.rawStore.GetHaloUserRecord(realmID, userID)
		fromRaw = ok
	}
	if !ok || existing == nil {
		return ErrMutatorNotFound
	}
	if lastLoginUnix <= 0 {
		lastLoginUnix = time.Now().Unix()
	}
	cp := proto.Clone(existing).(*pb.HaloUserRecord)
	cp.LastLoginAtUnix = lastLoginUnix
	toStore := cp
	if !fromRaw {
		if realm, encrypt := m.realmEncryptsAtRest(realmID); encrypt {
			var err error
			toStore, err = sealUserForRealm(cp, realm, m.dekMgr)
			if err != nil {
				return err
			}
		}
	}
	if err := m.proposer.Propose(pb.EntryType_HALO_USER_UPSERT, toStore); err != nil {
		return err
	}
	if m.store != nil {
		m.store.SyncUser(toStore)
	}
	return nil
}

func sweepOIDCTTLMap(entries map[string]int64, nowUnix int64) {
	for k, exp := range entries {
		if exp > 0 && exp <= nowUnix {
			delete(entries, k)
		}
	}
}

func insertOIDCTTLMap(entries map[string]int64, key string, expiresAtUnix, nowUnix int64) {
	if len(entries) >= maxOIDCEphemeralEntries {
		sweepOIDCTTLMap(entries, nowUnix)
		if len(entries) >= maxOIDCEphemeralEntries {
			// Deterministically evict the earliest-expiring quarter so freshly
			// revoked or long-lived refresh JTIs are preserved.
			type expEntry struct {
				key string
				exp int64
			}
			all := make([]expEntry, 0, len(entries))
			for k, exp := range entries {
				all = append(all, expEntry{key: k, exp: exp})
			}
			sort.Slice(all, func(i, j int) bool {
				if all[i].exp != all[j].exp {
					return all[i].exp < all[j].exp
				}
				return all[i].key < all[j].key
			})
			evict := maxOIDCEphemeralEntries / 4
			if evict > len(all) {
				evict = len(all)
			}
			for i := 0; i < evict; i++ {
				delete(entries, all[i].key)
			}
		}
	}
	entries[key] = expiresAtUnix
}

func (m *LocalMutator) ConsumeOIDCCode(_ context.Context, realmID, jti string, expiresAtUnix int64) error {
	if realmID == "" || jti == "" {
		return fmt.Errorf("halo mutator: realm_id and jti required")
	}
	if m.isLeader != nil && !m.isLeader() {
		return ErrMutatorNotLeader
	}
	nowUnix := time.Now().Unix()
	key := realmID + "|" + jti

	m.oidcMu.Lock()
	defer m.oidcMu.Unlock()
	if nowUnix-m.oidcLastSweepSec >= 60 {
		sweepOIDCTTLMap(m.consumedCodes, nowUnix)
		sweepOIDCTTLMap(m.consumedRefresh, nowUnix)
		sweepOIDCTTLMap(m.revokedTokens, nowUnix)
		m.oidcLastSweepSec = nowUnix
	}
	target := m.consumedCodes
	if strings.HasPrefix(jti, "rt:") {
		target = m.consumedRefresh
	}
	if exp, exists := target[key]; exists && (exp == 0 || exp > nowUnix) {
		return fmt.Errorf("%w: oidc authorization code already consumed", ErrMutatorConflict)
	}
	if expiresAtUnix <= nowUnix {
		expiresAtUnix = nowUnix + 120
	}
	insertOIDCTTLMap(target, key, expiresAtUnix, nowUnix)
	return nil
}

func (m *LocalMutator) RevokeOIDCToken(_ context.Context, realmID, jti string, expiresAtUnix int64) error {
	if realmID == "" || jti == "" {
		return fmt.Errorf("halo mutator: realm_id and jti required")
	}
	if m.isLeader != nil && !m.isLeader() {
		return ErrMutatorNotLeader
	}
	nowUnix := time.Now().Unix()
	key := realmID + "|" + jti

	m.oidcMu.Lock()
	defer m.oidcMu.Unlock()
	if nowUnix-m.oidcLastSweepSec >= 60 {
		sweepOIDCTTLMap(m.consumedCodes, nowUnix)
		sweepOIDCTTLMap(m.consumedRefresh, nowUnix)
		sweepOIDCTTLMap(m.revokedTokens, nowUnix)
		m.oidcLastSweepSec = nowUnix
	}
	if expiresAtUnix <= nowUnix {
		// Already expired; nothing to keep in memory.
		return nil
	}
	insertOIDCTTLMap(m.revokedTokens, key, expiresAtUnix, nowUnix)
	return nil
}

func (m *LocalMutator) IsOIDCTokenRevoked(_ context.Context, realmID, jti string) (bool, error) {
	if realmID == "" || jti == "" {
		return false, fmt.Errorf("halo mutator: realm_id and jti required")
	}
	if m.isLeader != nil && !m.isLeader() {
		return false, ErrMutatorNotLeader
	}
	nowUnix := time.Now().Unix()
	key := realmID + "|" + jti

	m.oidcMu.Lock()
	defer m.oidcMu.Unlock()
	exp, exists := m.revokedTokens[key]
	if !exists {
		return false, nil
	}
	if exp > 0 && exp <= nowUnix {
		delete(m.revokedTokens, key)
		return false, nil
	}
	return true, nil
}

// RemoteMutator forwards Halo AAA mutations over cluster mTLS to the Raft leader's
// /internal/halo/mutate endpoint.
type RemoteMutator struct {
	client      *http.Client
	leaderURLFn func() (string, error)
	mu          sync.RWMutex
	dekMgr      *DEKManager
	localStore  *Store
}

// NewRemoteMutator creates a RemoteMutator. leaderURLFn should return the leader's
// internal base URL (e.g. "https://10.0.0.1:4648").
func NewRemoteMutator(client *http.Client, leaderURLFn func() (string, error)) *RemoteMutator {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &RemoteMutator{
		client:      client,
		leaderURLFn: leaderURLFn,
	}
}

// SetDEKManager attaches the local DEK manager so encrypted-realm writes are
// sealed on this compliant node before crossing /internal/halo/mutate.
func (r *RemoteMutator) SetDEKManager(dm *DEKManager) {
	r.mu.Lock()
	r.dekMgr = dm
	r.mu.Unlock()
}

// SetLocalStore attaches the local decrypted Store for client-side fallback when
// an excluded leader returns dek_unavailable on passkey/TOTP updates.
func (r *RemoteMutator) SetLocalStore(s *Store) {
	r.mu.Lock()
	r.localStore = s
	r.mu.Unlock()
}

func (r *RemoteMutator) getDEKAndStore() (*DEKManager, *Store) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.dekMgr, r.localStore
}

func (r *RemoteMutator) send(ctx context.Context, reqBody MutateRequest) (MutateResponse, error) {
	if r.leaderURLFn == nil {
		return MutateResponse{}, fmt.Errorf("halo remote mutator: leader URL resolver not configured")
	}
	baseURL, err := r.leaderURLFn()
	if err != nil {
		return MutateResponse{}, fmt.Errorf("resolve raft leader url: %w", err)
	}
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return MutateResponse{}, fmt.Errorf("marshal mutate request: %w", err)
	}
	endpoint := strings.TrimRight(baseURL, "/") + InternalMutatePath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return MutateResponse{}, fmt.Errorf("create mutate request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := r.client.Do(req)
	if err != nil {
		return MutateResponse{}, fmt.Errorf("send mutate request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return MutateResponse{}, fmt.Errorf("read mutate response: %w", err)
	}
	var mresp MutateResponse
	if err := json.Unmarshal(body, &mresp); err != nil {
		return MutateResponse{}, fmt.Errorf("decode mutate response (status %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode == http.StatusOK && mresp.OK {
		return mresp, nil
	}
	switch mresp.Code {
	case "not_found":
		return mresp, fmt.Errorf("%w: %s", ErrMutatorNotFound, mresp.Error)
	case "conflict":
		return mresp, fmt.Errorf("%w: %s", ErrMutatorConflict, mresp.Error)
	case "not_leader":
		return mresp, fmt.Errorf("%w: %s", ErrMutatorNotLeader, mresp.Error)
	case "dek_unavailable":
		return mresp, fmt.Errorf("%w: %s", ErrDEKUnavailable, mresp.Error)
	default:
		msg := mresp.Error
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		return mresp, fmt.Errorf("halo mutate %s failed (%d): %s", reqBody.Op, resp.StatusCode, msg)
	}
}

func (r *RemoteMutator) ApplyRealm(ctx context.Context, realm *pb.HaloRealm) error {
	if realm == nil || realm.Id == "" {
		return fmt.Errorf("halo mutator: realm id required")
	}
	b, err := proto.Marshal(realm)
	if err != nil {
		return err
	}
	_, err = r.send(ctx, MutateRequest{Op: MutateOpApplyRealm, RealmID: realm.Id, Payload: b})
	return err
}

func (r *RemoteMutator) UpsertUser(ctx context.Context, user *pb.HaloUserRecord) error {
	if user == nil || user.RealmId == "" || user.Id == "" {
		return fmt.Errorf("halo mutator: user realm_id and id required")
	}
	payloadUser := user
	dm, st := r.getDEKAndStore()
	if len(user.EncryptedPayload) == 0 && (dm != nil || st != nil) {
		var realm *pb.HaloRealm
		if st != nil {
			realm, _ = st.GetRealm(user.RealmId)
		}
		if realm == nil && dm != nil {
			realm, _ = dm.lookupRealm(user.RealmId)
		}
		if realm != nil && realm.EncryptUsersAtRest {
			sealed, err := sealUserForRealm(user, realm, dm)
			if err != nil {
				return err
			}
			payloadUser = sealed
		}
	}
	b, err := proto.Marshal(payloadUser)
	if err != nil {
		return err
	}
	_, err = r.send(ctx, MutateRequest{Op: MutateOpUpsertUser, RealmID: user.RealmId, UserID: user.Id, Payload: b})
	return err
}

func (r *RemoteMutator) DeleteUser(ctx context.Context, realmID, userID string) error {
	_, err := r.send(ctx, MutateRequest{Op: MutateOpDeleteUser, RealmID: realmID, UserID: userID})
	return err
}

func (r *RemoteMutator) UpsertToken(ctx context.Context, token *pb.HaloTokenRecord) error {
	if token == nil || token.RealmId == "" || token.TokenHash == "" {
		return fmt.Errorf("halo mutator: token realm_id and token_hash required")
	}
	payloadTok := token
	dm, st := r.getDEKAndStore()
	if len(token.EncryptedPayload) == 0 && (dm != nil || st != nil) {
		var realm *pb.HaloRealm
		if st != nil {
			realm, _ = st.GetRealm(token.RealmId)
		}
		if realm == nil && dm != nil {
			realm, _ = dm.lookupRealm(token.RealmId)
		}
		if realm != nil && realm.EncryptUsersAtRest {
			sealed, err := sealTokenForRealm(token, realm, dm)
			if err != nil {
				return err
			}
			payloadTok = sealed
		}
	}
	b, err := proto.Marshal(payloadTok)
	if err != nil {
		return err
	}
	_, err = r.send(ctx, MutateRequest{Op: MutateOpUpsertToken, RealmID: token.RealmId, TokenHash: token.TokenHash, Payload: b})
	return err
}

func (r *RemoteMutator) DeleteToken(ctx context.Context, realmID, tokenHash string) error {
	_, err := r.send(ctx, MutateRequest{Op: MutateOpDeleteToken, RealmID: realmID, TokenHash: tokenHash})
	return err
}

func (r *RemoteMutator) ConsumeToken(ctx context.Context, realmID, purpose, tokenHash string, nowUnix int64) (*pb.HaloTokenRecord, error) {
	resp, err := r.send(ctx, MutateRequest{
		Op:            MutateOpConsumeToken,
		RealmID:       realmID,
		Purpose:       purpose,
		TokenHash:     tokenHash,
		TimestampUnix: nowUnix,
	})
	if err != nil {
		return nil, err
	}
	var tok pb.HaloTokenRecord
	if err := proto.Unmarshal(resp.Payload, &tok); err != nil {
		return nil, fmt.Errorf("decode consumed token: %w", err)
	}
	if len(tok.EncryptedPayload) > 0 {
		dm, st := r.getDEKAndStore()
		var getDEK func(string, uint32) ([]byte, bool)
		if dm != nil {
			getDEK = dm.GetDEK
		} else if st != nil {
			getDEK = st.getDEKFunc()
		}
		return OpenTokenRecord(&tok, getDEK)
	}
	return &tok, nil
}

func (r *RemoteMutator) UpsertWebhook(ctx context.Context, wh *pb.HaloWebhook) error {
	if wh == nil || wh.RealmId == "" || wh.Id == "" {
		return fmt.Errorf("halo mutator: webhook realm_id and id required")
	}
	b, err := proto.Marshal(wh)
	if err != nil {
		return err
	}
	_, err = r.send(ctx, MutateRequest{Op: MutateOpUpsertWebhook, RealmID: wh.RealmId, TokenHash: wh.Id, Payload: b})
	return err
}

func (r *RemoteMutator) BumpSessionEpoch(ctx context.Context, realmID, userID string) (uint64, error) {
	resp, err := r.send(ctx, MutateRequest{Op: MutateOpBumpSessionEpoch, RealmID: realmID, UserID: userID})
	return resp.SessionEpoch, err
}

func (r *RemoteMutator) UpdatePasskeySignCount(ctx context.Context, realmID, userID, credID string, signCount uint32, lastUsedUnix int64) error {
	_, err := r.send(ctx, MutateRequest{
		Op:            MutateOpUpdatePasskeySignCount,
		RealmID:       realmID,
		UserID:        userID,
		CredID:        credID,
		SignCount:     signCount,
		TimestampUnix: lastUsedUnix,
	})
	if !errors.Is(err, ErrDEKUnavailable) {
		return err
	}
	// Leader is excluded by sovereignty policy; apply monotonically from local decrypted store and seal.
	_, st := r.getDEKAndStore()
	if st == nil {
		return err
	}
	existing, ok := st.GetUserByID(realmID, userID)
	if !ok || existing == nil {
		return ErrMutatorNotFound
	}
	cp := proto.Clone(existing).(*pb.HaloUserRecord)
	var target *pb.HaloPasskeyCredential
	for _, pk := range cp.Passkeys {
		if pk != nil && pk.Id == credID {
			target = pk
			break
		}
	}
	if target == nil {
		return ErrMutatorNotFound
	}
	if (target.SignCount > 0 || signCount > 0) && signCount <= target.SignCount {
		return fmt.Errorf("%w: passkey sign_count %d <= stored %d", ErrMutatorConflict, signCount, target.SignCount)
	}
	target.SignCount = signCount
	if lastUsedUnix <= 0 {
		lastUsedUnix = time.Now().Unix()
	}
	target.LastUsedAtUnix = lastUsedUnix
	cp.UpdatedAtUnix = lastUsedUnix
	if err := r.UpsertUser(ctx, cp); err != nil {
		return err
	}
	st.SyncUser(cp)
	return nil
}

func (r *RemoteMutator) UpdateTOTPUsedStep(ctx context.Context, realmID, userID string, step int64) error {
	_, err := r.send(ctx, MutateRequest{
		Op:      MutateOpUpdateTOTPUsedStep,
		RealmID: realmID,
		UserID:  userID,
		Step:    step,
	})
	if !errors.Is(err, ErrDEKUnavailable) {
		return err
	}
	_, st := r.getDEKAndStore()
	if st == nil {
		return err
	}
	existing, ok := st.GetUserByID(realmID, userID)
	if !ok || existing == nil || existing.Totp == nil {
		return ErrMutatorNotFound
	}
	if step <= existing.Totp.LastUsedStep {
		return fmt.Errorf("%w: totp step %d already consumed", ErrMutatorConflict, step)
	}
	cp := proto.Clone(existing).(*pb.HaloUserRecord)
	cp.Totp.LastUsedStep = step
	cp.UpdatedAtUnix = time.Now().Unix()
	if err := r.UpsertUser(ctx, cp); err != nil {
		return err
	}
	st.SyncUser(cp)
	return nil
}

func (r *RemoteMutator) UpdateLastLogin(ctx context.Context, realmID, userID string, lastLoginUnix int64) error {
	_, err := r.send(ctx, MutateRequest{
		Op:            MutateOpUpdateLastLogin,
		RealmID:       realmID,
		UserID:        userID,
		TimestampUnix: lastLoginUnix,
	})
	return err
}

func (r *RemoteMutator) ConsumeOIDCCode(ctx context.Context, realmID, jti string, expiresAtUnix int64) error {
	_, err := r.send(ctx, MutateRequest{
		Op:            MutateOpConsumeOIDCCode,
		RealmID:       realmID,
		TokenHash:     jti,
		TimestampUnix: expiresAtUnix,
	})
	return err
}

func (r *RemoteMutator) RevokeOIDCToken(ctx context.Context, realmID, jti string, expiresAtUnix int64) error {
	_, err := r.send(ctx, MutateRequest{
		Op:            MutateOpRevokeOIDCToken,
		RealmID:       realmID,
		TokenHash:     jti,
		TimestampUnix: expiresAtUnix,
	})
	return err
}

func (r *RemoteMutator) IsOIDCTokenRevoked(ctx context.Context, realmID, jti string) (bool, error) {
	resp, err := r.send(ctx, MutateRequest{
		Op:        MutateOpCheckOIDCRevoked,
		RealmID:   realmID,
		TokenHash: jti,
	})
	return resp.Revoked, err
}

// RoutingMutator dispatches mutations locally when this node is Raft leader and
// transparently forwards to RemoteMutator when this node is a follower.
type RoutingMutator struct {
	isLeader func() bool
	local    Mutator
	remote   Mutator
}

func NewRoutingMutator(isLeader func() bool, local, remote Mutator) *RoutingMutator {
	return &RoutingMutator{isLeader: isLeader, local: local, remote: remote}
}

func (rm *RoutingMutator) pick() Mutator {
	if rm.isLeader != nil && rm.isLeader() {
		return rm.local
	}
	if rm.remote != nil {
		return rm.remote
	}
	return rm.local
}

func (rm *RoutingMutator) ApplyRealm(ctx context.Context, realm *pb.HaloRealm) error {
	return rm.pick().ApplyRealm(ctx, realm)
}
func (rm *RoutingMutator) UpsertUser(ctx context.Context, user *pb.HaloUserRecord) error {
	return rm.pick().UpsertUser(ctx, user)
}
func (rm *RoutingMutator) DeleteUser(ctx context.Context, realmID, userID string) error {
	return rm.pick().DeleteUser(ctx, realmID, userID)
}
func (rm *RoutingMutator) UpsertToken(ctx context.Context, token *pb.HaloTokenRecord) error {
	return rm.pick().UpsertToken(ctx, token)
}
func (rm *RoutingMutator) DeleteToken(ctx context.Context, realmID, tokenHash string) error {
	return rm.pick().DeleteToken(ctx, realmID, tokenHash)
}
func (rm *RoutingMutator) ConsumeToken(ctx context.Context, realmID, purpose, tokenHash string, nowUnix int64) (*pb.HaloTokenRecord, error) {
	return rm.pick().ConsumeToken(ctx, realmID, purpose, tokenHash, nowUnix)
}
func (rm *RoutingMutator) BumpSessionEpoch(ctx context.Context, realmID, userID string) (uint64, error) {
	return rm.pick().BumpSessionEpoch(ctx, realmID, userID)
}
func (rm *RoutingMutator) UpdatePasskeySignCount(ctx context.Context, realmID, userID, credID string, signCount uint32, lastUsedUnix int64) error {
	return rm.pick().UpdatePasskeySignCount(ctx, realmID, userID, credID, signCount, lastUsedUnix)
}
func (rm *RoutingMutator) UpdateTOTPUsedStep(ctx context.Context, realmID, userID string, step int64) error {
	return rm.pick().UpdateTOTPUsedStep(ctx, realmID, userID, step)
}
func (rm *RoutingMutator) UpdateLastLogin(ctx context.Context, realmID, userID string, lastLoginUnix int64) error {
	return rm.pick().UpdateLastLogin(ctx, realmID, userID, lastLoginUnix)
}
func (rm *RoutingMutator) ConsumeOIDCCode(ctx context.Context, realmID, jti string, expiresAtUnix int64) error {
	return rm.pick().ConsumeOIDCCode(ctx, realmID, jti, expiresAtUnix)
}
func (rm *RoutingMutator) RevokeOIDCToken(ctx context.Context, realmID, jti string, expiresAtUnix int64) error {
	return rm.pick().RevokeOIDCToken(ctx, realmID, jti, expiresAtUnix)
}
func (rm *RoutingMutator) IsOIDCTokenRevoked(ctx context.Context, realmID, jti string) (bool, error) {
	return rm.pick().IsOIDCTokenRevoked(ctx, realmID, jti)
}
func (rm *RoutingMutator) UpsertWebhook(ctx context.Context, wh *pb.HaloWebhook) error {
	return rm.pick().UpsertWebhook(ctx, wh)
}

// NewInternalMutateHandler serves POST /internal/halo/mutate on the cluster-internal
// mTLS port (:4648) so follower edge nodes can apply Halo AAA writes through the leader.
func NewInternalMutateHandler(mut Mutator) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMutateJSON(w, http.StatusMethodNotAllowed, MutateResponse{Error: "method not allowed", Code: "bad_request"})
			return
		}
		if mut == nil {
			writeMutateJSON(w, http.StatusServiceUnavailable, MutateResponse{Error: "halo mutator unavailable", Code: "not_leader"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxMutateBodyBytes)
		var req MutateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMutateJSON(w, http.StatusBadRequest, MutateResponse{Error: "invalid json", Code: "bad_request"})
			return
		}

		var (
			revoked     bool
			epoch       uint64
			respPayload []byte
			err         error
		)
		switch req.Op {
		case MutateOpApplyRealm:
			var realm pb.HaloRealm
			if err = proto.Unmarshal(req.Payload, &realm); err == nil {
				err = mut.ApplyRealm(r.Context(), &realm)
			}
		case MutateOpUpsertUser:
			var user pb.HaloUserRecord
			if err = proto.Unmarshal(req.Payload, &user); err == nil {
				err = mut.UpsertUser(r.Context(), &user)
			}
		case MutateOpDeleteUser:
			err = mut.DeleteUser(r.Context(), req.RealmID, req.UserID)
		case MutateOpUpsertToken:
			var tok pb.HaloTokenRecord
			if err = proto.Unmarshal(req.Payload, &tok); err == nil {
				err = mut.UpsertToken(r.Context(), &tok)
			}
		case MutateOpDeleteToken:
			err = mut.DeleteToken(r.Context(), req.RealmID, req.TokenHash)
		case MutateOpConsumeToken:
			var tok *pb.HaloTokenRecord
			if rawConsumer, ok := mut.(rawTokenConsumer); ok {
				tok, err = rawConsumer.consumeTokenRaw(r.Context(), req.RealmID, req.Purpose, req.TokenHash, req.TimestampUnix)
			} else {
				tok, err = mut.ConsumeToken(r.Context(), req.RealmID, req.Purpose, req.TokenHash, req.TimestampUnix)
			}
			if err == nil && tok != nil {
				respPayload, err = proto.Marshal(tok)
			}
		case MutateOpUpsertWebhook:
			var wh pb.HaloWebhook
			if err = proto.Unmarshal(req.Payload, &wh); err == nil {
				err = mut.UpsertWebhook(r.Context(), &wh)
			}
		case MutateOpBumpSessionEpoch:
			epoch, err = mut.BumpSessionEpoch(r.Context(), req.RealmID, req.UserID)
		case MutateOpUpdatePasskeySignCount:
			err = mut.UpdatePasskeySignCount(r.Context(), req.RealmID, req.UserID, req.CredID, req.SignCount, req.TimestampUnix)
		case MutateOpUpdateTOTPUsedStep:
			err = mut.UpdateTOTPUsedStep(r.Context(), req.RealmID, req.UserID, req.Step)
		case MutateOpUpdateLastLogin:
			err = mut.UpdateLastLogin(r.Context(), req.RealmID, req.UserID, req.TimestampUnix)
		case MutateOpConsumeOIDCCode:
			err = mut.ConsumeOIDCCode(r.Context(), req.RealmID, req.TokenHash, req.TimestampUnix)
		case MutateOpRevokeOIDCToken:
			err = mut.RevokeOIDCToken(r.Context(), req.RealmID, req.TokenHash, req.TimestampUnix)
		case MutateOpCheckOIDCRevoked:
			revoked, err = mut.IsOIDCTokenRevoked(r.Context(), req.RealmID, req.TokenHash)
		default:
			writeMutateJSON(w, http.StatusBadRequest, MutateResponse{Error: fmt.Sprintf("unknown op %q", req.Op), Code: "bad_request"})
			return
		}

		if err != nil {
			status := http.StatusInternalServerError
			code := ""
			switch {
			case errors.Is(err, ErrMutatorNotFound):
				status = http.StatusNotFound
				code = "not_found"
			case errors.Is(err, ErrMutatorConflict):
				status = http.StatusConflict
				code = "conflict"
			case errors.Is(err, ErrMutatorNotLeader):
				status = http.StatusServiceUnavailable
				code = "not_leader"
			case errors.Is(err, ErrDEKUnavailable):
				status = http.StatusUnavailableForLegalReasons
				code = "dek_unavailable"
			}
			writeMutateJSON(w, status, MutateResponse{Error: err.Error(), Code: code})
			return
		}
		writeMutateJSON(w, http.StatusOK, MutateResponse{OK: true, Revoked: revoked, SessionEpoch: epoch, Payload: respPayload})
	})
}

func writeMutateJSON(w http.ResponseWriter, status int, resp MutateResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}
