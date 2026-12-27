package halo

import (
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
	"google.golang.org/protobuf/proto"
)

const maxJWTCacheEntries = 8192

type userRealmBucket struct {
	byID        map[string]*pb.HaloUserRecord
	byUsername  map[string]*pb.HaloUserRecord // lowercased username -> record
	byEmail     map[string]*pb.HaloUserRecord // lowercased email -> record
	byPasskeyID map[string]*pb.HaloUserRecord // passkey credential ID -> record
}

func newUserRealmBucket() *userRealmBucket {
	return &userRealmBucket{
		byID:        make(map[string]*pb.HaloUserRecord),
		byUsername:  make(map[string]*pb.HaloUserRecord),
		byEmail:     make(map[string]*pb.HaloUserRecord),
		byPasskeyID: make(map[string]*pb.HaloUserRecord),
	}
}

func (b *userRealmBucket) cloneWith(upsert *pb.HaloUserRecord, deleteID string) *userRealmBucket {
	out := newUserRealmBucket()
	if b != nil {
		for id, u := range b.byID {
			if id == deleteID {
				continue
			}
			if upsert != nil && id == upsert.Id {
				continue
			}
			out.indexUser(u)
		}
	}
	if upsert != nil && upsert.Id != "" {
		out.indexUser(upsert)
	}
	return out
}

func (b *userRealmBucket) indexUser(u *pb.HaloUserRecord) {
	b.byID[u.Id] = u
	if uname := strings.ToLower(strings.TrimSpace(u.Username)); uname != "" {
		b.byUsername[uname] = u
	}
	if email := strings.ToLower(strings.TrimSpace(u.Email)); email != "" {
		b.byEmail[email] = u
	}
	for _, pk := range u.Passkeys {
		if pk != nil && pk.Id != "" {
			b.byPasskeyID[pk.Id] = u
		}
	}
}

type jwtCacheEntry struct {
	token     string
	realmID   string
	userID    string
	expiresAt time.Time
}

// Store holds per-domain Halo configs, AAA realms, users, tokens, email providers,
// and a bounded short-lived JWT cache using atomic.Pointer snapshots for zero-lock
// hot-path reads. Writes happen via FSM change callbacks or Mutator helpers.
type Store struct {
	configs        atomic.Pointer[map[string]*pb.HaloConfig]
	realms         atomic.Pointer[map[string]*pb.HaloRealm]
	users          atomic.Pointer[map[string]*userRealmBucket]
	tokens         atomic.Pointer[map[string]*pb.HaloTokenRecord]
	emailProviders atomic.Pointer[map[string]*pb.HaloEmailProvider]
	oidcClients    atomic.Pointer[map[string]*pb.HaloOIDCClient]
	webhooks       atomic.Pointer[map[string]*pb.HaloWebhook]

	dekProvider atomic.Pointer[func(realmID string, version uint32) ([]byte, bool)]

	jwtMu    sync.RWMutex
	jwtCache map[string]jwtCacheEntry
}

func NewStore() *Store {
	s := &Store{
		jwtCache: make(map[string]jwtCacheEntry),
	}
	emptyConfigs := make(map[string]*pb.HaloConfig)
	emptyRealms := make(map[string]*pb.HaloRealm)
	emptyUsers := make(map[string]*userRealmBucket)
	emptyTokens := make(map[string]*pb.HaloTokenRecord)
	emptyProviders := make(map[string]*pb.HaloEmailProvider)
	emptyOIDCClients := make(map[string]*pb.HaloOIDCClient)
	emptyWebhooks := make(map[string]*pb.HaloWebhook)
	s.configs.Store(&emptyConfigs)
	s.realms.Store(&emptyRealms)
	s.users.Store(&emptyUsers)
	s.tokens.Store(&emptyTokens)
	s.emailProviders.Store(&emptyProviders)
	s.oidcClients.Store(&emptyOIDCClients)
	s.webhooks.Store(&emptyWebhooks)
	return s
}

// SetDEKProvider registers the lookup callback used to decrypt sealed user and
// token records synced from Raft. Excluded nodes returning ok=false keep zero
// decrypted PII in Store.
func (s *Store) SetDEKProvider(fn func(realmID string, version uint32) ([]byte, bool)) {
	if fn == nil {
		s.dekProvider.Store(nil)
		return
	}
	s.dekProvider.Store(&fn)
}

func (s *Store) getDEKFunc() func(realmID string, version uint32) ([]byte, bool) {
	p := s.dekProvider.Load()
	if p == nil {
		return nil
	}
	return *p
}

// Get returns the HaloConfig for a domain (normalizing host case/port/trailing
// dot and falling back to single-label *.parent wildcards). Zero-lock read.
func (s *Store) Get(domain string) (*pb.HaloConfig, bool) {
	norm := myhttp.NormalizeHost(domain)
	if norm == "" {
		return nil, false
	}
	m := s.configs.Load()
	if cfg, ok := (*m)[norm]; ok {
		return cfg, true
	}
	if parts := strings.SplitN(norm, ".", 2); len(parts) == 2 && parts[0] != "" && parts[0] != "*" {
		if cfg, ok := (*m)["*."+parts[1]]; ok {
			return cfg, true
		}
	}
	return nil, false
}

// ListDomainsForRealm returns sorted domain hostnames bound to realmID.
func (s *Store) ListDomainsForRealm(realmID string) []string {
	if realmID == "" {
		return nil
	}
	m := s.configs.Load()
	var out []string
	for domain, cfg := range *m {
		if cfg != nil && cfg.Enabled && cfg.RealmId == realmID {
			out = append(out, domain)
		}
	}
	sort.Strings(out)
	return out
}

// Sync updates or removes a domain's HaloConfig. Called from FSM change callback.
// A nil halo removes the domain entry.
func (s *Store) Sync(domain string, halo *pb.HaloConfig) {
	norm := myhttp.NormalizeHost(domain)
	if norm == "" {
		return
	}
	for {
		old := s.configs.Load()
		var newMap map[string]*pb.HaloConfig
		if halo == nil {
			if _, ok := (*old)[norm]; !ok {
				return
			}
			newMap = make(map[string]*pb.HaloConfig, len(*old))
			for k, v := range *old {
				if k != norm {
					newMap[k] = v
				}
			}
		} else {
			newMap = make(map[string]*pb.HaloConfig, len(*old)+1)
			for k, v := range *old {
				newMap[k] = v
			}
			newMap[norm] = halo
		}
		if s.configs.CompareAndSwap(old, &newMap) {
			return
		}
	}
}

// --- Realms ---

func (s *Store) SyncRealm(realm *pb.HaloRealm) {
	if realm == nil || realm.Id == "" {
		return
	}
	cp := proto.Clone(realm).(*pb.HaloRealm)
	for {
		old := s.realms.Load()
		next := make(map[string]*pb.HaloRealm, len(*old)+1)
		for k, v := range *old {
			next[k] = v
		}
		next[cp.Id] = cp
		if s.realms.CompareAndSwap(old, &next) {
			s.invalidateRealmJWTs(cp.Id)
			return
		}
	}
}

func (s *Store) DeleteRealm(id string) {
	if id == "" {
		return
	}
	for {
		old := s.realms.Load()
		if _, ok := (*old)[id]; !ok {
			return
		}
		next := make(map[string]*pb.HaloRealm, len(*old))
		for k, v := range *old {
			if k != id {
				next[k] = v
			}
		}
		if s.realms.CompareAndSwap(old, &next) {
			s.invalidateRealmJWTs(id)
			return
		}
	}
}

func (s *Store) ReplaceRealms(realms []*pb.HaloRealm) {
	next := make(map[string]*pb.HaloRealm, len(realms))
	for _, r := range realms {
		if r != nil && r.Id != "" {
			next[r.Id] = proto.Clone(r).(*pb.HaloRealm)
		}
	}
	s.realms.Store(&next)
	s.clearAllJWTs()
}

func (s *Store) GetRealm(id string) (*pb.HaloRealm, bool) {
	if id == "" {
		return nil, false
	}
	m := s.realms.Load()
	r, ok := (*m)[id]
	if !ok || r == nil {
		return nil, false
	}
	return r, true
}

func (s *Store) GetRealmForDomain(domain string) (*pb.HaloRealm, bool) {
	cfg, ok := s.Get(domain)
	if !ok || cfg == nil || cfg.RealmId == "" {
		return nil, false
	}
	return s.GetRealm(cfg.RealmId)
}

func (s *Store) ListRealms() []*pb.HaloRealm {
	m := s.realms.Load()
	out := make([]*pb.HaloRealm, 0, len(*m))
	for _, r := range *m {
		if r != nil {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return out
}

// --- Users ---

func (s *Store) SyncUser(user *pb.HaloUserRecord) {
	if user == nil || user.RealmId == "" || user.Id == "" {
		return
	}
	var cp *pb.HaloUserRecord
	if len(user.EncryptedPayload) > 0 {
		opened, err := OpenUserRecord(user, s.getDEKFunc())
		if err != nil {
			// DEK unavailable (e.g. excluded PoP): ensure no stale plaintext remains.
			s.DeleteUser(user.RealmId, user.Id)
			return
		}
		cp = opened
	} else {
		cp = proto.Clone(user).(*pb.HaloUserRecord)
	}
	for {
		old := s.users.Load()
		next := make(map[string]*userRealmBucket, len(*old)+1)
		for k, v := range *old {
			next[k] = v
		}
		next[cp.RealmId] = (*old)[cp.RealmId].cloneWith(cp, "")
		if s.users.CompareAndSwap(old, &next) {
			s.invalidateUserJWTs(cp.RealmId, cp.Id)
			return
		}
	}
}

func (s *Store) DeleteUser(realmID, userID string) {
	if realmID == "" || userID == "" {
		return
	}
	for {
		old := s.users.Load()
		bucket, ok := (*old)[realmID]
		if !ok || bucket == nil {
			return
		}
		if _, exists := bucket.byID[userID]; !exists {
			return
		}
		next := make(map[string]*userRealmBucket, len(*old))
		for k, v := range *old {
			next[k] = v
		}
		updated := bucket.cloneWith(nil, userID)
		if len(updated.byID) == 0 {
			delete(next, realmID)
		} else {
			next[realmID] = updated
		}
		if s.users.CompareAndSwap(old, &next) {
			s.invalidateUserJWTs(realmID, userID)
			return
		}
	}
}

func (s *Store) ReplaceUsers(users []*pb.HaloUserRecord) {
	getDEK := s.getDEKFunc()
	next := make(map[string]*userRealmBucket)
	for _, u := range users {
		if u == nil || u.RealmId == "" || u.Id == "" {
			continue
		}
		var cp *pb.HaloUserRecord
		if len(u.EncryptedPayload) > 0 {
			opened, err := OpenUserRecord(u, getDEK)
			if err != nil {
				// Skip undecryptable sealed record so excluded PoPs hold zero PII.
				continue
			}
			cp = opened
		} else {
			cp = proto.Clone(u).(*pb.HaloUserRecord)
		}
		b, ok := next[cp.RealmId]
		if !ok {
			b = newUserRealmBucket()
			next[cp.RealmId] = b
		}
		b.indexUser(cp)
	}
	s.users.Store(&next)
	s.clearAllJWTs()
}

func (s *Store) GetUserByID(realmID, userID string) (*pb.HaloUserRecord, bool) {
	if realmID == "" || userID == "" {
		return nil, false
	}
	m := s.users.Load()
	b, ok := (*m)[realmID]
	if !ok || b == nil {
		return nil, false
	}
	u, ok := b.byID[userID]
	return u, ok && u != nil
}

func (s *Store) GetUserByUsername(realmID, username string) (*pb.HaloUserRecord, bool) {
	norm := strings.ToLower(strings.TrimSpace(username))
	if realmID == "" || norm == "" {
		return nil, false
	}
	m := s.users.Load()
	b, ok := (*m)[realmID]
	if !ok || b == nil {
		return nil, false
	}
	u, ok := b.byUsername[norm]
	return u, ok && u != nil
}

func (s *Store) GetUserByEmail(realmID, email string) (*pb.HaloUserRecord, bool) {
	norm := strings.ToLower(strings.TrimSpace(email))
	if realmID == "" || norm == "" {
		return nil, false
	}
	m := s.users.Load()
	b, ok := (*m)[realmID]
	if !ok || b == nil {
		return nil, false
	}
	u, ok := b.byEmail[norm]
	return u, ok && u != nil
}

func (s *Store) GetUserByPasskeyID(realmID, credID string) (*pb.HaloUserRecord, bool) {
	if realmID == "" || credID == "" {
		return nil, false
	}
	m := s.users.Load()
	b, ok := (*m)[realmID]
	if !ok || b == nil {
		return nil, false
	}
	u, ok := b.byPasskeyID[credID]
	return u, ok && u != nil
}

func (s *Store) ListUsersByRealm(realmID string) []*pb.HaloUserRecord {
	m := s.users.Load()
	b, ok := (*m)[realmID]
	if !ok || b == nil {
		return nil
	}
	out := make([]*pb.HaloUserRecord, 0, len(b.byID))
	for _, u := range b.byID {
		if u != nil {
			out = append(out, u)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return out
}

// --- Tokens ---

func storeTokenKey(realmID, tokenHash string) string {
	return realmID + "/" + tokenHash
}

func (s *Store) SyncToken(tok *pb.HaloTokenRecord) {
	if tok == nil || tok.RealmId == "" || tok.TokenHash == "" {
		return
	}
	var cp *pb.HaloTokenRecord
	if len(tok.EncryptedPayload) > 0 {
		opened, err := OpenTokenRecord(tok, s.getDEKFunc())
		if err != nil {
			s.DeleteToken(tok.RealmId, tok.TokenHash)
			return
		}
		cp = opened
	} else {
		cp = proto.Clone(tok).(*pb.HaloTokenRecord)
	}
	key := storeTokenKey(cp.RealmId, cp.TokenHash)
	for {
		old := s.tokens.Load()
		next := make(map[string]*pb.HaloTokenRecord, len(*old)+1)
		for k, v := range *old {
			next[k] = v
		}
		next[key] = cp
		if s.tokens.CompareAndSwap(old, &next) {
			return
		}
	}
}

func (s *Store) DeleteToken(realmID, tokenHash string) {
	if realmID == "" || tokenHash == "" {
		return
	}
	key := storeTokenKey(realmID, tokenHash)
	for {
		old := s.tokens.Load()
		if _, ok := (*old)[key]; !ok {
			return
		}
		next := make(map[string]*pb.HaloTokenRecord, len(*old))
		for k, v := range *old {
			if k != key {
				next[k] = v
			}
		}
		if s.tokens.CompareAndSwap(old, &next) {
			return
		}
	}
}

func (s *Store) ReplaceTokens(tokens []*pb.HaloTokenRecord) {
	getDEK := s.getDEKFunc()
	next := make(map[string]*pb.HaloTokenRecord, len(tokens))
	for _, tok := range tokens {
		if tok != nil && tok.RealmId != "" && tok.TokenHash != "" {
			var cp *pb.HaloTokenRecord
			if len(tok.EncryptedPayload) > 0 {
				opened, err := OpenTokenRecord(tok, getDEK)
				if err != nil {
					continue
				}
				cp = opened
			} else {
				cp = proto.Clone(tok).(*pb.HaloTokenRecord)
			}
			next[storeTokenKey(cp.RealmId, cp.TokenHash)] = cp
		}
	}
	s.tokens.Store(&next)
}

func (s *Store) GetToken(realmID, tokenHash string) (*pb.HaloTokenRecord, bool) {
	if realmID == "" || tokenHash == "" {
		return nil, false
	}
	m := s.tokens.Load()
	tok, ok := (*m)[storeTokenKey(realmID, tokenHash)]
	return tok, ok && tok != nil
}

func (s *Store) ListTokensByRealm(realmID string) []*pb.HaloTokenRecord {
	m := s.tokens.Load()
	var out []*pb.HaloTokenRecord
	for _, tok := range *m {
		if tok != nil && (realmID == "" || tok.RealmId == realmID) {
			out = append(out, tok)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAtUnix != out[j].CreatedAtUnix {
			return out[i].CreatedAtUnix < out[j].CreatedAtUnix
		}
		return out[i].TokenHash < out[j].TokenHash
	})
	return out
}

// --- Email Providers ---

func (s *Store) SyncEmailProvider(p *pb.HaloEmailProvider) {
	if p == nil || p.Id == "" {
		return
	}
	cp := proto.Clone(p).(*pb.HaloEmailProvider)
	for {
		old := s.emailProviders.Load()
		next := make(map[string]*pb.HaloEmailProvider, len(*old)+1)
		for k, v := range *old {
			next[k] = v
		}
		next[cp.Id] = cp
		if s.emailProviders.CompareAndSwap(old, &next) {
			return
		}
	}
}

func (s *Store) DeleteEmailProvider(id string) {
	if id == "" {
		return
	}
	for {
		old := s.emailProviders.Load()
		if _, ok := (*old)[id]; !ok {
			return
		}
		next := make(map[string]*pb.HaloEmailProvider, len(*old))
		for k, v := range *old {
			if k != id {
				next[k] = v
			}
		}
		if s.emailProviders.CompareAndSwap(old, &next) {
			return
		}
	}
}

func (s *Store) ReplaceEmailProviders(providers []*pb.HaloEmailProvider) {
	next := make(map[string]*pb.HaloEmailProvider, len(providers))
	for _, p := range providers {
		if p != nil && p.Id != "" {
			next[p.Id] = proto.Clone(p).(*pb.HaloEmailProvider)
		}
	}
	s.emailProviders.Store(&next)
}

func (s *Store) GetEmailProvider(id string) (*pb.HaloEmailProvider, bool) {
	if id == "" {
		return nil, false
	}
	m := s.emailProviders.Load()
	p, ok := (*m)[id]
	return p, ok && p != nil
}

func (s *Store) ListEmailProviders() []*pb.HaloEmailProvider {
	m := s.emailProviders.Load()
	out := make([]*pb.HaloEmailProvider, 0, len(*m))
	for _, p := range *m {
		if p != nil {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return out
}

// --- OIDC Clients ---

func storeOIDCClientKey(realmID, clientID string) string {
	return realmID + "/" + clientID
}

// SyncOIDCClients atomically replaces the in-memory snapshot of Halo OIDC clients.
func (s *Store) SyncOIDCClients(clients []*pb.HaloOIDCClient) {
	next := make(map[string]*pb.HaloOIDCClient, len(clients))
	for _, c := range clients {
		if c != nil && c.RealmId != "" && c.ClientId != "" {
			cp := proto.Clone(c).(*pb.HaloOIDCClient)
			next[storeOIDCClientKey(cp.RealmId, cp.ClientId)] = cp
		}
	}
	s.oidcClients.Store(&next)
}

// GetOIDCClient returns the OIDC client for (realmID, clientID). Zero-lock read.
func (s *Store) GetOIDCClient(realmID, clientID string) (*pb.HaloOIDCClient, bool) {
	if realmID == "" || clientID == "" {
		return nil, false
	}
	m := s.oidcClients.Load()
	c, ok := (*m)[storeOIDCClientKey(realmID, clientID)]
	return c, ok && c != nil
}

// ListOIDCClients returns OIDC clients for realmID (or all realms if empty), sorted by (realm_id, client_id).
func (s *Store) ListOIDCClients(realmID string) []*pb.HaloOIDCClient {
	m := s.oidcClients.Load()
	var out []*pb.HaloOIDCClient
	for _, c := range *m {
		if c != nil && (realmID == "" || c.RealmId == realmID) {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RealmId != out[j].RealmId {
			return out[i].RealmId < out[j].RealmId
		}
		return out[i].ClientId < out[j].ClientId
	})
	return out
}

// --- Webhooks ---

func storeWebhookKey(realmID, webhookID string) string {
	return realmID + "/" + webhookID
}

// SyncWebhook upserts a single HaloWebhook into the atomic snapshot.
func (s *Store) SyncWebhook(wh *pb.HaloWebhook) {
	if wh == nil || wh.RealmId == "" || wh.Id == "" {
		return
	}
	cp := proto.Clone(wh).(*pb.HaloWebhook)
	key := storeWebhookKey(cp.RealmId, cp.Id)
	for {
		old := s.webhooks.Load()
		next := make(map[string]*pb.HaloWebhook, len(*old)+1)
		for k, v := range *old {
			next[k] = v
		}
		next[key] = cp
		if s.webhooks.CompareAndSwap(old, &next) {
			return
		}
	}
}

// DeleteWebhook removes a HaloWebhook by (realmID, webhookID).
func (s *Store) DeleteWebhook(realmID, webhookID string) {
	if realmID == "" || webhookID == "" {
		return
	}
	key := storeWebhookKey(realmID, webhookID)
	for {
		old := s.webhooks.Load()
		if _, ok := (*old)[key]; !ok {
			return
		}
		next := make(map[string]*pb.HaloWebhook, len(*old))
		for k, v := range *old {
			if k != key {
				next[k] = v
			}
		}
		if s.webhooks.CompareAndSwap(old, &next) {
			return
		}
	}
}

// ReplaceWebhooks atomically replaces the in-memory snapshot of Halo webhooks.
func (s *Store) ReplaceWebhooks(hooks []*pb.HaloWebhook) {
	next := make(map[string]*pb.HaloWebhook, len(hooks))
	for _, wh := range hooks {
		if wh != nil && wh.RealmId != "" && wh.Id != "" {
			cp := proto.Clone(wh).(*pb.HaloWebhook)
			next[storeWebhookKey(cp.RealmId, cp.Id)] = cp
		}
	}
	s.webhooks.Store(&next)
}

// ListWebhooks returns webhooks for realmID (or all realms if empty), sorted by (realm_id, id).
func (s *Store) ListWebhooks(realmID string) []*pb.HaloWebhook {
	m := s.webhooks.Load()
	var out []*pb.HaloWebhook
	for _, wh := range *m {
		if wh != nil && (realmID == "" || wh.RealmId == realmID) {
			out = append(out, wh)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RealmId != out[j].RealmId {
			return out[i].RealmId < out[j].RealmId
		}
		return out[i].Id < out[j].Id
	})
	return out
}

// --- Short-lived JWT Cache ---

func (s *Store) getCachedJWT(key string, now time.Time) (string, bool) {
	s.jwtMu.RLock()
	e, ok := s.jwtCache[key]
	s.jwtMu.RUnlock()
	if !ok || !now.Before(e.expiresAt) {
		return "", false
	}
	return e.token, true
}

func (s *Store) putCachedJWT(key, realmID, userID, token string, expiresAt time.Time, now time.Time) {
	s.jwtMu.Lock()
	defer s.jwtMu.Unlock()
	if len(s.jwtCache) >= maxJWTCacheEntries {
		for k, e := range s.jwtCache {
			if !now.Before(e.expiresAt) {
				delete(s.jwtCache, k)
			}
		}
		if len(s.jwtCache) >= maxJWTCacheEntries {
			// Evict arbitrary quarter to bound memory deterministically.
			evict := maxJWTCacheEntries / 4
			for k := range s.jwtCache {
				delete(s.jwtCache, k)
				evict--
				if evict <= 0 {
					break
				}
			}
		}
	}
	s.jwtCache[key] = jwtCacheEntry{
		token:     token,
		realmID:   realmID,
		userID:    userID,
		expiresAt: expiresAt,
	}
}

func (s *Store) invalidateRealmJWTs(realmID string) {
	s.jwtMu.Lock()
	defer s.jwtMu.Unlock()
	for k, e := range s.jwtCache {
		if e.realmID == realmID {
			delete(s.jwtCache, k)
		}
	}
}

func (s *Store) invalidateUserJWTs(realmID, userID string) {
	s.jwtMu.Lock()
	defer s.jwtMu.Unlock()
	for k, e := range s.jwtCache {
		if e.realmID == realmID && e.userID == userID {
			delete(s.jwtCache, k)
		}
	}
}

func (s *Store) clearAllJWTs() {
	s.jwtMu.Lock()
	defer s.jwtMu.Unlock()
	clear(s.jwtCache)
}
