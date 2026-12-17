package dns

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/miekg/dns"
)

const (
	defaultSecondaryRefreshInterval = 300 * time.Second
	defaultTransferTimeout          = 15 * time.Second
)

// NormalizeTSIGAlgorithm maps human/short TSIG algorithm names into miekg/dns
// canonical algorithm names (e.g. "hmac-sha256" -> "hmac-sha256.").
func NormalizeTSIGAlgorithm(algo string) string {
	switch strings.ToLower(strings.TrimSuffix(strings.TrimSpace(algo), ".")) {
	case "", "hmac-sha256":
		return dns.HmacSHA256
	case "hmac-sha384":
		return dns.HmacSHA384
	case "hmac-sha512":
		return dns.HmacSHA512
	case "hmac-sha1", "hmac-sha1.sig-alg.reg.int":
		return dns.HmacSHA1
	default:
		return dns.HmacSHA256
	}
}

// storeTSIGProvider implements dns.TsigProvider dynamically against live
// config.Store keys (zone transfer secrets, secondary secrets, and DDNS/RFC2136
// token TSIG secrets) so key rotations take effect immediately with zero restart.
type storeTSIGProvider struct {
	store *config.Store
}

func (p *storeTSIGProvider) lookupSecret(keyName string) (secretB64 string, allowedAlgo string, ok bool) {
	if p == nil || p.store == nil || keyName == "" {
		return "", "", false
	}
	wantFQDN := strings.ToLower(dns.Fqdn(strings.TrimSpace(keyName)))
	wantTrim := trimDot(wantFQDN)

	// 1. Check DNSToken TSIG keys (RFC 2136 UPDATE).
	if tok, found := p.store.GetDNSTokenByTSIGName(wantTrim); found && tok != nil && tok.Enabled && tok.TsigSecret != "" {
		return tok.TsigSecret, NormalizeTSIGAlgorithm(tok.TsigAlgorithm), true
	}
	if tok, found := p.store.GetDNSTokenByTSIGName(wantFQDN); found && tok != nil && tok.Enabled && tok.TsigSecret != "" {
		return tok.TsigSecret, NormalizeTSIGAlgorithm(tok.TsigAlgorithm), true
	}

	// 2. Check ZoneConfig outbound transfer & inbound secondary TSIG keys.
	for _, z := range p.store.ListDNSZones() {
		if z == nil {
			continue
		}
		if z.Transfer != nil && z.Transfer.Enabled && z.Transfer.TsigSecret != "" {
			tn := strings.ToLower(dns.Fqdn(strings.TrimSpace(z.Transfer.TsigName)))
			if tn == wantFQDN {
				return z.Transfer.TsigSecret, NormalizeTSIGAlgorithm(z.Transfer.TsigAlgorithm), true
			}
		}
		if z.Secondary != nil && z.Secondary.Enabled && z.Secondary.TsigSecret != "" {
			sn := strings.ToLower(dns.Fqdn(strings.TrimSpace(z.Secondary.TsigName)))
			if sn == wantFQDN {
				return z.Secondary.TsigSecret, NormalizeTSIGAlgorithm(z.Secondary.TsigAlgorithm), true
			}
		}
	}
	return "", "", false
}

func (p *storeTSIGProvider) Generate(msg []byte, t *dns.TSIG) ([]byte, error) {
	if t == nil {
		return nil, dns.ErrSecret
	}
	secretB64, _, ok := p.lookupSecret(t.Hdr.Name)
	if !ok {
		return nil, dns.ErrSecret
	}
	return computeTSIGMAC(msg, secretB64, t.Algorithm)
}

func (p *storeTSIGProvider) Verify(msg []byte, t *dns.TSIG) error {
	if t == nil {
		return dns.ErrSecret
	}
	secretB64, allowedAlgo, ok := p.lookupSecret(t.Hdr.Name)
	if !ok {
		return dns.ErrSecret
	}
	if allowedAlgo != "" && !strings.EqualFold(dns.CanonicalName(t.Algorithm), dns.CanonicalName(allowedAlgo)) {
		return dns.ErrKeyAlg
	}
	expected, err := computeTSIGMAC(msg, secretB64, t.Algorithm)
	if err != nil {
		return err
	}
	got, err := hex.DecodeString(t.MAC)
	if err != nil {
		return err
	}
	if !hmac.Equal(expected, got) {
		return dns.ErrSig
	}
	return nil
}

func computeTSIGMAC(msg []byte, secretB64, algorithm string) ([]byte, error) {
	rawSecret, err := base64.StdEncoding.DecodeString(strings.TrimSpace(secretB64))
	if err != nil {
		return nil, dns.ErrSecret
	}
	var h hash.Hash
	switch dns.CanonicalName(algorithm) {
	case dns.HmacSHA1:
		h = hmac.New(sha1.New, rawSecret)
	case dns.HmacSHA224:
		h = hmac.New(sha256.New224, rawSecret)
	case dns.HmacSHA256:
		h = hmac.New(sha256.New, rawSecret)
	case dns.HmacSHA384:
		h = hmac.New(sha512.New384, rawSecret)
	case dns.HmacSHA512:
		h = hmac.New(sha512.New, rawSecret)
	default:
		return nil, dns.ErrKeyAlg
	}
	h.Write(msg)
	return h.Sum(nil), nil
}

// TSIGProvider returns a live dns.TsigProvider backed by this Handler's config.Store.
func (h *Handler) TSIGProvider() dns.TsigProvider {
	return &storeTSIGProvider{store: h.store}
}

// --- Outbound AXFR / IXFR ---

func (h *Handler) handleAXFR(w dns.ResponseWriter, r *dns.Msg, zoneClean string) {
	refuse := func(rcode int) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = false
		m.Rcode = rcode
		h.writeReply(w, r, m)
	}

	// RFC 5936: AXFR is TCP-only.
	if w == nil || w.LocalAddr() == nil || !strings.HasPrefix(w.LocalAddr().Network(), "tcp") {
		refuse(dns.RcodeRefused)
		return
	}

	z, ok := h.store.GetDNSZone(zoneClean)
	if !ok || z == nil || z.Transfer == nil || !z.Transfer.Enabled {
		refuse(dns.RcodeRefused)
		return
	}

	// Fail closed if neither allowed_cidrs nor TSIG is configured.
	if len(z.Transfer.AllowedCidrs) == 0 && strings.TrimSpace(z.Transfer.TsigSecret) == "" {
		refuse(dns.RcodeRefused)
		return
	}

	// Verify client IP against allowed_cidrs when configured.
	if len(z.Transfer.AllowedCidrs) > 0 {
		clientIP, _ := extractClientIP(w, nil)
		if !ipMatchesCIDRs(clientIP, z.Transfer.AllowedCidrs) {
			refuse(dns.RcodeRefused)
			return
		}
	}

	// Verify TSIG when configured on the zone transfer policy.
	if strings.TrimSpace(z.Transfer.TsigSecret) != "" {
		tsig := r.IsTsig()
		if tsig == nil || w.TsigStatus() != nil {
			refuse(dns.RcodeNotAuth)
			return
		}
		wantName := strings.ToLower(dns.Fqdn(strings.TrimSpace(z.Transfer.TsigName)))
		if wantName != "" && !strings.EqualFold(dns.Fqdn(tsig.Hdr.Name), wantName) {
			refuse(dns.RcodeNotAuth)
			return
		}
	}

	rrs := h.buildAXFRRRs(zoneClean)
	if len(rrs) < 2 {
		refuse(dns.RcodeServerFailure)
		return
	}

	ch := make(chan *dns.Envelope, 1)
	ch <- &dns.Envelope{RR: rrs}
	close(ch)

	tr := &dns.Transfer{TsigProvider: h.TSIGProvider()}
	if err := tr.Out(w, r, ch); err != nil && h.logger != nil {
		h.logger.Warn("dns axfr outbound failed", "zone", zoneClean, "err", err)
	}
}

func (h *Handler) buildAXFRRRs(zoneClean string) []dns.RR {
	zoneFQDN := dns.Fqdn(zoneClean)
	soa := h.buildSOA(zoneClean, zoneFQDN)
	if soa == nil {
		return nil
	}

	rrs := make([]dns.RR, 0, 32)
	// Opening SOA.
	rrs = append(rrs, soa)

	// Apex NS records from ZoneConfig.Nameservers + apex NS records.
	nsMsg := new(dns.Msg)
	h.handleApexNS(nsMsg, zoneClean, zoneFQDN)
	rrs = append(rrs, nsMsg.Answer...)

	// DNSKEY records when DNSSEC is enabled.
	keyMsg := new(dns.Msg)
	h.handleDNSKEY(keyMsg, zoneClean, zoneFQDN)
	rrs = append(rrs, keyMsg.Answer...)

	// All static records in the zone (skip apex NS already emitted above).
	stored := h.store.GetAllDNSRecordsForZone(zoneClean)
	for _, rec := range stored {
		if rec == nil {
			continue
		}
		if rec.Name == "@" && rec.Type == pb.DNSRecordType_NS {
			continue
		}
		if rr := h.pbRecordToRR(zoneClean, rec); rr != nil {
			rrs = append(rrs, rr)
		}
	}

	// Closing SOA.
	rrs = append(rrs, dns.Copy(soa))
	return rrs
}

// --- Inbound Secondary Sync (AXFR/IXFR + NOTIFY) ---

// ZoneSyncApplier persists an inbound secondary zone transfer into Raft (in
// production) or directly into config.Store (in tests).
type ZoneSyncApplier func(ctx context.Context, payload *pb.DNSZoneSyncPayload) error

// SecondarySyncer manages periodic and on-demand inbound AXFR/IXFR syncs for
// zones configured with ZoneSecondaryConfig.
type SecondarySyncer struct {
	store   *config.Store
	applier ZoneSyncApplier
	logger  *slog.Logger

	mu       sync.Mutex
	inFlight map[string]bool

	cancelMu sync.Mutex
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

// NewSecondarySyncer constructs a SecondarySyncer. If applier is nil, syncs
// apply directly to store.ReplaceDNSRecordsForZone (suitable for standalone tests).
func NewSecondarySyncer(store *config.Store, applier ZoneSyncApplier, logger *slog.Logger) *SecondarySyncer {
	if logger == nil {
		logger = slog.Default()
	}
	if applier == nil {
		applier = func(_ context.Context, payload *pb.DNSZoneSyncPayload) error {
			if payload.SyncError == "" {
				store.ReplaceDNSRecordsForZone(payload.Zone, payload.Records)
			}
			if z, ok := store.GetDNSZone(payload.Zone); ok && z != nil && z.Secondary != nil {
				z.Secondary.LastSyncAt = payload.SyncedAt
				if payload.Serial > 0 {
					z.Secondary.LastSyncSerial = payload.Serial
					z.Serial = payload.Serial
				}
				z.Secondary.LastSyncError = payload.SyncError
				store.SetDNSZone(z)
			}
			return nil
		}
	}
	return &SecondarySyncer{
		store:    store,
		applier:  applier,
		logger:   logger,
		inFlight: make(map[string]bool),
	}
}

// Start begins periodic secondary refresh polling until ctx is canceled or Stop is called.
func (s *SecondarySyncer) Start(ctx context.Context) {
	s.cancelMu.Lock()
	if s.cancel != nil {
		s.cancelMu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	s.wg.Add(1)
	s.cancelMu.Unlock()

	go s.loop(runCtx)
}

// Stop stops background polling and waits for active syncs to exit.
func (s *SecondarySyncer) Stop() {
	s.cancelMu.Lock()
	cancel := s.cancel
	s.cancel = nil
	s.cancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.wg.Wait()
}

func (s *SecondarySyncer) loop(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()
			for _, z := range s.store.ListDNSZones() {
				if z == nil || z.Secondary == nil || !z.Secondary.Enabled || len(z.Secondary.PrimaryServers) == 0 {
					continue
				}
				interval := time.Duration(z.Secondary.RefreshIntervalSeconds) * time.Second
				if interval <= 0 {
					interval = defaultSecondaryRefreshInterval
				}
				if z.Secondary.LastSyncAt > 0 && now.Sub(time.Unix(z.Secondary.LastSyncAt, 0)) < interval {
					continue
				}
				zoneName := z.Zone
				go func() {
					syncCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
					defer cancel()
					if _, _, err := s.SyncZone(syncCtx, zoneName); err != nil {
						s.logger.Warn("dns secondary periodic sync failed", "zone", zoneName, "err", err)
					}
				}()
			}
		}
	}
}

// SyncZone immediately pulls an AXFR from the zone's configured PrimaryServers
// and applies the received records via the configured ZoneSyncApplier.
func (s *SecondarySyncer) SyncZone(ctx context.Context, zone string) (uint32, int, error) {
	zoneClean := strings.ToLower(trimDot(strings.TrimSpace(zone)))
	z, ok := s.store.GetDNSZone(zoneClean)
	if !ok || z == nil {
		return 0, 0, fmt.Errorf("zone %q not found", zoneClean)
	}
	if z.Secondary == nil || !z.Secondary.Enabled || len(z.Secondary.PrimaryServers) == 0 {
		return 0, 0, fmt.Errorf("secondary sync not enabled for zone %q", zoneClean)
	}

	s.mu.Lock()
	if s.inFlight[zoneClean] {
		s.mu.Unlock()
		return z.Secondary.LastSyncSerial, len(s.store.GetAllDNSRecordsForZone(zoneClean)), nil
	}
	s.inFlight[zoneClean] = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.inFlight, zoneClean)
		s.mu.Unlock()
	}()

	var (
		lastErr error
		serial  uint32
		records []*pb.DNSRecord
		synced  bool
	)

	for _, srv := range normalizeDNSUpstreams(z.Secondary.PrimaryServers) {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		ser, recs, err := s.pullAXFR(ctx, zoneClean, srv, z.Secondary)
		if err != nil {
			lastErr = err
			continue
		}
		serial = ser
		records = recs
		synced = true
		break
	}

	nowUnix := time.Now().Unix()
	if !synced {
		errMsg := "all primary servers failed"
		if lastErr != nil {
			errMsg = lastErr.Error()
		}
		// Record sync error without overwriting existing records.
		_ = s.applier(ctx, &pb.DNSZoneSyncPayload{
			Zone:      zoneClean,
			Serial:    z.Secondary.LastSyncSerial,
			SyncedAt:  nowUnix,
			SyncError: errMsg,
		})
		return 0, 0, fmt.Errorf("secondary sync for %s failed: %s", zoneClean, errMsg)
	}

	payload := &pb.DNSZoneSyncPayload{
		Zone:     zoneClean,
		Serial:   serial,
		Records:  records,
		SyncedAt: nowUnix,
	}
	if err := s.applier(ctx, payload); err != nil {
		return 0, 0, fmt.Errorf("apply synced records for %s: %w", zoneClean, err)
	}
	return serial, len(records), nil
}

func (s *SecondarySyncer) pullAXFR(ctx context.Context, zoneClean, server string, sec *pb.ZoneSecondaryConfig) (uint32, []*pb.DNSRecord, error) {
	msg := new(dns.Msg)
	msg.SetAxfr(dns.Fqdn(zoneClean))

	tr := &dns.Transfer{
		DialTimeout:  defaultTransferTimeout,
		ReadTimeout:  defaultTransferTimeout,
		WriteTimeout: defaultTransferTimeout,
	}
	if strings.TrimSpace(sec.TsigSecret) != "" && strings.TrimSpace(sec.TsigName) != "" {
		tsigName := dns.Fqdn(strings.TrimSpace(sec.TsigName))
		algo := NormalizeTSIGAlgorithm(sec.TsigAlgorithm)
		tr.TsigSecret = map[string]string{tsigName: strings.TrimSpace(sec.TsigSecret)}
		msg.SetTsig(tsigName, algo, 300, time.Now().Unix())
	}

	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem > 0 && rem < tr.ReadTimeout {
			tr.DialTimeout = rem
			tr.ReadTimeout = rem
			tr.WriteTimeout = rem
		}
	}

	ch, err := tr.In(msg, server)
	if err != nil {
		return 0, nil, err
	}

	var (
		serial  uint32
		records []*pb.DNSRecord
	)
	for env := range ch {
		if env.Error != nil {
			return 0, nil, env.Error
		}
		for _, rr := range env.RR {
			if soa, ok := rr.(*dns.SOA); ok {
				serial = soa.Serial
				continue
			}
			if rec := rrToPBRecord(zoneClean, rr); rec != nil {
				records = append(records, rec)
			}
		}
	}
	if serial == 0 && len(records) == 0 {
		return 0, nil, errors.New("empty AXFR response")
	}
	return serial, records, nil
}

// handleNotify handles RFC 1996 NOTIFY messages for zones configured as inbound
// secondaries, authenticating the sender by PrimaryServers IP or TSIG.
func (h *Handler) handleNotify(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Opcode = dns.OpcodeNotify
	m.Authoritative = false

	if len(r.Question) != 1 {
		m.Rcode = dns.RcodeFormatError
		h.writeReply(w, r, m)
		return
	}

	zoneClean := strings.ToLower(trimDot(r.Question[0].Name))
	z, ok := h.store.GetDNSZone(zoneClean)
	if !ok || z == nil || z.Secondary == nil || !z.Secondary.Enabled {
		m.Rcode = dns.RcodeRefused
		h.writeReply(w, r, m)
		return
	}

	// Authenticate sender via TSIG (if configured) or primary server IP.
	authorized := false
	if strings.TrimSpace(z.Secondary.TsigSecret) != "" {
		tsig := r.IsTsig()
		if tsig != nil && w.TsigStatus() == nil {
			wantName := strings.ToLower(dns.Fqdn(strings.TrimSpace(z.Secondary.TsigName)))
			if wantName == "" || strings.EqualFold(dns.Fqdn(tsig.Hdr.Name), wantName) {
				authorized = true
			}
		}
	}
	if !authorized {
		clientIP, _ := extractClientIP(w, nil)
		if clientIP != nil && ipMatchesPrimaryServers(clientIP, z.Secondary.PrimaryServers) {
			authorized = true
		}
	}
	if !authorized {
		m.Rcode = dns.RcodeRefused
		h.writeReply(w, r, m)
		return
	}

	m.Authoritative = true
	m.Rcode = dns.RcodeSuccess
	h.writeReply(w, r, m)

	if h.syncer != nil {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if _, _, err := h.syncer.SyncZone(ctx, zoneClean); err != nil && h.logger != nil {
				h.logger.Warn("dns notify-triggered sync failed", "zone", zoneClean, "err", err)
			}
		}()
	}
}

func ipMatchesCIDRs(ip net.IP, cidrs []string) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(raw); err == nil {
			if pfx.Contains(addr) {
				return true
			}
		} else if single, err := netip.ParseAddr(raw); err == nil {
			if single.Unmap() == addr {
				return true
			}
		}
	}
	return false
}

func ipMatchesPrimaryServers(ip net.IP, servers []string) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	for _, raw := range servers {
		host := strings.TrimSpace(raw)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
		if pAddr, err := netip.ParseAddr(host); err == nil && pAddr.Unmap() == addr {
			return true
		}
	}
	return false
}
