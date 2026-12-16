package acme

import (
	"context"
	"fmt"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

// ZoneResolver checks whether a candidate DNS zone exists in Flaron's
// authoritative zone store so DNS-01 challenges place _acme-challenge records
// in the exact authoritative zone (including delegated subzones or multi-label
// public suffixes).
type ZoneResolver interface {
	HasZone(zone string) bool
}

// ChallengeOption configures optional RaftChallengeProvider behavior.
type ChallengeOption func(*RaftChallengeProvider)

// WithZoneResolver attaches an authoritative zone resolver to
// RaftChallengeProvider.
func WithZoneResolver(r ZoneResolver) ChallengeOption {
	return func(p *RaftChallengeProvider) {
		p.zones = r
	}
}

// RaftChallengeProvider proposes DNS TXT record changes through Raft
// for ACME DNS-01 challenges. Since flaron IS the authoritative DNS
// server, we don't need an external DNS API — we propose the record
// change to Raft and all nodes serve it immediately.
type RaftChallengeProvider struct {
	raft  RaftProposer
	zones ZoneResolver
}

func NewRaftChallengeProvider(raft RaftProposer, opts ...ChallengeOption) *RaftChallengeProvider {
	p := &RaftChallengeProvider{raft: raft}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	return p
}

func (p *RaftChallengeProvider) SetChallenge(ctx context.Context, domain, token, keyAuth string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("set challenge: %w", err)
	}

	zone, name := p.challengeZoneAndName(domain)

	record := &pb.DNSRecord{
		Zone:  zone,
		Name:  name,
		Type:  pb.DNSRecordType_TXT,
		Ttl:   ChallengeTTL,
		Rdata: &pb.DNSRecord_Value{Value: keyAuth},
	}

	return p.proposeDNSChange(record)
}

func (p *RaftChallengeProvider) CleanupChallenge(ctx context.Context, domain, token, value string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("cleanup challenge: %w", err)
	}

	zone, name := p.challengeZoneAndName(domain)

	// When a specific TXT value is provided, remove only that exact value via
	// DNS_RECORD_DELETE_EXACT so concurrent challenges on the same owner name
	// (e.g. apex + wildcard SANs) never delete each other's TXT records.
	if value != "" {
		record := &pb.DNSRecord{
			Zone:  zone,
			Name:  name,
			Type:  pb.DNSRecordType_TXT,
			Rdata: &pb.DNSRecord_Value{Value: value},
		}
		return p.proposeDNSEntry(pb.EntryType_DNS_RECORD_DELETE_EXACT, record)
	}

	// Fallback when no value is specified: nil Rdata deletes the full RRset.
	record := &pb.DNSRecord{
		Zone: zone,
		Name: name,
		Type: pb.DNSRecordType_TXT,
	}
	return p.proposeDNSEntry(pb.EntryType_DNS_RECORD_CHANGE, record)
}

func (p *RaftChallengeProvider) proposeDNSChange(record *pb.DNSRecord) error {
	return p.proposeDNSEntry(pb.EntryType_DNS_RECORD_CHANGE, record)
}

func (p *RaftChallengeProvider) proposeDNSEntry(entryType pb.EntryType, record *pb.DNSRecord) error {
	payload, err := proto.Marshal(record)
	if err != nil {
		return fmt.Errorf("marshal dns record: %w", err)
	}

	entry := &pb.RaftLogEntry{
		Type:    entryType,
		Payload: payload,
	}

	if err := p.raft.Apply(entry, raftTimeout); err != nil {
		return fmt.Errorf("apply dns change: %w", err)
	}
	return nil
}

// twoLabelPublicSuffixes covers common second-level public suffixes when no
// authoritative ZoneResolver is wired.
var twoLabelPublicSuffixes = map[string]bool{
	"com.au": true, "net.au": true, "org.au": true, "edu.au": true, "gov.au": true, "asn.au": true, "id.au": true,
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true, "me.uk": true, "net.uk": true,
	"co.nz": true, "net.nz": true, "org.nz": true, "govt.nz": true,
	"co.jp": true, "ne.jp": true, "or.jp": true, "go.jp": true, "ac.jp": true,
	"com.br": true, "net.br": true, "org.br": true,
	"co.za": true, "org.za": true, "net.za": true,
	"com.sg": true, "com.hk": true, "com.mx": true, "com.cn": true, "co.in": true, "co.kr": true,
}

// challengeZoneAndName splits a domain (exact, subdomain, or wildcard) into
// its authoritative DNS zone and the relative _acme-challenge record name.
//
// Examples:
//   - "example.com"        -> ("example.com", "_acme-challenge")
//   - "*.example.com"      -> ("example.com", "_acme-challenge")
//   - "chat.example.com"   -> ("example.com", "_acme-challenge.chat")
//   - "a.b.example.com"    -> ("example.com", "_acme-challenge.a.b")
//   - "*.sub.example.com"  -> ("example.com", "_acme-challenge.sub")
//   - "app.example.com.au" -> ("example.com.au", "_acme-challenge.app")
func (p *RaftChallengeProvider) challengeZoneAndName(domain string) (zone, name string) {
	base := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	base = strings.TrimPrefix(base, "*.")

	labels := strings.Split(base, ".")
	if len(labels) <= 2 {
		return base, "_acme-challenge"
	}

	// Prefer longest matching authoritative zone when a ZoneResolver is wired.
	if p.zones != nil {
		for i := 0; i <= len(labels)-2; i++ {
			candidate := strings.Join(labels[i:], ".")
			if p.zones.HasZone(candidate) {
				if i == 0 {
					return candidate, "_acme-challenge"
				}
				sub := strings.Join(labels[:i], ".")
				return candidate, "_acme-challenge." + sub
			}
		}
	}

	// Heuristic fallback when no ZoneResolver matches.
	zoneLabels := 2
	if len(labels) >= 3 && twoLabelPublicSuffixes[labels[len(labels)-2]+"."+labels[len(labels)-1]] {
		zoneLabels = 3
	}
	if len(labels) <= zoneLabels {
		return base, "_acme-challenge"
	}

	splitIdx := len(labels) - zoneLabels
	zone = strings.Join(labels[splitIdx:], ".")
	sub := strings.Join(labels[:splitIdx], ".")
	return zone, "_acme-challenge." + sub
}
