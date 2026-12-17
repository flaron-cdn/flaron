package dns

import (
	"context"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/miekg/dns"
)

// RecordMutator applies validated RFC 2136 DNS UPDATE mutations (typically via
// Raft proposals in production or direct config.Store updates in tests).
type RecordMutator interface {
	ApplyRecordUpsert(ctx context.Context, rec *pb.DNSRecord) error
	ApplyRecordDelete(ctx context.Context, rec *pb.DNSRecord) error
	RecordTokenUsage(ctx context.Context, tokenID, clientIP string)
}

// handleUpdate processes RFC 2136 dynamic DNS UPDATE requests on :53
// authenticated via TSIG keys associated with scoped DNSTokens.
func (h *Handler) handleUpdate(w dns.ResponseWriter, r *dns.Msg) {
	reply := func(rcode int) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Opcode = dns.OpcodeUpdate
		m.Authoritative = false
		m.Rcode = rcode
		if tsig := r.IsTsig(); tsig != nil && w.TsigStatus() == nil {
			m.SetTsig(tsig.Hdr.Name, tsig.Algorithm, 300, time.Now().Unix())
		}
		h.writeReply(w, r, m)
	}

	// Preserve existing NOTIMP behavior when no RFC 2136 mutator is wired.
	if h.mutator == nil {
		reply(dns.RcodeNotImplemented)
		return
	}

	// RFC 2136 §2.3: Zone section must contain exactly one SOA question.
	if len(r.Question) != 1 || r.Question[0].Qtype != dns.TypeSOA {
		reply(dns.RcodeFormatError)
		return
	}

	// Require valid TSIG authentication tied to an enabled DNSToken.
	tsig := r.IsTsig()
	if tsig == nil || w.TsigStatus() != nil {
		reply(dns.RcodeNotAuth)
		return
	}

	keyFQDN := strings.ToLower(dns.Fqdn(strings.TrimSpace(tsig.Hdr.Name)))
	keyTrim := trimDot(keyFQDN)
	token, ok := h.store.GetDNSTokenByTSIGName(keyTrim)
	if !ok || token == nil {
		token, ok = h.store.GetDNSTokenByTSIGName(keyFQDN)
	}
	if !ok || token == nil || !token.Enabled || strings.TrimSpace(token.TsigSecret) == "" {
		reply(dns.RcodeNotAuth)
		return
	}

	zoneClean := strings.ToLower(trimDot(r.Question[0].Name))
	if _, exists := h.store.GetDNSZone(zoneClean); !exists {
		reply(dns.RcodeNotAuth)
		return
	}
	if !strings.EqualFold(trimDot(token.Zone), zoneClean) {
		reply(dns.RcodeRefused)
		return
	}

	// Pre-validate every RR in the Update section (r.Ns) against token scope
	// before applying any mutation (atomic permission check).
	zoneFQDN := strings.ToLower(dns.Fqdn(zoneClean))
	type updateOp struct {
		deleteAll bool
		deleteOne bool
		zone      string
		relName   string
		rrtype    pb.DNSRecordType
		rec       *pb.DNSRecord
	}
	ops := make([]updateOp, 0, len(r.Ns))

	for _, rr := range r.Ns {
		if rr == nil || rr.Header() == nil {
			continue
		}
		hdr := rr.Header()
		ownerFQDN := strings.ToLower(dns.Fqdn(hdr.Name))
		if ownerFQDN != zoneFQDN && !strings.HasSuffix(ownerFQDN, "."+zoneFQDN) {
			reply(dns.RcodeNotZone)
			return
		}
		relName := extractName(ownerFQDN, zoneFQDN)
		if !TokenAllowsName(token, relName) {
			reply(dns.RcodeRefused)
			return
		}

		// Delete an entire RRset: ClassANY with specific Rrtype.
		if hdr.Class == dns.ClassANY && hdr.Rrtype != dns.TypeANY {
			pbType, ok := wireTypeToPBType(hdr.Rrtype)
			if !ok || !TokenAllowsType(token, pbType.String()) {
				reply(dns.RcodeRefused)
				return
			}
			ops = append(ops, updateOp{
				deleteAll: true,
				zone:      zoneClean,
				relName:   relName,
				rrtype:    pbType,
			})
			continue
		}

		// Delete a specific RR: ClassNONE.
		if hdr.Class == dns.ClassNONE {
			rec := rrToPBRecord(zoneClean, rr)
			if rec == nil || !TokenAllowsType(token, rec.Type.String()) {
				reply(dns.RcodeRefused)
				return
			}
			ops = append(ops, updateOp{
				deleteOne: true,
				rec:       rec,
			})
			continue
		}

		// Add / upsert RR: ClassINET.
		if hdr.Class == dns.ClassINET {
			rec := rrToPBRecord(zoneClean, rr)
			if rec == nil || !TokenAllowsType(token, rec.Type.String()) {
				reply(dns.RcodeRefused)
				return
			}
			ops = append(ops, updateOp{rec: rec})
			continue
		}

		reply(dns.RcodeFormatError)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for _, op := range ops {
		switch {
		case op.deleteAll:
			existing := h.store.GetDNSRecords(op.zone, op.relName, op.rrtype)
			for _, rec := range existing {
				if err := h.mutator.ApplyRecordDelete(ctx, rec); err != nil {
					reply(dns.RcodeServerFailure)
					return
				}
			}
		case op.deleteOne:
			if err := h.mutator.ApplyRecordDelete(ctx, op.rec); err != nil {
				reply(dns.RcodeServerFailure)
				return
			}
		default:
			if err := h.mutator.ApplyRecordUpsert(ctx, op.rec); err != nil {
				reply(dns.RcodeServerFailure)
				return
			}
		}
	}

	var clientIPStr string
	if ip, _ := extractClientIP(w, nil); ip != nil {
		clientIPStr = ip.String()
	}
	h.mutator.RecordTokenUsage(ctx, token.Id, clientIPStr)

	reply(dns.RcodeSuccess)
}

// TokenAllowsName checks whether token's allowed_names permits mutating relName
// (e.g. "@", "home", "_acme-challenge", "sub.home"). Supports exact match,
// "*" (any name in zone), and "*.suffix" wildcard patterns.
func TokenAllowsName(token *pb.DNSToken, relName string) bool {
	if token == nil || !token.Enabled || len(token.AllowedNames) == 0 {
		return false
	}
	norm := strings.ToLower(strings.TrimSpace(relName))
	if norm == "" {
		norm = "@"
	}
	for _, pat := range token.AllowedNames {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p == "" {
			continue
		}
		if p == "*" {
			return true
		}
		if p == norm {
			return true
		}
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:] // ".sub"
			if norm != "@" && len(norm) > len(suffix) && strings.HasSuffix(norm, suffix) {
				return true
			}
		}
	}
	return false
}

// TokenAllowsType checks whether token's allowed_types permits mutating recType
// (case-insensitive, e.g. "A", "AAAA", "TXT").
func TokenAllowsType(token *pb.DNSToken, recType string) bool {
	if token == nil || !token.Enabled || len(token.AllowedTypes) == 0 {
		return false
	}
	want := strings.ToUpper(strings.TrimSpace(recType))
	for _, allowed := range token.AllowedTypes {
		if strings.EqualFold(strings.TrimSpace(allowed), want) {
			return true
		}
	}
	return false
}

func wireTypeToPBType(qtype uint16) (pb.DNSRecordType, bool) {
	switch qtype {
	case dns.TypeA:
		return pb.DNSRecordType_A, true
	case dns.TypeAAAA:
		return pb.DNSRecordType_AAAA, true
	case dns.TypeCNAME:
		return pb.DNSRecordType_CNAME, true
	case dns.TypeMX:
		return pb.DNSRecordType_MX, true
	case dns.TypeTXT:
		return pb.DNSRecordType_TXT, true
	case dns.TypeSRV:
		return pb.DNSRecordType_SRV, true
	case dns.TypeNS:
		return pb.DNSRecordType_NS, true
	case dns.TypeCAA:
		return pb.DNSRecordType_CAA, true
	case dns.TypeHTTPS:
		return pb.DNSRecordType_HTTPS, true
	case dns.TypeSVCB:
		return pb.DNSRecordType_SVCB, true
	case dns.TypePTR:
		return pb.DNSRecordType_PTR, true
	case dns.TypeTLSA:
		return pb.DNSRecordType_TLSA, true
	case dns.TypeSSHFP:
		return pb.DNSRecordType_SSHFP, true
	default:
		return pb.DNSRecordType_DNS_RECORD_TYPE_UNSPECIFIED, false
	}
}
