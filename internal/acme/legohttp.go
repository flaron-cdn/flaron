package acme

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/flaron-cdn/flaron/internal/certstore"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

const (
	// ChallengeModeAuto chooses DNS-01 when every hostname is covered by a
	// primary Flaron DNS zone (or when a wildcard is requested), and HTTP-01
	// when DNS is hosted externally or in a secondary zone.
	ChallengeModeAuto = "auto"
	// ChallengeModeDNS01 forces ACME DNS-01 validation via Flaron DNS.
	ChallengeModeDNS01 = "dns01"
	// ChallengeModeHTTP01 forces ACME HTTP-01 validation on edge port 80.
	ChallengeModeHTTP01 = "http01"

	// HTTP01ChallengeTTL bounds how long a replicated HTTP-01 challenge remains
	// active across edge nodes if cleanup is interrupted.
	HTTP01ChallengeTTL = 10 * time.Minute

	// DefaultHTTP01PropagationDelay gives distant Raft followers time to apply
	// an HTTP-01 challenge entry before the CA connects to edge PoPs.
	DefaultHTTP01PropagationDelay = 1 * time.Second
)

var (
	acmeHTTP01TokenRe      = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
	acmeHTTP01ThumbprintRe = regexp.MustCompile(`^[A-Za-z0-9_-]{32,128}$`)
)

// ValidateHTTP01Token reports whether token matches RFC 8555 token constraints.
func ValidateHTTP01Token(token string) bool {
	return acmeHTTP01TokenRe.MatchString(token)
}

func validateHTTP01Domain(domain string) (string, error) {
	normDomain, err := certstore.ValidateDomain(domain)
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(normDomain, "*.") {
		return "", fmt.Errorf("wildcard domain %q is not supported for http01", normDomain)
	}
	return normDomain, nil
}

// ValidateHTTP01KeyAuth reports whether keyAuth is a valid RFC 8555 key authorization
// of the form "<token>.<thumbprint>".
func ValidateHTTP01KeyAuth(token, keyAuth string) bool {
	if !ValidateHTTP01Token(token) {
		return false
	}
	prefix := token + "."
	if !strings.HasPrefix(keyAuth, prefix) {
		return false
	}
	return acmeHTTP01ThumbprintRe.MatchString(strings.TrimPrefix(keyAuth, prefix))
}

func isWildcardHost(h string) bool {
	return strings.HasPrefix(strings.TrimSpace(h), "*.")
}

func hostCoveredByPrimaryZone(host string, hasPrimaryZone func(zone string) bool) bool {
	if hasPrimaryZone == nil {
		return false
	}
	base := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	base = strings.TrimPrefix(base, "*.")
	labels := strings.Split(base, ".")
	if len(labels) < 2 {
		return false
	}
	for i := 0; i <= len(labels)-2; i++ {
		if hasPrimaryZone(strings.Join(labels[i:], ".")) {
			return true
		}
	}
	return false
}

// ResolveChallengeMode selects "dns01" or "http01" for the requested certificate.
func ResolveChallengeMode(mode, domain string, sans []string, hasPrimaryZone func(zone string) bool) (string, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	hasWildcard := isWildcardHost(domain)
	if !hasWildcard {
		for _, san := range sans {
			if isWildcardHost(san) {
				hasWildcard = true
				break
			}
		}
	}

	switch m {
	case ChallengeModeDNS01:
		return ChallengeModeDNS01, nil
	case ChallengeModeHTTP01:
		if hasWildcard {
			return "", fmt.Errorf("http01 challenge mode cannot issue wildcard certificate for %s; use dns01 or auto", domain)
		}
		return ChallengeModeHTTP01, nil
	case "", ChallengeModeAuto:
		if hasWildcard {
			return ChallengeModeDNS01, nil
		}
		if hasPrimaryZone != nil && hostCoveredByPrimaryZone(domain, hasPrimaryZone) {
			allCovered := true
			for _, san := range sans {
				if !hostCoveredByPrimaryZone(san, hasPrimaryZone) {
					allCovered = false
					break
				}
			}
			if allCovered {
				return ChallengeModeDNS01, nil
			}
		}
		return ChallengeModeHTTP01, nil
	default:
		return "", fmt.Errorf("unsupported acme challenge mode %q", mode)
	}
}

// HTTP01ChallengeSetter publishes and cleans up cluster-wide edge ACME HTTP-01
// challenge tokens. Implemented by RaftHTTP01ChallengeProvider and
// RelayingHTTP01ChallengeProvider.
type HTTP01ChallengeSetter interface {
	SetHTTP01Challenge(ctx context.Context, domain, token, keyAuth string) error
	CleanupHTTP01Challenge(ctx context.Context, domain, token string) error
}

// RaftHTTP01ChallengeProvider replicates edge ACME HTTP-01 challenge responses
// through Raft so every edge node serves /.well-known/acme-challenge/<token>.
type RaftHTTP01ChallengeProvider struct {
	raft RaftProposer
}

// NewRaftHTTP01ChallengeProvider constructs a RaftHTTP01ChallengeProvider.
func NewRaftHTTP01ChallengeProvider(raft RaftProposer) *RaftHTTP01ChallengeProvider {
	return &RaftHTTP01ChallengeProvider{raft: raft}
}

func (p *RaftHTTP01ChallengeProvider) SetHTTP01Challenge(ctx context.Context, domain, token, keyAuth string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("set http01 challenge: %w", err)
	}
	normDomain, err := validateHTTP01Domain(domain)
	if err != nil {
		return fmt.Errorf("set http01 challenge: %w", err)
	}
	if !ValidateHTTP01Token(token) {
		return fmt.Errorf("set http01 challenge: invalid token")
	}
	if !ValidateHTTP01KeyAuth(token, keyAuth) {
		return fmt.Errorf("set http01 challenge: invalid key authorization")
	}
	msg := &pb.ACMEHTTP01Challenge{
		Domain:    normDomain,
		Token:     token,
		KeyAuth:   keyAuth,
		ExpiresAt: time.Now().Add(HTTP01ChallengeTTL).Unix(),
	}
	payload, err := proto.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshal http01 challenge set: %w", err)
	}
	entry := &pb.RaftLogEntry{
		Type:    pb.EntryType_ACME_HTTP01_CHALLENGE_SET,
		Payload: payload,
	}
	if err := p.raft.Apply(entry, raftTimeout); err != nil {
		return fmt.Errorf("apply http01 challenge set: %w", err)
	}
	return nil
}

func (p *RaftHTTP01ChallengeProvider) CleanupHTTP01Challenge(ctx context.Context, domain, token string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("cleanup http01 challenge: %w", err)
	}
	normDomain, err := validateHTTP01Domain(domain)
	if err != nil {
		return fmt.Errorf("cleanup http01 challenge: %w", err)
	}
	if !ValidateHTTP01Token(token) {
		return fmt.Errorf("cleanup http01 challenge: invalid token")
	}
	msg := &pb.ACMEHTTP01Challenge{
		Domain: normDomain,
		Token:  token,
	}
	payload, err := proto.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshal http01 challenge delete: %w", err)
	}
	entry := &pb.RaftLogEntry{
		Type:    pb.EntryType_ACME_HTTP01_CHALLENGE_DELETE,
		Payload: payload,
	}
	if err := p.raft.Apply(entry, raftTimeout); err != nil {
		return fmt.Errorf("apply http01 challenge delete: %w", err)
	}
	return nil
}

// HTTP01ProviderOption configures optional LegoHTTP01Provider behavior.
type HTTP01ProviderOption func(*LegoHTTP01Provider)

// WithHTTP01PropagationDelay overrides the post-Present delay before returning
// control to lego (use 0 in unit tests).
func WithHTTP01PropagationDelay(d time.Duration) HTTP01ProviderOption {
	return func(p *LegoHTTP01Provider) {
		if d < 0 {
			d = 0
		}
		p.propagationDelay = d
	}
}

// LegoHTTP01Provider adapts HTTP01ChallengeSetter to lego's challenge.Provider.
type LegoHTTP01Provider struct {
	cp               HTTP01ChallengeSetter
	propagationDelay time.Duration
}

// NewLegoHTTP01Provider creates a lego HTTP-01 challenge provider backed by cp.
func NewLegoHTTP01Provider(cp HTTP01ChallengeSetter, opts ...HTTP01ProviderOption) *LegoHTTP01Provider {
	p := &LegoHTTP01Provider{
		cp:               cp,
		propagationDelay: DefaultHTTP01PropagationDelay,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	return p
}

func (p *LegoHTTP01Provider) Present(domain, token, keyAuth string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := p.cp.SetHTTP01Challenge(ctx, domain, token, keyAuth); err != nil {
		return fmt.Errorf("lego http01 present: %w", err)
	}
	if p.propagationDelay > 0 {
		timer := time.NewTimer(p.propagationDelay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return fmt.Errorf("lego http01 propagation wait: %w", ctx.Err())
		}
	}
	return nil
}

func (p *LegoHTTP01Provider) CleanUp(domain, token, _ string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := p.cp.CleanupHTTP01Challenge(ctx, domain, token); err != nil {
		return fmt.Errorf("lego http01 cleanup: %w", err)
	}
	return nil
}
