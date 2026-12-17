package acme

import (
	"context"
	"fmt"
	"time"

	"github.com/go-acme/lego/v4/challenge/dns01"
)

// ChallengeSetter publishes and cleans up ACME DNS-01 TXT challenge records.
// Implemented by both *RaftChallengeProvider and *RelayingChallengeProvider.
type ChallengeSetter interface {
	SetChallenge(ctx context.Context, domain, token, keyAuth string) error
	CleanupChallenge(ctx context.Context, domain, token, value string) error
}

// LegoDNSProvider adapts ChallengeSetter to the lego challenge.Provider
// and challenge.ProviderTimeout interfaces for DNS-01 challenges.
type LegoDNSProvider struct {
	cp ChallengeSetter
}

func NewLegoDNSProvider(cp ChallengeSetter) *LegoDNSProvider {
	return &LegoDNSProvider{cp: cp}
}

func (p *LegoDNSProvider) Present(domain, token, keyAuth string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// RFC 8555 §8.4: DNS-01 TXT value is base64url(sha256(keyAuth)).
	info := dns01.GetChallengeInfo(domain, keyAuth)
	if err := p.cp.SetChallenge(ctx, domain, token, info.Value); err != nil {
		return fmt.Errorf("lego present: %w", err)
	}
	return nil
}

func (p *LegoDNSProvider) CleanUp(domain, token, keyAuth string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	info := dns01.GetChallengeInfo(domain, keyAuth)
	if err := p.cp.CleanupChallenge(ctx, domain, token, info.Value); err != nil {
		return fmt.Errorf("lego cleanup: %w", err)
	}
	return nil
}

func (p *LegoDNSProvider) Timeout() (timeout, interval time.Duration) {
	return 2 * time.Minute, 5 * time.Second
}
