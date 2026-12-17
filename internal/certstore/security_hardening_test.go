package certstore_test

import (
	"testing"

	"github.com/flaron-cdn/flaron/internal/certstore"
)

func TestSecurity_ValidateDomainAndVerifyHostname(t *testing.T) {
	dir := t.TempDir()
	s, err := certstore.NewStore(dir, testKey())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Reject path traversal, underscore collision, and malformed domain names.
	badDomains := []string{
		"",
		"../etc/passwd",
		"foo/bar.com",
		`foo\bar.com`,
		"a_b.example.com",
		"*.com",
		"*.*.example.com",
		"-bad.example.com",
		"bad-.example.com",
		"has space.example.com",
	}
	validBundle := generateSelfSignedCert(t, "valid.example.com")
	for _, d := range badDomains {
		if _, err := s.Put(d, validBundle); err == nil {
			t.Errorf("Put(%q) unexpectedly succeeded", d)
		}
	}

	// Reject mismatched certificate SAN for domain.
	wrongBundle := generateSelfSignedCert(t, "other.example.com")
	if _, err := s.Put("target.example.com", wrongBundle); err == nil {
		t.Fatal("Put succeeded with certificate for wrong domain")
	}

	// Accept valid exact and wildcard domains with matching SANs.
	if _, err := s.Put("valid.example.com", validBundle); err != nil {
		t.Fatalf("Put valid exact domain failed: %v", err)
	}
	wcBundle := generateSelfSignedCert(t, "*.example.com")
	if _, err := s.Put("*.example.com", wcBundle); err != nil {
		t.Fatalf("Put valid wildcard domain failed: %v", err)
	}
}
