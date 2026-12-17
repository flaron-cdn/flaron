package certstore_test

import (
	"bytes"
	"testing"

	"github.com/flaron-cdn/flaron/internal/certstore"
)

func TestStore_WildcardFallback_RFC6125(t *testing.T) {
	dir := t.TempDir()
	s, err := certstore.NewStore(dir, testKey())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	wildcardBundle := generateSelfSignedCert(t, "*.example.com")
	exactBundle := generateSelfSignedCert(t, "special.example.com")
	tldWildcard := generateSelfSignedCert(t, "*.com")

	if _, err := s.Put("*.example.com", wildcardBundle); err != nil {
		t.Fatalf("Put wildcard: %v", err)
	}
	if _, err := s.Put("special.example.com", exactBundle); err != nil {
		t.Fatalf("Put exact: %v", err)
	}
	if _, err := s.Put("*.com", tldWildcard); err == nil {
		t.Fatal("expected Put tld wildcard (*.com) to be rejected")
	}

	t.Run("single label subdomain matches wildcard", func(t *testing.T) {
		got, err := s.Get("foo.example.com")
		if err != nil {
			t.Fatalf("Get(foo.example.com): %v", err)
		}
		if !bytes.Equal(got.CertPEM, wildcardBundle.CertPEM) {
			t.Fatal("expected wildcard bundle for foo.example.com")
		}
		if _, err := s.GetTLSCertificate("foo.example.com"); err != nil {
			t.Fatalf("GetTLSCertificate(foo.example.com): %v", err)
		}
	})

	t.Run("case insensitive and trailing dot match", func(t *testing.T) {
		got, err := s.Get("BAR.Example.COM.")
		if err != nil {
			t.Fatalf("Get(BAR.Example.COM.): %v", err)
		}
		if !bytes.Equal(got.CertPEM, wildcardBundle.CertPEM) {
			t.Fatal("expected wildcard bundle for uppercase/trailing-dot host")
		}
	})

	t.Run("exact cert takes precedence over wildcard", func(t *testing.T) {
		got, err := s.Get("special.example.com")
		if err != nil {
			t.Fatalf("Get(special.example.com): %v", err)
		}
		if !bytes.Equal(got.CertPEM, exactBundle.CertPEM) {
			t.Fatal("expected exact cert to take precedence over wildcard")
		}
	})

	t.Run("multi-label subdomain does NOT match parent wildcard (RFC 6125)", func(t *testing.T) {
		if _, err := s.Get("a.b.example.com"); err != certstore.ErrNotFound {
			t.Fatalf("Get(a.b.example.com) = %v, want ErrNotFound", err)
		}
	})

	t.Run("apex domain does NOT match wildcard or TLD wildcard", func(t *testing.T) {
		if _, err := s.Get("example.com"); err != certstore.ErrNotFound {
			t.Fatalf("Get(example.com) = %v, want ErrNotFound", err)
		}
	})

	t.Run("empty left label does NOT match wildcard", func(t *testing.T) {
		if _, err := s.Get(".example.com"); err != certstore.ErrNotFound {
			t.Fatalf("Get(.example.com) = %v, want ErrNotFound", err)
		}
	})

	t.Run("persisted wildcard loads from disk and matches subdomain", func(t *testing.T) {
		s2, err := certstore.NewStore(dir, testKey())
		if err != nil {
			t.Fatalf("NewStore reload: %v", err)
		}
		if err := s2.LoadFromDisk(); err != nil {
			t.Fatalf("LoadFromDisk: %v", err)
		}
		got, err := s2.Get("reloaded.example.com")
		if err != nil {
			t.Fatalf("Get after LoadFromDisk: %v", err)
		}
		if !bytes.Equal(got.CertPEM, wildcardBundle.CertPEM) {
			t.Fatal("expected reloaded wildcard bundle")
		}
	})
}
