package backend

import (
	"net/netip"
	"strings"
	"testing"
)

func TestValidateBackendURL(t *testing.T) {
	bad := []string{
		"",
		"http://s3.example.com",
		"https://user:pass@s3.example.com",
		"https://localhost/dav",
		"https://sub.localhost/dav",
		"https://127.0.0.1/dav",
		"https://10.0.0.1/dav",
		"https://169.254.169.254/latest",
		"https://100.64.0.1/dav",
		"https://[::1]/dav",
		"https://s3.example.com:4648/api",
		"https://s3.example.com:4647/raft",
		"https://s3.example.com:7946/gossip",
		"https://s3.example.com/dav?x=1",
		"https://s3.example.com/dav#frag",
	}
	for _, u := range bad {
		if err := ValidateBackendURL(u); err == nil {
			t.Errorf("ValidateBackendURL(%q) unexpectedly succeeded", u)
		}
	}

	good := []string{
		"https://s3.example.com",
		"https://dav.example.com/root",
		"https://storage.example.com:8443/v1",
	}
	for _, u := range good {
		if err := ValidateBackendURL(u); err != nil {
			t.Errorf("ValidateBackendURL(%q) failed: %v", u, err)
		}
	}
}

func TestValidateS3BucketName(t *testing.T) {
	for _, bad := range []string{"", "a", "BadUpper", "a..b", "foo/bar", "foo@bar", "192.168.1.1", "-bad", "bad-"} {
		if err := ValidateS3BucketName(bad); err == nil {
			t.Errorf("ValidateS3BucketName(%q) unexpectedly succeeded", bad)
		}
	}
	for _, good := range []string{"backups", "my-bucket-123", "assets.v1"} {
		if err := ValidateS3BucketName(good); err != nil {
			t.Errorf("ValidateS3BucketName(%q) failed: %v", good, err)
		}
	}
}

func TestValidateAndEscapeKey(t *testing.T) {
	for _, bad := range []string{"", "/leading", "../escape", "a/../b", "a/./b", "a//b", "a\\b", "a\x00b"} {
		if _, err := ValidateAndEscapeKey(bad); err == nil {
			t.Errorf("ValidateAndEscapeKey(%q) unexpectedly succeeded", bad)
		}
	}
	got, err := ValidateAndEscapeKey("dir/file?q=1#frag@host")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.ContainsAny(got, "?#@") {
		t.Fatalf("expected metacharacters escaped, got %q", got)
	}
	if got != "dir/file%3Fq=1%23frag@host" && strings.Contains(got, "?") {
		t.Fatalf("unexpected escaping: %q", got)
	}
}

func TestIsBlockedSSRFAddr(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "100.64.0.1", "0.0.0.1", "224.0.0.1", "64:ff9b::10.0.0.1", "::ffff:127.0.0.1"} {
		if !isBlockedSSRFAddr(netip.MustParseAddr(ip)) {
			t.Errorf("expected %s blocked", ip)
		}
	}
	if isBlockedSSRFAddr(netip.MustParseAddr("93.184.216.34")) {
		t.Errorf("expected public IP allowed")
	}
}
