package config

import "testing"

func TestNormalizePeerIP_RejectsIPv4MappedClampingAndZeroPrefixes(t *testing.T) {
	bad := []string{
		"::ffff:192.0.2.1/64",
		"::ffff:192.0.2.1/95",
		"0.0.0.0/0",
		"::/0",
	}
	for _, raw := range bad {
		if _, _, err := NormalizePeerIP(raw); err == nil {
			t.Errorf("NormalizePeerIP(%q) succeeded, want error", raw)
		}
	}

	good := []string{
		"::ffff:192.0.2.1/128",
		"::ffff:192.0.2.0/120",
		"192.0.2.0/24",
		"2001:db8::/48",
	}
	for _, raw := range good {
		if _, _, err := NormalizePeerIP(raw); err != nil {
			t.Errorf("NormalizePeerIP(%q) failed: %v", raw, err)
		}
	}
}
