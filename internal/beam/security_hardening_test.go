package beam

import (
	"net/netip"
	"testing"
)

func TestSecurity_IsBlockedAddr(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.0.1",
		"169.254.169.254",
		"100.64.0.1",
		"100.100.100.200",
		"0.0.0.0",
		"0.1.2.3",
		"198.18.0.1",
		"224.0.0.1",
		"240.0.0.1",
		"::1",
		"fe80::1",
		"fe80::1%eth0",
		"fc00::1",
		"ff02::1",
		"64:ff9b::127.0.0.1",
		"64:ff9b:1::10.0.0.1",
		"::ffff:100.64.0.1",
	}
	for _, s := range blocked {
		addr := netip.MustParseAddr(s)
		if !isBlockedAddr(addr) {
			t.Errorf("expected %s to be blocked", s)
		}
	}
	if isBlockedAddr(netip.MustParseAddr("93.184.216.34")) {
		t.Error("expected public IP 93.184.216.34 to be allowed")
	}
	if !isBlockedIP(nil) {
		t.Error("expected nil net.IP to fail closed")
	}
}
