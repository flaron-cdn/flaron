package cluster

import "testing"

func TestInternalAddrFromRaft(t *testing.T) {
	tests := []struct {
		name     string
		raftAddr string
		want     string
	}{
		{"standard", "10.0.0.1:4647", "10.0.0.1:4648"},
		{"custom port", "10.0.0.1:5000", "10.0.0.1:5001"},
		{"ipv6", "[::1]:4647", "[::1]:4648"},
		{"no port", "10.0.0.1", "10.0.0.1"},
		{"empty", "", ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := InternalAddrFromRaft(tc.raftAddr)
			if got != tc.want {
				t.Errorf("InternalAddrFromRaft(%q) = %q, want %q", tc.raftAddr, got, tc.want)
			}
		})
	}
}
