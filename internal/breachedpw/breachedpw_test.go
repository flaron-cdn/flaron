package breachedpw

import (
	"testing"
)

func TestIsBreached_KnownPasswords(t *testing.T) {
	tests := []struct {
		password string
		want     bool
	}{
		{"password", true},
		{"123456", true},
		{"qwerty", true},
		{"letmein", true},
		{"iloveyou", true},
	}
	for _, tc := range tests {
		t.Run(tc.password, func(t *testing.T) {
			if got := IsBreached(tc.password); got != tc.want {
				t.Errorf("IsBreached(%q) = %v, want %v", tc.password, got, tc.want)
			}
		})
	}
}

func TestIsBreached_StrongPassword(t *testing.T) {
	if IsBreached("xK9#mQ2$vL7@nP4!wR8") {
		t.Error("strong random password should not be breached")
	}
}

func TestIsBreached_CaseInsensitive(t *testing.T) {
	if !IsBreached("PASSWORD") {
		t.Error("breach check should be case-insensitive")
	}
	if !IsBreached("Password") {
		t.Error("breach check should be case-insensitive")
	}
}

func TestListSize(t *testing.T) {
	if Size() == 0 {
		t.Fatal("breached password list is empty")
	}
	if Size() < 10000 {
		t.Errorf("expected at least 10000 passwords, got %d", Size())
	}
}
