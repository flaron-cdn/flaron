package admin_test

import (
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
)

func TestAuditLog_RecordAndList(t *testing.T) {
	log := admin.NewAuditLog(1000)

	log.Record(admin.AuditEntry{
		User:     "alice",
		Action:   "login",
		SourceIP: "192.168.1.1",
		Result:   "success",
	})

	log.Record(admin.AuditEntry{
		User:     "bob",
		Action:   "login",
		SourceIP: "10.0.0.1",
		Result:   "failed",
	})

	entries := log.Entries()
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}

	if entries[0].User != "alice" {
		t.Errorf("entries[0].User = %q, want alice", entries[0].User)
	}
	if entries[1].Result != "failed" {
		t.Errorf("entries[1].Result = %q, want failed", entries[1].Result)
	}
}

func TestAuditLog_TimestampAutoSet(t *testing.T) {
	log := admin.NewAuditLog(1000)

	log.Record(admin.AuditEntry{
		User:   "alice",
		Action: "login",
		Result: "success",
	})

	entries := log.Entries()
	if entries[0].Timestamp.IsZero() {
		t.Error("timestamp should be auto-set")
	}
}

func TestAuditLog_LoginAttemptRecorded(t *testing.T) {
	svc, _, _ := newTestService(t)
	auditLog := admin.NewAuditLog(1000)
	svc.SetAuditLog(auditLog)

	_, _ = svc.Login("alice", "wrong-password-1234")

	entries := auditLog.Entries()
	if len(entries) == 0 {
		t.Fatal("login attempt should be recorded in audit log")
	}

	entry := entries[0]
	if entry.User != "alice" {
		t.Errorf("User = %q, want alice", entry.User)
	}
	if entry.Action != "login" {
		t.Errorf("Action = %q, want login", entry.Action)
	}
	if entry.Result != "failed" {
		t.Errorf("Result = %q, want failed", entry.Result)
	}
}

func TestAuditLog_SuccessfulLoginRecorded(t *testing.T) {
	svc, _, _ := newTestService(t)
	auditLog := admin.NewAuditLog(1000)
	svc.SetAuditLog(auditLog)

	_, _ = svc.Login("alice", "correct-password-12")

	entries := auditLog.Entries()
	if len(entries) == 0 {
		t.Fatal("successful login should be recorded in audit log")
	}

	entry := entries[0]
	if entry.Result != "success" {
		t.Errorf("Result = %q, want success", entry.Result)
	}
}

func TestAuditLog_MaxEntries(t *testing.T) {
	log := admin.NewAuditLog(3)

	for i := 0; i < 5; i++ {
		log.Record(admin.AuditEntry{User: "alice", Action: "test"})
	}

	entries := log.Entries()
	if len(entries) > 3 {
		t.Fatalf("expected max 3 entries, got %d", len(entries))
	}
}
