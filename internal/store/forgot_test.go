package store

import (
	"context"
	"errors"
	"testing"
)

// TPASS-221, TPASS-223: the RECOVERY record is written only from the version read, deleted
// once, and completing a recovery stores the new master slot and KDF on the profile and the
// prelogin record and asks for a new recovery key. Fake data.
func TestRecoveryRecordContract(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if _, err := s.GetRecovery(ctx, "rc1"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("no record: %v", err)
			}
			r := Recovery{EmailHash: "rce1", CodeHash: "c1", SentAt: "2026-12-19T10:00:00Z", TTL: 1}
			if err := s.PutRecovery(ctx, "rc1", 0, r); err != nil {
				t.Fatal(err)
			}
			if err := s.PutRecovery(ctx, "rc1", 0, r); !errors.Is(err, ErrConflict) {
				t.Fatalf("second first write: %v", err)
			}
			got, err := s.GetRecovery(ctx, "rc1")
			if err != nil || got.Version != 1 || got.CodeHash != "c1" || got.EmailHash != "rce1" {
				t.Fatalf("read %+v %v", got, err)
			}
			next := got
			next.CodeHash, next.TokenHash, next.MFAProven = "", "t1", true
			if err := s.PutRecovery(ctx, "rc1", 1, next); err != nil {
				t.Fatal(err)
			}
			if err := s.PutRecovery(ctx, "rc1", 1, next); !errors.Is(err, ErrConflict) {
				t.Fatalf("stale write: %v", err)
			}
			if got, _ := s.GetRecovery(ctx, "rc1"); got.Version != 2 || got.CodeHash != "" || got.TokenHash != "t1" || !got.MFAProven {
				t.Fatalf("after update %+v", got)
			}
			if err := s.DeleteRecovery(ctx, "rc1", 1); !errors.Is(err, ErrConflict) {
				t.Fatalf("stale delete: %v", err)
			}
			if err := s.DeleteRecovery(ctx, "rc1", 2); err != nil {
				t.Fatal(err)
			}
			if err := s.DeleteRecovery(ctx, "rc1", 2); !errors.Is(err, ErrConflict) {
				t.Fatalf("second delete: %v", err)
			}

			newKDF := KDF{Type: "argon2id", Memory: 128, Iterations: 4, Parallelism: 4}
			if err := s.SetRecoveredMaster(ctx, "rc1", "rce1", RecoveredMaster{KDF: newKDF, MasterSlot: "m2"}); !errors.Is(err, ErrNotFound) {
				t.Fatalf("no vault: %v", err)
			}
			if err := s.CreateSignup(ctx, "rc1", "rce1", "2026-12-19T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: "m1", Recovery: "r1"}, RecoveryVerifierHash: "h",
				Settings: DefaultSettings, CreatedAt: "2026-12-19T10:00:00Z"}
			if err := s.CreateProfile(ctx, "rc1", "rce1", p); err != nil {
				t.Fatal(err)
			}
			if err := s.ConfirmRecovery(ctx, "rc1", "2026-12-19T10:01:00Z"); err != nil {
				t.Fatal(err)
			}
			if err := s.SetPendingMaster(ctx, "rc1", "pending", "", "2026-12-19T10:02:00Z", "2026-12-19T10:01:00Z", MasterBasis{KDF: DefaultKDF, Master: "m1"}); err != nil {
				t.Fatal(err)
			}
			// A change whose pending slot is newer than StaleBefore may still write Cognito: the
			// recovery waits. A stale one is removed.
			if err := s.SetRecoveredMaster(ctx, "rc1", "rce1", RecoveredMaster{KDF: newKDF, MasterSlot: "m2", StaleBefore: "2026-12-19T10:01:30Z"}); !errors.Is(err, ErrExists) {
				t.Fatalf("over a running change: %v", err)
			}
			if err := s.SetRecoveredMaster(ctx, "rc1", "rce1", RecoveredMaster{KDF: newKDF, MasterSlot: "m2", StaleBefore: "2026-12-19T10:03:00Z"}); err != nil {
				t.Fatal(err)
			}
			got2, err := s.GetProfile(ctx, "rc1")
			if err != nil || got2.Slots.Master != "m2" || got2.Slots.Recovery != "r1" || got2.Slots.MasterPending != "" ||
				got2.MasterPendingSetAt != "" || got2.RecoveryConfirmedAt != "" || got2.KDF != newKDF {
				t.Fatalf("profile %+v %v", got2, err)
			}
			if k, err := s.GetPrelogin(ctx, "rce1"); err != nil || k != newKDF {
				t.Fatalf("prelogin %+v %v", k, err)
			}
			// A change checked against the profile from before the recovery stops.
			if err := s.SetPendingMaster(ctx, "rc1", "p1", "", "2026-12-19T10:03:30Z", "2026-12-19T10:02:30Z", MasterBasis{KDF: DefaultKDF, Master: "m1"}); !errors.Is(err, ErrConflict) {
				t.Fatalf("change from before the recovery: %v", err)
			}
			if got, _ := s.GetProfile(ctx, "rc1"); got.Slots.MasterPending != "" {
				t.Fatalf("stale change stored its slot: %+v", got)
			}
			// While a completion holds a live claim, no master password change starts; once the
			// claimed token has expired, one may.
			claimed := r
			claimed.CompletingHash = "payload"
			claimed.TokenExpiresAt = "2026-12-19T11:00:00Z"
			if err := s.PutRecovery(ctx, "rc1", 0, claimed); err != nil {
				t.Fatal(err)
			}
			if err := s.SetPendingMaster(ctx, "rc1", "p2", "", "2026-12-19T10:04:00Z", "2026-12-19T10:03:00Z", MasterBasis{KDF: newKDF, Master: "m2"}); !errors.Is(err, ErrExists) {
				t.Fatalf("change beside a claimed recovery: %v", err)
			}
			expired := claimed
			expired.TokenExpiresAt = "2026-12-19T10:03:59Z"
			if err := s.PutRecovery(ctx, "rc1", 1, expired); err != nil {
				t.Fatal(err)
			}
			if err := s.SetPendingMaster(ctx, "rc1", "p2", "", "2026-12-19T10:04:00Z", "2026-12-19T10:03:00Z", MasterBasis{KDF: newKDF, Master: "m2"}); err != nil {
				t.Fatalf("change after the claim expired: %v", err)
			}
			if err := s.DeleteAccountData(ctx, "rc1", "rce1"); err != nil {
				t.Fatal(err)
			}
			if _, err := s.GetRecovery(ctx, "rc1"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("recovery record after account deletion: %v", err)
			}
		})
	}
}

// Codex (api #25): replacing the recovery key deletes the recovery attempt in the same write,
// unless a completion has claimed it (ErrExists, nothing changed).
func TestReplaceRecoveryEndsTheAttempt(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if err := s.CreateSignup(ctx, "rr1", "rre1", "2026-12-19T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: "m", Recovery: "r"}, RecoveryVerifierHash: "h",
				Settings: DefaultSettings, CreatedAt: "2026-12-19T10:00:00Z"}
			if err := s.CreateProfile(ctx, "rr1", "rre1", p); err != nil {
				t.Fatal(err)
			}
			if err := s.ReplaceRecovery(ctx, "rr1", "r2", "h2"); err != nil {
				t.Fatalf("no attempt: %v", err)
			}
			r := Recovery{EmailHash: "rre1", TokenHash: "t1", MFAProven: true, SentAt: "2026-12-19T10:00:00Z", TTL: 1}
			if err := s.PutRecovery(ctx, "rr1", 0, r); err != nil {
				t.Fatal(err)
			}
			if err := s.ReplaceRecovery(ctx, "rr1", "r3", "h3"); err != nil {
				t.Fatal(err)
			}
			if _, err := s.GetRecovery(ctx, "rr1"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("attempt kept: %v", err)
			}
			r.CompletingHash = "payload"
			if err := s.PutRecovery(ctx, "rr1", 0, r); err != nil {
				t.Fatal(err)
			}
			if err := s.ReplaceRecovery(ctx, "rr1", "r4", "h4"); !errors.Is(err, ErrExists) {
				t.Fatalf("claimed completion: %v", err)
			}
			if got, _ := s.GetProfile(ctx, "rr1"); got.Slots.Recovery != "r3" || got.RecoveryVerifierHash != "h3" {
				t.Fatalf("changed anyway: %+v", got)
			}
			if _, err := s.GetRecovery(ctx, "rr1"); err != nil {
				t.Fatalf("claimed attempt removed: %v", err)
			}
		})
	}
}
