package store

import (
	"context"
	"errors"
	"testing"
)

// TPASS-230 AC2: one write replaces the recovery slot and the verifier hash and clears the
// confirmation; the master slot, KDF and settings stay. Memory and DynamoDB (moto) alike.
func TestReplaceRecoveryContract(t *testing.T) {
	const (
		user    = "11111111-aaaa-4aaa-8aaa-111111111111"
		oldSlot = "v1.AAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAA"
		newSlot = "v1.DDDDDDDDDDDDDDDD.DDDDDDDDDDDDDDDDDDDDDDDD"
		master  = "v1.MMMMMMMMMMMMMMMM.MMMMMMMMMMMMMMMMMMMMMMMM"
	)
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			if err := s.ReplaceRecovery(ctx, user, newSlot, "new-hash"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("no profile: %v", err)
			}
			hash := EmailHash("demo@example.test")
			if err := s.CreateSignup(ctx, user, hash, "2026-12-18T09:00:00Z", Verification{CodeHash: "h"}); err != nil {
				t.Fatal(err)
			}
			if err := s.ReplaceRecovery(ctx, user, newSlot, "new-hash"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("sign-up only, no vault: %v", err)
			}
			if err := s.ConfirmRecoveryKey(ctx, user, "old-hash", "2026-12-18T09:01:00Z"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("confirm with no vault: %v", err)
			}
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: master, Recovery: oldSlot}, RecoveryVerifierHash: "old-hash", Settings: DefaultSettings, CreatedAt: "2026-12-18T09:00:00Z"}
			if err := s.CreateProfile(ctx, user, hash, p); err != nil {
				t.Fatal(err)
			}
			// Before any new key, an unnamed confirmation (older portal) is the sign-up key's.
			if err := s.ConfirmRecoveryKey(ctx, user, "", "2026-12-18T09:05:00Z"); err != nil {
				t.Fatal(err)
			}
			if err := s.ReplaceRecovery(ctx, user, newSlot, "new-hash"); err != nil {
				t.Fatal(err)
			}
			got, err := s.GetProfile(ctx, user)
			if err != nil {
				t.Fatal(err)
			}
			if got.Slots.Recovery != newSlot || got.RecoveryVerifierHash != "new-hash" || got.RecoveryConfirmedAt != "" {
				t.Errorf("not replaced: %+v", got)
			}
			if got.Slots.Master != master || got.KDF != DefaultKDF || got.Settings != DefaultSettings {
				t.Errorf("other fields changed: %+v", got)
			}
			// A confirmation of the replaced words leaves the new key unconfirmed (TLP-040).
			for _, stale := range []string{"old-hash", ""} {
				if err := s.ConfirmRecoveryKey(ctx, user, stale, "2026-12-18T09:10:00Z"); !errors.Is(err, ErrConflict) {
					t.Fatalf("stale confirm %q: %v", stale, err)
				}
			}
			if got, _ := s.GetProfile(ctx, user); got.RecoveryConfirmedAt != "" {
				t.Fatalf("stale confirm set %q", got.RecoveryConfirmedAt)
			}
			if err := s.ConfirmRecoveryKey(ctx, user, "new-hash", "2026-12-18T09:11:00Z"); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, user); got.RecoveryConfirmedAt != "2026-12-18T09:11:00Z" {
				t.Fatalf("confirm set %q", got.RecoveryConfirmedAt)
			}
		})
	}
}
