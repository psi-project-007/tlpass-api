package store

import (
	"context"
	"errors"
	"testing"
)

// TPASS-145: the pending master slot moves to slots.master only after it is marked as held
// by Cognito; clearing removes it and its mark. Fake data only.
func TestMasterStoreContract(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if err := s.SetPendingMaster(ctx, "mp1", "new"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("no profile: %v", err)
			}
			if err := s.ClearPendingMaster(ctx, "mp1"); err != nil {
				t.Fatalf("clear without profile: %v", err)
			}
			if err := s.CreateSignup(ctx, "mp1", "mpe1", "2026-12-18T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			if err := s.SetPendingMaster(ctx, "mp1", "new"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("before setup: %v", err)
			}
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: "old", Recovery: "r"}, RecoveryVerifierHash: "h",
				Settings: DefaultSettings, CreatedAt: "2026-12-18T10:00:00Z"}
			if err := s.CreateProfile(ctx, "mp1", "mpe1", p); err != nil {
				t.Fatal(err)
			}
			if err := s.MarkPendingInCognito(ctx, "mp1", "t1"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("mark with nothing pending: %v", err)
			}
			if err := s.SetPendingMaster(ctx, "mp1", "new"); err != nil {
				t.Fatal(err)
			}
			if err := s.PromotePendingMaster(ctx, "mp1"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("promote unmarked: %v", err)
			}
			if err := s.MarkPendingInCognito(ctx, "mp1", "t1"); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, "mp1"); got.Slots.MasterPending != "new" || got.MasterPendingSetAt != "t1" || got.Slots.Master != "old" {
				t.Fatalf("marked %+v", got)
			}
			// A new change replaces the pending slot and drops the old mark.
			if err := s.SetPendingMaster(ctx, "mp1", "newer"); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, "mp1"); got.Slots.MasterPending != "newer" || got.MasterPendingSetAt != "" {
				t.Fatalf("replaced %+v", got)
			}
			if err := s.ClearPendingMaster(ctx, "mp1"); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, "mp1"); got.Slots.MasterPending != "" || got.Slots.Master != "old" {
				t.Fatalf("cleared %+v", got)
			}
			if err := s.SetPendingMaster(ctx, "mp1", "newest"); err != nil {
				t.Fatal(err)
			}
			if err := s.MarkPendingInCognito(ctx, "mp1", "t2"); err != nil {
				t.Fatal(err)
			}
			if err := s.PromotePendingMaster(ctx, "mp1"); err != nil {
				t.Fatal(err)
			}
			got, _ := s.GetProfile(ctx, "mp1")
			if got.Slots.Master != "newest" || got.Slots.MasterPending != "" || got.MasterPendingSetAt != "" || got.Slots.Recovery != "r" {
				t.Fatalf("promoted %+v", got)
			}
			if err := s.PromotePendingMaster(ctx, "mp1"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("promote twice: %v", err)
			}
		})
	}
}
