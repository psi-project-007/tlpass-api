package store

import (
	"context"
	"errors"
	"testing"
)

// TPASS-145: one change at a time per account (a stale pending slot is replaced), and each
// later step only acts on its own slot. Fake data only.
func TestMasterStoreContract(t *testing.T) {
	ctx := context.Background()
	basis := MasterBasis{KDF: DefaultKDF, Master: "old"}
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if err := s.SetPendingMaster(ctx, "mp1", "new", "auth-new", "t10", "t09", basis); !errors.Is(err, ErrNotFound) {
				t.Fatalf("no profile: %v", err)
			}
			if err := s.ClearPendingMaster(ctx, "mp1", ""); err != nil {
				t.Fatalf("clear without profile: %v", err)
			}
			if err := s.CreateSignup(ctx, "mp1", "mpe1", "2026-12-18T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			if err := s.SetPendingMaster(ctx, "mp1", "new", "auth-new", "t10", "t09", basis); !errors.Is(err, ErrNotFound) {
				t.Fatalf("before setup: %v", err)
			}
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: "old", Recovery: "r"}, RecoveryVerifierHash: "h",
				Settings: DefaultSettings, CreatedAt: "2026-12-18T10:00:00Z"}
			if err := s.CreateProfile(ctx, "mp1", "mpe1", p); err != nil {
				t.Fatal(err)
			}
			if err := s.PromotePendingMaster(ctx, "mp1", ""); !errors.Is(err, ErrNotFound) {
				t.Fatalf("promote with nothing pending: %v", err)
			}
			if err := s.SetPendingMaster(ctx, "mp1", "a", "auth-a", "t10", "t09", basis); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, "mp1"); got.Slots.MasterPending != "a" || got.MasterPendingSetAt != "t10" || got.MasterPendingAuth != "auth-a" || got.Slots.Master != "old" {
				t.Fatalf("pending %+v", got)
			}
			// A second change while the first is running is refused ...
			if err := s.SetPendingMaster(ctx, "mp1", "b", "auth-b", "t11", "t10", basis); !errors.Is(err, ErrExists) {
				t.Fatalf("overlapping change: %v", err)
			}
			// ... and steps naming another slot change nothing.
			if err := s.PromotePendingMaster(ctx, "mp1", "b"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("promote another slot: %v", err)
			}
			if err := s.ClearPendingMaster(ctx, "mp1", "b"); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, "mp1"); got.Slots.MasterPending != "a" {
				t.Fatalf("cleared another slot %+v", got)
			}
			// A pending slot older than staleBefore is from a change that stopped: replaced.
			if err := s.SetPendingMaster(ctx, "mp1", "c", "auth-c", "t20", "t19", basis); err != nil {
				t.Fatalf("stale pending: %v", err)
			}
			if err := s.ClearPendingMaster(ctx, "mp1", "c"); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, "mp1"); got.Slots.MasterPending != "" || got.MasterPendingSetAt != "" || got.MasterPendingAuth != "" || got.Slots.Master != "old" {
				t.Fatalf("cleared %+v", got)
			}
			if err := s.SetPendingMaster(ctx, "mp1", "d", "auth-d", "t30", "t29", basis); err != nil {
				t.Fatal(err)
			}
			if err := s.PromotePendingMaster(ctx, "mp1", "d"); err != nil {
				t.Fatal(err)
			}
			got, _ := s.GetProfile(ctx, "mp1")
			if got.Slots.Master != "d" || got.Slots.MasterPending != "" || got.MasterPendingSetAt != "" || got.MasterPendingAuth != "" || got.Slots.Recovery != "r" {
				t.Fatalf("promoted %+v", got)
			}
			if err := s.PromotePendingMaster(ctx, "mp1", "d"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("promote twice: %v", err)
			}
			// The promote marks the change unfinished with its Auth Hash, until its finish.
			if got.MasterUnfinishedAuth != "auth-d" {
				t.Fatalf("unfinished mark %q", got.MasterUnfinishedAuth)
			}
			if err := s.FinishMasterChange(ctx, "mp1", "auth-x"); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, "mp1"); got.MasterUnfinishedAuth != "auth-d" {
				t.Fatalf("another change's finish removed the mark: %+v", got)
			}
			for i := 0; i < 2; i++ {
				if err := s.FinishMasterChange(ctx, "mp1", "auth-d"); err != nil {
					t.Fatal(err)
				}
			}
			if got, _ := s.GetProfile(ctx, "mp1"); got.MasterUnfinishedAuth != "" {
				t.Fatalf("mark left: %+v", got)
			}
		})
	}
}
