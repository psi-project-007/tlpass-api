package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// TPASS-233: a start-over deletes every entry and the vault's keys but keeps the account, so
// the same account can set up a fresh vault; running it again finishes nothing more. Fake data.
func TestStartOverContract(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if err := s.StartOver(ctx, "so0"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("no account: %v", err)
			}
			if err := s.CreateSignup(ctx, "so1", "soe1", "2026-12-19T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: "m", Recovery: "r"}, RecoveryVerifierHash: "h",
				Settings: DefaultSettings, CreatedAt: "2026-12-19T10:00:00Z"}
			if err := s.CreateProfile(ctx, "so1", "soe1", p); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 30; i++ { // more than one batch of 25
				it := Item{ID: fmt.Sprintf("i%02d", i), Data: "d", Priority: "low", LastChangedAt: "2026-12-19T10:00:00Z", Version: 1, UpdatedAt: "t"}
				if err := s.CreateItem(ctx, "so1", it); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.CreateSession(ctx, "so1", Session{ID: "sess1", CreatedAt: "2026-12-19T10:00:00Z"}); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateSignup(ctx, "so2", "soe2", "2026-12-19T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateItem(ctx, "so2", Item{ID: "x", Data: "d", Priority: "low", LastChangedAt: "t", Version: 1, UpdatedAt: "t"}); err != nil {
				t.Fatal(err)
			}

			for run := 0; run < 2; run++ {
				if err := s.StartOver(ctx, "so1"); err != nil {
					t.Fatalf("run %d: %v", run, err)
				}
			}
			if _, err := s.GetProfile(ctx, "so1"); !errors.Is(err, ErrNotFound) {
				t.Errorf("vault left: %v", err)
			}
			if items, err := s.ListItems(ctx, "so1"); err != nil || len(items) != 0 {
				t.Errorf("items %d %v", len(items), err)
			}
			if _, err := s.GetPrelogin(ctx, "soe1"); err != nil {
				t.Errorf("the email still logs in to the account: %v", err)
			}
			if items, _ := s.ListItems(ctx, "so2"); len(items) != 1 {
				t.Errorf("other account touched: %d", len(items))
			}
			// A fresh vault for the same account.
			p.Slots, p.RecoveryVerifierHash = Slots{Master: "m2", Recovery: "r2"}, "h2"
			if err := s.CreateProfile(ctx, "so1", "soe1", p); err != nil {
				t.Fatalf("fresh vault: %v", err)
			}
			if got, err := s.GetProfile(ctx, "so1"); err != nil || got.Slots.Master != "m2" || got.RecoveryVerifierHash != "h2" {
				t.Errorf("fresh vault %+v %v", got, err)
			}
		})
	}
}
