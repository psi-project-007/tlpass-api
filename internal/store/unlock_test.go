package store

import (
	"context"
	"errors"
	"testing"
)

// TestWrongUnlockContract: lockout.wrongUnlock counts up on the profile, also on a profile
// from before TLP-018 that has no lockout map, and resets to 0 (TPASS-174).
func TestWrongUnlockContract(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if _, err := s.AddWrongUnlock(ctx, "w1"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("no profile: %v", err)
			}
			if err := s.ResetWrongUnlock(ctx, "w1"); err != nil {
				t.Fatalf("reset without profile: %v", err)
			}
			if err := s.CreateSignup(ctx, "w1", "we1", "2026-12-18T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			// A sign-up without a vault has nothing to unlock.
			if _, err := s.AddWrongUnlock(ctx, "w1"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("before setup: %v", err)
			}
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: "m", Recovery: "r"}, RecoveryVerifierHash: "h",
				Settings: DefaultSettings, CreatedAt: "2026-12-18T10:00:00Z"}
			if err := s.CreateProfile(ctx, "w1", "we1", p); err != nil {
				t.Fatal(err)
			}
			if err := s.ResetWrongUnlock(ctx, "w1"); err != nil {
				t.Fatalf("reset before any count: %v", err)
			}
			for want := 1; want <= 3; want++ {
				if n, err := s.AddWrongUnlock(ctx, "w1"); err != nil || n != want {
					t.Fatalf("add %d: %d %v", want, n, err)
				}
			}
			if got, _ := s.GetProfile(ctx, "w1"); got.Lockout.WrongUnlock != 3 || got.Slots != p.Slots {
				t.Fatalf("profile %+v", got)
			}
			if err := s.ResetWrongUnlock(ctx, "w1"); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, "w1"); got.Lockout.WrongUnlock != 0 {
				t.Fatalf("after reset %+v", got.Lockout)
			}
			if n, err := s.AddWrongUnlock(ctx, "w1"); err != nil || n != 1 {
				t.Fatalf("after reset add: %d %v", n, err)
			}
		})
	}
}
