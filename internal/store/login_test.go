package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestLoginLockoutContract: the sign-in count works on a sign-up record without a lockout
// map, a window runs 15 minutes, only one attempt starts a lock, a lock refuses counting
// until it ends, and the check flag and count clear separately (TPASS-139).
func TestLoginLockoutContract(t *testing.T) {
	ctx := context.Background()
	const (
		t0     = "2026-12-18T10:00:00Z"
		t1     = "2026-12-18T10:01:00Z"
		before = "2026-12-18T09:45:00Z" // window start for an attempt at t0
		until  = "2026-12-18T10:16:00Z"
	)
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if _, err := s.GetLoginLockout(ctx, "l1"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("no account: %v", err)
			}
			if _, err := s.CountLogin(ctx, "l1", t0, before); !errors.Is(err, ErrNotFound) {
				t.Fatalf("count without account: %v", err)
			}
			if err := s.ResetLogins(ctx, "l1"); err != nil {
				t.Fatalf("reset without account: %v", err)
			}
			if err := s.CreateSignup(ctx, "l1", "le1", t0, Verification{}); err != nil {
				t.Fatal(err)
			}
			if l, err := s.GetLoginLockout(ctx, "l1"); err != nil || l.Attempts != 0 || len(l.Failures) != 0 || l.LockedUntil != "" || l.CaptchaRequired {
				t.Fatalf("fresh %+v %v", l, err)
			}
			for want := 1; want <= 6; want++ {
				if n, err := s.CountLogin(ctx, "l1", t0, before); err != nil || n != want {
					t.Fatalf("count %d: %d %v", want, n, err)
				}
			}
			// All six were at t0: 15 minutes later they have left the window.
			if n, err := s.CountLogin(ctx, "l1", "2026-12-18T10:15:00Z", t0); err != nil || n != 1 {
				t.Fatalf("new window: %d %v", n, err)
			}
			if started, err := s.StartLoginLock(ctx, "l1", t0, until, 5); err != nil || started {
				t.Fatalf("lock at a count of 1: %v %v", started, err)
			}
			for i := 0; i < 5; i++ {
				_, _ = s.CountLogin(ctx, "l1", t1, before)
			}
			if started, err := s.StartLoginLock(ctx, "l1", t1, until, 5); err != nil || !started {
				t.Fatalf("lock: %v %v", started, err)
			}
			if started, _ := s.StartLoginLock(ctx, "l1", t1, until, 5); started {
				t.Fatal("a second attempt started the same lock")
			}
			l, _ := s.GetLoginLockout(ctx, "l1")
			if l.LockedUntil != until || !l.CaptchaRequired || l.Attempts != 0 || len(l.Failures) != 0 {
				t.Fatalf("locked %+v", l)
			}
			if _, err := s.CountLogin(ctx, "l1", "2026-12-18T10:15:59Z", before); !errors.Is(err, ErrLocked) {
				t.Fatalf("count during the lock: %v", err)
			}
			// At its end the lock no longer refuses; the check flag stays until a check passes.
			if n, err := s.CountLogin(ctx, "l1", until, before); err != nil || n != 1 {
				t.Fatalf("count after the lock: %d %v", n, err)
			}
			if err := s.ResetLogins(ctx, "l1"); err != nil {
				t.Fatal(err)
			}
			if l, _ := s.GetLoginLockout(ctx, "l1"); l.Attempts != 0 || !l.CaptchaRequired || l.LockedUntil != until {
				t.Fatalf("after reset %+v", l)
			}
			// A check passed against an older lock leaves the flag of the current one.
			if cleared, err := s.PassLoginCheck(ctx, "l1", "2026-12-18T09:00:00Z"); err != nil || cleared {
				t.Fatalf("check for an older lock: %v %v", cleared, err)
			}
			if l, _ := s.GetLoginLockout(ctx, "l1"); !l.CaptchaRequired {
				t.Fatalf("older check cleared the flag %+v", l)
			}
			if cleared, err := s.PassLoginCheck(ctx, "l1", until); err != nil || !cleared {
				t.Fatalf("check: %v %v", cleared, err)
			}
			if cleared, _ := s.PassLoginCheck(ctx, "l1", until); cleared {
				t.Fatal("a second check cleared an absent flag")
			}
			if l, _ := s.GetLoginLockout(ctx, "l1"); l.CaptchaRequired {
				t.Fatalf("after check %+v", l)
			}
			// The wrong-unlock count in the same map is untouched.
			if err := s.CreateProfile(ctx, "l1", "le1", Profile{KDF: DefaultKDF, Slots: Slots{Master: "m", Recovery: "r"},
				RecoveryVerifierHash: "h", Settings: DefaultSettings, CreatedAt: t0}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.AddWrongUnlock(ctx, "l1", "attempt-login-1", nil); err != nil {
				t.Fatal(err)
			}
			if n, err := s.CountLogin(ctx, "l1", "2026-12-18T11:00:00Z", "2026-12-18T10:45:00Z"); err != nil || n != 1 {
				t.Fatalf("count with a wrong-unlock count: %d %v", n, err)
			}
			if p, _ := s.GetProfile(ctx, "l1"); p.Lockout.WrongUnlock != 1 {
				t.Fatalf("wrong-unlock count %+v", p.Lockout)
			}
		})
	}
}

// TestLoginWindowSlides: the count is the failures of the last 15 minutes, not of a window
// fixed at the first one. Failures at minutes 0, 10, 11, 12, 16 and 17 count 1, 2, 3, 4, 4
// (minute 0 has left) and 5 (TPASS-139 AC2, review of api #20).
func TestLoginWindowSlides(t *testing.T) {
	ctx := context.Background()
	at := func(min int) string { return time.Date(2026, 12, 18, 10, min, 0, 0, time.UTC).Format(time.RFC3339) }
	from := func(min int) string {
		return time.Date(2026, 12, 18, 10, min, 0, 0, time.UTC).Add(-15 * time.Minute).Format(time.RFC3339)
	}
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if err := s.CreateSignup(ctx, "w1", "we1", at(0), Verification{}); err != nil {
				t.Fatal(err)
			}
			for i, c := range []struct{ min, want int }{{0, 1}, {10, 2}, {11, 3}, {12, 4}, {16, 4}, {17, 5}} {
				if n, err := s.CountLogin(ctx, "w1", at(c.min), from(c.min)); err != nil || n != c.want {
					t.Fatalf("failure %d at minute %d: %d %v, want %d", i+1, c.min, n, err, c.want)
				}
			}
			if l, _ := s.GetLoginLockout(ctx, "w1"); len(l.Failures) != 5 || l.Failures[0] != at(10) {
				t.Fatalf("failures %v", l.Failures)
			}
			// A successful sign-in empties the window.
			if err := s.ResetLogins(ctx, "w1"); err != nil {
				t.Fatal(err)
			}
			if n, err := s.CountLogin(ctx, "w1", at(18), from(18)); err != nil || n != 1 {
				t.Fatalf("after reset: %d %v", n, err)
			}
		})
	}
}
