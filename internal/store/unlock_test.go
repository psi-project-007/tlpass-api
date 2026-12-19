package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

var attemptSeq int

func nextID() string { attemptSeq++; return fmt.Sprintf("attempt-%d", attemptSeq) }

// TestWrongUnlockContract: lockout.wrongUnlock counts up on the profile, also on a profile
// from before TLP-018 that has no lockout map, and resets to 0 (TPASS-174).
func TestWrongUnlockContract(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if _, err := s.AddWrongUnlock(ctx, "w1", nextID(), nil); !errors.Is(err, ErrNotFound) {
				t.Fatalf("no profile: %v", err)
			}
			if err := s.ResetWrongUnlock(ctx, "w1", nextID(), at); err != nil {
				t.Fatalf("reset without profile: %v", err)
			}
			if err := s.CreateSignup(ctx, "w1", "we1", "2026-12-18T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			// A sign-up without a vault has nothing to unlock.
			if _, err := s.AddWrongUnlock(ctx, "w1", nextID(), nil); !errors.Is(err, ErrNotFound) {
				t.Fatalf("before setup: %v", err)
			}
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: "m", Recovery: "r"}, RecoveryVerifierHash: "h",
				Settings: DefaultSettings, CreatedAt: "2026-12-18T10:00:00Z"}
			if err := s.CreateProfile(ctx, "w1", "we1", p); err != nil {
				t.Fatal(err)
			}
			if err := s.ResetWrongUnlock(ctx, "w1", nextID(), at); err != nil {
				t.Fatalf("reset before any count: %v", err)
			}
			for want := 1; want <= 3; want++ {
				if n, err := s.AddWrongUnlock(ctx, "w1", nextID(), nil); err != nil || n != want {
					t.Fatalf("add %d: %d %v", want, n, err)
				}
			}
			if got, _ := s.GetProfile(ctx, "w1"); got.Lockout.WrongUnlock != 3 || got.Slots != p.Slots {
				t.Fatalf("profile %+v", got)
			}
			if err := s.ResetWrongUnlock(ctx, "w1", nextID(), at); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, "w1"); got.Lockout.WrongUnlock != 0 {
				t.Fatalf("after reset %+v", got.Lockout)
			}
			again := nextID()
			if n, err := s.AddWrongUnlock(ctx, "w1", again, nil); err != nil || n != 1 {
				t.Fatalf("after reset add: %d %v", n, err)
			}
			// The same attempt again (a resent report) is not counted.
			if n, err := s.AddWrongUnlock(ctx, "w1", again, nil); err != nil || n != 1 {
				t.Fatalf("resent attempt: %d %v", n, err)
			}
			if n, err := s.AddWrongUnlock(ctx, "w1", nextID(), nil); err != nil || n != 2 {
				t.Fatalf("next attempt: %d %v", n, err)
			}
			if got, _ := s.GetProfile(ctx, "w1"); len(got.Lockout.WrongUnlockIDs) != 2 {
				t.Fatalf("ids %v", got.Lockout.WrongUnlockIDs)
			}
		})
	}
}

// A reset sent again (its answer was lost) changes nothing: wrong passwords counted after it
// stay counted. A reset applied while there was no count is remembered too.
func TestResentResetIsAppliedOnce(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: "m", Recovery: "r"}, RecoveryVerifierHash: "h",
				Settings: DefaultSettings, CreatedAt: "2026-12-18T10:00:00Z"}
			if err := s.CreateSignup(ctx, "w3", "we3", "2026-12-18T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateProfile(ctx, "w3", "we3", p); err != nil {
				t.Fatal(err)
			}
			early := nextID()
			if err := s.ResetWrongUnlock(ctx, "w3", early, at); err != nil { // no count yet
				t.Fatal(err)
			}
			if _, err := s.AddWrongUnlock(ctx, "w3", nextID(), nil); err != nil {
				t.Fatal(err)
			}
			reset := nextID()
			if err := s.ResetWrongUnlock(ctx, "w3", reset, at); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 4; i++ {
				if _, err := s.AddWrongUnlock(ctx, "w3", nextID(), nil); err != nil {
					t.Fatal(err)
				}
			}
			for _, id := range []string{reset, early} {
				if err := s.ResetWrongUnlock(ctx, "w3", id, at.Add(time.Minute)); err != nil {
					t.Fatal(err)
				}
				if got, _ := s.GetProfile(ctx, "w3"); got.Lockout.WrongUnlock != 4 {
					t.Fatalf("resent reset %s cleared the count: %+v", id, got.Lockout)
				}
			}
			if err := s.ResetWrongUnlock(ctx, "w3", nextID(), at); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, "w3"); got.Lockout.WrongUnlock != 0 {
				t.Fatalf("new reset %+v", got.Lockout)
			}
		})
	}
}

// EndWrongUnlocks resets the count and deletes the session together; other sessions stay.
func TestEndWrongUnlocksContract(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if err := s.EndWrongUnlocks(ctx, "w2", "s1", nil); !errors.Is(err, ErrNotFound) {
				t.Fatalf("no profile: %v", err)
			}
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: "m", Recovery: "r"}, RecoveryVerifierHash: "h",
				Settings: DefaultSettings, CreatedAt: "2026-12-18T10:00:00Z"}
			if err := s.CreateSignup(ctx, "w2", "we2", "2026-12-18T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateProfile(ctx, "w2", "we2", p); err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"s1", "s2"} {
				if err := s.CreateSession(ctx, "w2", Session{ID: id, CreatedAt: "2026-12-18T10:00:00Z"}); err != nil {
					t.Fatal(err)
				}
			}
			for i := 0; i < 5; i++ {
				if _, err := s.AddWrongUnlock(ctx, "w2", nextID(), nil); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.EndWrongUnlocks(ctx, "w2", "s1", nil); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, "w2"); got.Lockout.WrongUnlock != 0 {
				t.Errorf("count %d", got.Lockout.WrongUnlock)
			}
			if _, err := s.GetSession(ctx, "w2", "s1"); !errors.Is(err, ErrNotFound) {
				t.Errorf("s1: %v", err)
			}
			if _, err := s.GetSession(ctx, "w2", "s2"); err != nil {
				t.Errorf("s2: %v", err)
			}
			// s1 is already gone: nothing changes and the caller learns it did not end it.
			if _, err := s.AddWrongUnlock(ctx, "w2", nextID(), nil); err != nil {
				t.Fatal(err)
			}
			if err := s.EndWrongUnlocks(ctx, "w2", "s1", nil); !errors.Is(err, ErrNotFound) {
				t.Errorf("ended twice: %v", err)
			}
			if got, _ := s.GetProfile(ctx, "w2"); got.Lockout.WrongUnlock != 1 {
				t.Errorf("count after a refused end %d", got.Lockout.WrongUnlock)
			}
		})
	}
}

// Notices to a .test address are kept for a day, oldest first, by normalized address.
func TestTestNotesContract(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if n, err := s.GetTestNotes(ctx, "tn@example.test", at); err != nil || len(n) != 0 {
				t.Fatalf("empty: %v %v", n, err)
			}
			if err := s.PutTestNote(ctx, "TN@example.test ", "first", at); err != nil {
				t.Fatal(err)
			}
			if err := s.PutTestNote(ctx, "tn@example.test", "second", at.Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			if n, err := s.GetTestNotes(ctx, "tn@example.test", at.Add(2*time.Minute)); err != nil || len(n) != 2 || n[0] != "first" || n[1] != "second" {
				t.Fatalf("notes: %v %v", n, err)
			}
			if n, _ := s.GetTestNotes(ctx, "tn@example.test", at.Add(TestMailTTL+30*time.Second)); len(n) != 1 || n[0] != "second" {
				t.Fatalf("after a day: %v", n)
			}
		})
	}
}

// Codex (api #19): a request that saw count n and found its session already ended clears the
// count only while it is still at least n, so failures other sessions added after the first
// request's reset stay counted. No profile or no lockout map is not an error.
func TestClearWrongUnlocksFromContract(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if err := s.ClearWrongUnlocksFrom(ctx, "cw1", 6, nil); err != nil {
				t.Fatalf("no profile: %v", err)
			}
			if err := s.CreateSignup(ctx, "cw1", "cwe1", "2026-12-18T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: "m", Recovery: "r"}, RecoveryVerifierHash: "h",
				Settings: DefaultSettings, CreatedAt: "2026-12-18T10:00:00Z"}
			if err := s.CreateProfile(ctx, "cw1", "cwe1", p); err != nil {
				t.Fatal(err)
			}
			if err := s.ClearWrongUnlocksFrom(ctx, "cw1", 6, nil); err != nil {
				t.Fatalf("no lockout map: %v", err)
			}
			for i := 0; i < 2; i++ {
				if _, err := s.AddWrongUnlock(ctx, "cw1", nextID(), nil); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.ClearWrongUnlocksFrom(ctx, "cw1", 6, nil); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, "cw1"); got.Lockout.WrongUnlock != 2 {
				t.Fatalf("newer failures cleared: %d", got.Lockout.WrongUnlock)
			}
			if err := s.ClearWrongUnlocksFrom(ctx, "cw1", 2, nil); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, "cw1"); got.Lockout.WrongUnlock != 0 || len(got.Lockout.WrongUnlockIDs) != 0 {
				t.Fatalf("not cleared: %+v", got.Lockout)
			}
		})
	}
}

// Codex (api #19): more notices than one page, including expired ones, still return every
// unexpired notice, newest included.
func TestTestNotesPages(t *testing.T) {
	ctx := context.Background()
	testNotePage = 7
	defer func() { testNotePage = 0 }()
	at := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			for i := 0; i < 10; i++ {
				if err := s.PutTestNote(ctx, "pages@example.test", fmt.Sprintf("old %d", i), at.Add(time.Duration(i)*time.Second)); err != nil {
					t.Fatal(err)
				}
			}
			later := at.Add(TestMailTTL + time.Hour)
			for i := 0; i < 60; i++ {
				if err := s.PutTestNote(ctx, "pages@example.test", fmt.Sprintf("new %d", i), later.Add(time.Duration(i)*time.Second)); err != nil {
					t.Fatal(err)
				}
			}
			n, err := s.GetTestNotes(ctx, "pages@example.test", later.Add(2*time.Minute))
			if err != nil || len(n) != 60 || n[0] != "new 0" || n[59] != "new 59" {
				t.Fatalf("%d notes, first %q, last %q: %v", len(n), n[0], n[len(n)-1], err)
			}
		})
	}
}

// A failure that names the last applied reset (or none before any) counts; one that names an
// older reset is not counted (ErrStaleReset), so a report overtaken by a right password in
// another tab does not count against the new allowance. Fake data only.
func TestStaleWrongUnlockIsNotCounted(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: "m", Recovery: "r"}, RecoveryVerifierHash: "h",
				Settings: DefaultSettings, CreatedAt: "2026-12-19T10:00:00Z"}
			if err := s.CreateSignup(ctx, "w5", "we5", "2026-12-19T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateProfile(ctx, "w5", "we5", p); err != nil {
				t.Fatal(err)
			}
			none, first, second := "", nextID(), nextID()
			if n, err := s.AddWrongUnlock(ctx, "w5", nextID(), &none); err != nil || n != 1 {
				t.Fatalf("before any reset: %d %v", n, err)
			}
			if err := s.ResetWrongUnlock(ctx, "w5", first, at); err != nil {
				t.Fatal(err)
			}
			if n, err := s.AddWrongUnlock(ctx, "w5", nextID(), &first); err != nil || n != 1 {
				t.Fatalf("after the reset it names: %d %v", n, err)
			}
			if err := s.ResetWrongUnlock(ctx, "w5", second, at); err != nil {
				t.Fatal(err)
			}
			for _, since := range []*string{&first, &none} {
				if n, err := s.AddWrongUnlock(ctx, "w5", nextID(), since); !errors.Is(err, ErrStaleReset) || n != 0 {
					t.Fatalf("naming %q after a newer reset: %d %v", *since, n, err)
				}
			}
			if got, _ := s.GetProfile(ctx, "w5"); got.Lockout.WrongUnlock != 0 || got.Lockout.LastReset != second {
				t.Fatalf("lockout %+v", got.Lockout)
			}
			if n, err := s.AddWrongUnlock(ctx, "w5", nextID(), &second); err != nil || n != 1 {
				t.Fatalf("naming the last reset: %d %v", n, err)
			}
			// A resent older reset changes nothing, lastReset included.
			if err := s.ResetWrongUnlock(ctx, "w5", first, at); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, "w5"); got.Lockout.WrongUnlock != 1 || got.Lockout.LastReset != second {
				t.Fatalf("after a resent older reset %+v", got.Lockout)
			}
		})
	}
}

// Codex (api #19): a right password on a profile with no lockout map yet (a new vault) still
// records its reset, so a failure naming it counts and one naming the empty generation before
// it is stale.
func TestFirstResetStartsAGeneration(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if err := s.CreateSignup(ctx, "fg1", "fge1", "2026-12-19T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: "m", Recovery: "r"}, RecoveryVerifierHash: "h",
				Settings: DefaultSettings, CreatedAt: "2026-12-19T10:00:00Z"}
			if err := s.CreateProfile(ctx, "fg1", "fge1", p); err != nil {
				t.Fatal(err)
			}
			reset := nextID()
			if err := s.ResetWrongUnlock(ctx, "fg1", reset, at); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, "fg1"); got.Lockout.LastReset != reset || got.Slots != p.Slots {
				t.Fatalf("lockout %+v", got.Lockout)
			}
			none := ""
			if _, err := s.AddWrongUnlock(ctx, "fg1", nextID(), &none); !errors.Is(err, ErrStaleReset) {
				t.Fatalf("failure from before the reset: %v", err)
			}
			if n, err := s.AddWrongUnlock(ctx, "fg1", nextID(), &reset); err != nil || n != 1 {
				t.Fatalf("failure after the reset: %d %v", n, err)
			}
			// Sent again: applied before, the count stays.
			if err := s.ResetWrongUnlock(ctx, "fg1", reset, at); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, "fg1"); got.Lockout.WrongUnlock != 1 {
				t.Fatalf("resent reset: %+v", got.Lockout)
			}
		})
	}
}

// Codex (api #19): the 5th failure's logout resets only the generation it was counted in. A
// right password in another session in between, and failures after it, stay counted; the
// session still ends.
func TestEndWrongUnlocksKeepsANewerGeneration(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if err := s.CreateSignup(ctx, "eg1", "ege1", "2026-12-19T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: "m", Recovery: "r"}, RecoveryVerifierHash: "h",
				Settings: DefaultSettings, CreatedAt: "2026-12-19T10:00:00Z"}
			if err := s.CreateProfile(ctx, "eg1", "ege1", p); err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"a", "b"} {
				if err := s.CreateSession(ctx, "eg1", Session{ID: id, CreatedAt: "2026-12-19T10:00:00Z"}); err != nil {
					t.Fatal(err)
				}
			}
			old := ""
			for i := 0; i < 5; i++ {
				if _, err := s.AddWrongUnlock(ctx, "eg1", nextID(), &old); err != nil {
					t.Fatal(err)
				}
			}
			// Session a's 5th failure pauses here; b unlocks and fails 4 times.
			reset := nextID()
			if err := s.ResetWrongUnlock(ctx, "eg1", reset, at); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 4; i++ {
				if _, err := s.AddWrongUnlock(ctx, "eg1", nextID(), &reset); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.EndWrongUnlocks(ctx, "eg1", "a", &old); err != nil {
				t.Fatal(err)
			}
			if _, err := s.GetSession(ctx, "eg1", "a"); !errors.Is(err, ErrNotFound) {
				t.Errorf("session a: %v", err)
			}
			if got, _ := s.GetProfile(ctx, "eg1"); got.Lockout.WrongUnlock != 4 || got.Lockout.LastReset != reset {
				t.Errorf("newer failures erased: %+v", got.Lockout)
			}
			// A request that found a already ended clears nothing of the newer generation either.
			if err := s.ClearWrongUnlocksFrom(ctx, "eg1", 4, &old); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, "eg1"); got.Lockout.WrongUnlock != 4 {
				t.Errorf("cleared from an old generation: %+v", got.Lockout)
			}
			if err := s.ClearWrongUnlocksFrom(ctx, "eg1", 4, &reset); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, "eg1"); got.Lockout.WrongUnlock != 0 {
				t.Errorf("same generation not cleared: %+v", got.Lockout)
			}
		})
	}
}
