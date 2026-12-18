package api

import (
	"context"
	"net/http"
	"testing"
)

// unlockMail records the emails the unlock routes send.
type unlockMail struct{ to, subjects []string }

func (m *unlockMail) Send(_ context.Context, to, subject, _ string) error {
	m.to, m.subjects = append(m.to, to), append(m.subjects, subject)
	return nil
}

var unlockClaims = map[string]string{"sub": userA, "email": "demo@example.test", "origin_jti": "jti-u"}

func newUnlockHandler(t *testing.T) (*Handler, *unlockMail) {
	t.Helper()
	h := newVerifiedHandler(t)
	m := &unlockMail{}
	h.Mail = m
	if status, _ := callWith(t, h, "POST /sessions", nil, unlockClaims); status != http.StatusCreated {
		t.Fatal(status)
	}
	return h, m
}

func wrongUnlock(t *testing.T, h *Handler) (int, map[string]any) {
	t.Helper()
	return call(t, h, "POST /unlock/failed", "", nil, unlockClaims)
}

func TestFifthWrongUnlockEndsTheSession(t *testing.T) {
	h, m := newUnlockHandler(t)
	other := map[string]string{"sub": userA, "origin_jti": "jti-other"}
	if status, _ := callWith(t, h, "POST /sessions", nil, other); status != http.StatusCreated {
		t.Fatal(status)
	}
	for i := 1; i < MaxWrongUnlocks; i++ {
		status, body := wrongUnlock(t, h)
		if status != http.StatusOK || body["attemptsLeft"] != float64(MaxWrongUnlocks-i) || body["ended"] != false {
			t.Fatalf("attempt %d: %d %v", i, status, body)
		}
	}
	if len(m.to) != 0 {
		t.Fatalf("email before the 5th: %v", m.subjects)
	}
	status, body := wrongUnlock(t, h)
	if status != http.StatusOK || body["ended"] != true || body["attemptsLeft"] != float64(0) {
		t.Fatalf("5th: %d %v", status, body)
	}
	// One email to the token's address.
	if len(m.to) != 1 || m.to[0] != "demo@example.test" || m.subjects[0] != wrongUnlockSubject {
		t.Errorf("mail %v %v", m.to, m.subjects)
	}
	// This sign-in is over on every route, refreshed tokens included (same origin_jti).
	if _, err := h.Store.GetSession(context.Background(), userA, "jti-u"); err == nil {
		t.Error("session record still there")
	}
	for _, route := range []string{"GET /items", "POST /unlock/failed", "POST /unlock/succeeded"} {
		if status, body := call(t, h, route, "", nil, unlockClaims); status != http.StatusUnauthorized || body["error"] != "session_ended" {
			t.Errorf("%s: %d %v", route, status, body)
		}
	}
	// The count starts again at 0 for the next sign-in.
	if p, _ := h.Store.GetProfile(context.Background(), userA); p.Lockout.WrongUnlock != 0 {
		t.Errorf("count %d", p.Lockout.WrongUnlock)
	}
	if status, _ := call(t, h, "GET /items", "", nil, other); status != http.StatusOK {
		t.Errorf("other sign-in: %d", status)
	}
}

func TestRightUnlockResetsTheCount(t *testing.T) {
	h, m := newUnlockHandler(t)
	// 4 wrong, 1 right, 4 wrong stays signed in (TLP-018 AC5).
	for round := 0; round < 2; round++ {
		for i := 1; i < MaxWrongUnlocks; i++ {
			if _, body := wrongUnlock(t, h); body["ended"] != false {
				t.Fatalf("round %d attempt %d: %v", round, i, body)
			}
		}
		if p, _ := h.Store.GetProfile(context.Background(), userA); p.Lockout.WrongUnlock != MaxWrongUnlocks-1 {
			t.Fatalf("count %d", p.Lockout.WrongUnlock)
		}
		if status, body := call(t, h, "POST /unlock/succeeded", "", nil, unlockClaims); status != http.StatusNoContent {
			t.Fatalf("succeeded: %d %v", status, body)
		}
		if p, _ := h.Store.GetProfile(context.Background(), userA); p.Lockout.WrongUnlock != 0 {
			t.Fatalf("after right unlock %d", p.Lockout.WrongUnlock)
		}
	}
	if status, _ := call(t, h, "GET /items", "", nil, unlockClaims); status != http.StatusOK || len(m.to) != 0 {
		t.Errorf("still signed in: %d, mail %v", status, m.to)
	}
}

func TestWrongUnlockNeedsAVault(t *testing.T) {
	h := newHandler()
	if status, body := call(t, h, "POST /unlock/failed", "", nil, map[string]string{"sub": userA}); status != http.StatusNotFound || body["error"] != "no_profile" {
		t.Errorf("%d %v", status, body)
	}
}
