package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/reset"
	"github.com/psi-project-007/tlpass-api/internal/store"
)

// TPASS-233 tests (TLP-042, start over when the master password and the recovery key are
// both lost). Fake data only.

func startOver(t *testing.T, h *Handler, code, mfaCode string) (int, map[string]any) {
	t.Helper()
	body := map[string]string{"email": mfaEmail, "code": code}
	if mfaCode != "" {
		body["mfaCode"] = mfaCode
	}
	return call(t, h, "POST /recovery/start-over", jsonBody(body), nil, nil)
}

func completeStartOver(t *testing.T, h *Handler, token string) (int, map[string]any) {
	t.Helper()
	return call(t, h, "POST /recovery/complete", jsonBody(map[string]string{"recoveryToken": token, "authHash": newHash}), nil, nil)
}

func addItems(t *testing.T, h *Handler, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		it := store.Item{ID: "item" + string(rune('a'+i)), Data: "d", Priority: "low", LastChangedAt: "t", Version: 1, UpdatedAt: "t"}
		if err := h.Store.CreateItem(context.Background(), userA, it); err != nil {
			t.Fatal(err)
		}
	}
}

// emptied: no vault and no entries are left, and the account is still there.
func emptied(t *testing.T, h *Handler) {
	t.Helper()
	if _, err := h.Store.GetProfile(context.Background(), userA); err == nil {
		t.Fatal("vault left")
	}
	if items, err := h.Store.ListItems(context.Background(), userA); err != nil || len(items) != 0 {
		t.Fatalf("items %d %v", len(items), err)
	}
}

// Story AC1-AC4, TPASS-233 AC1-AC3: the email code and the authenticator code empty the
// account at once: TOTP off, every session ended, every entry deleted, an email sent. The
// token then sets only the new master password, once; the recovery key paths refuse it.
func TestStartOverWithAuthenticator(t *testing.T) {
	h, admin, cognito, _ := recoveryHandler(t)
	mfa := h.MFA.(*fakeMFA)
	addItems(t, h, 3)
	code := startRecovery(t, h)
	s, res := startOver(t, h, code, rightTOTP)
	if s != http.StatusOK || res["reset"] != "done" || admin.temps != 1 {
		t.Fatalf("start over: %d %v (temps %d)", s, res, admin.temps)
	}
	token := res["recoveryToken"].(string)
	emptied(t, h)
	if mfa.disabled != 1 || sessionCount(t, h) != 0 {
		t.Fatalf("disabled %d, sessions %d", mfa.disabled, sessionCount(t, h))
	}
	if n := mfaNotes(t, h); len(n) != 1 || n[0] != startOverSubject {
		t.Fatalf("notes %v", n)
	}
	if s, _ := recoveryMFA(t, h, token, rightTOTP); s != http.StatusForbidden {
		t.Fatalf("mfa with a start-over token: %d", s)
	}
	if s, _ := requestWait(t, h, token); s != http.StatusForbidden {
		t.Fatalf("request wait with a start-over token: %d", s)
	}
	if s, res := completeStartOver(t, h, token); s != http.StatusNoContent || len(cognito.set) != 1 || cognito.set[0] != newHash {
		t.Fatalf("complete: %d %v %v", s, res, cognito.set)
	}
	if s, _ := completeStartOver(t, h, token); s != http.StatusForbidden {
		t.Fatalf("token used twice: %d", s)
	}
	// The usual first login sets up a fresh vault for the same account.
	if s, res := call(t, h, "POST /profile", profileJSON, nil, map[string]string{"sub": userA, "email": mfaEmail}); s != http.StatusOK {
		t.Fatalf("fresh vault: %d %v", s, res)
	}
}

// TPASS-233 AC1: a wrong code changes nothing; the 5th wrong authenticator code ends it.
func TestStartOverChecks(t *testing.T) {
	h, admin, _, _ := recoveryHandler(t)
	addItems(t, h, 1)
	code := startRecovery(t, h)
	if s, res := startOver(t, h, "000000", rightTOTP); s != http.StatusBadRequest || res["error"] != "invalid_code" {
		t.Fatalf("wrong email code: %d %v", s, res)
	}
	for i := 1; i <= maxRecoveryTries; i++ {
		s, res := startOver(t, h, code, "135790")
		want := "invalid_mfa_code"
		if i == maxRecoveryTries {
			want = "mfa_locked"
		}
		if res["error"] != want || (want == "invalid_mfa_code") != (s == http.StatusBadRequest) {
			t.Fatalf("try %d: %d %v", i, s, res)
		}
	}
	if s, res := startOver(t, h, code, rightTOTP); s != http.StatusTooManyRequests {
		t.Fatalf("after the lock: %d %v", s, res)
	}
	if items, _ := h.Store.ListItems(context.Background(), userA); len(items) != 1 || admin.temps != maxRecoveryTries {
		t.Fatalf("items %d, temps %d", len(items), admin.temps)
	}
	admin.noMFA = true
	code = startRecoveryLater(t, h)
	if s, res := startOver(t, h, code, rightTOTP); s != http.StatusConflict || res["error"] != "no_mfa_device" {
		t.Fatalf("no device: %d %v", s, res)
	}
}

// startRecoveryLater waits out the one-code-a-minute limit first.
func startRecoveryLater(t *testing.T, h *Handler) string {
	t.Helper()
	now := h.Now().Add(recoveryResendGap + time.Second)
	h.Now = func() time.Time { return now }
	if h.Resets != nil {
		h.Resets.Now = h.Now
	}
	return startRecovery(t, h)
}

// Story AC5-AC6, TPASS-233 AC4: without the authenticator the start-over waits with a cancel
// link; a second request is 409 and nothing is deleted early. When the timer fires the account
// is emptied and an email links to /recover, where the email code alone finishes it.
func TestStartOverAfterWait(t *testing.T) {
	w := waitHandler(t)
	addItems(t, w.h, 2)
	s, res := startOver(t, w.h, startRecovery(t, w.h), "")
	if s != http.StatusAccepted || res["completesAt"] != fixedNow.Add(2*time.Minute).UTC().Format(time.RFC3339) {
		t.Fatalf("start over: %d %v", s, res)
	}
	if n := mfaNotes(t, w.h); len(n) != 1 || !strings.HasPrefix(n[0], startOverWaitSubject+" "+portalBase+"/reset/cancel#"+userA+".") {
		t.Fatalf("notes %v", n)
	}
	*w.now = w.now.Add(time.Minute + time.Second)
	if s, res := startOver(t, w.h, startRecovery(t, w.h), ""); s != http.StatusConflict || res["error"] != "reset_pending" {
		t.Fatalf("second request: %d %v", s, res)
	}
	if items, _ := w.h.Store.ListItems(context.Background(), userA); len(items) != 2 {
		t.Fatalf("deleted early: %d", len(items))
	}

	for name := range w.timers.set {
		if err := w.h.CompleteReset(context.Background(), reset.Fired{UserID: userA, Type: reset.TypeStartOver, ScheduleName: name}); err != nil {
			t.Fatal(err)
		}
	}
	emptied(t, w.h)
	if w.mfa.disabled != 1 || sessionCount(t, w.h) != 0 {
		t.Fatalf("disabled %d, sessions %d", w.mfa.disabled, sessionCount(t, w.h))
	}
	if n := mfaNotes(t, w.h); len(n) != 2 || n[1] != startOverReadySubject+" "+portalBase+"/recover" {
		t.Fatalf("notes %v", n)
	}

	*w.now = w.now.Add(time.Minute + time.Second)
	s, res = startOver(t, w.h, startRecovery(t, w.h), "")
	if s != http.StatusOK || res["recoveryToken"] == nil {
		t.Fatalf("finish: %d %v", s, res)
	}
	if s, res := completeStartOver(t, w.h, res["recoveryToken"].(string)); s != http.StatusNoContent {
		t.Fatalf("complete: %d %v", s, res)
	}

	// After 7 days the email code no longer sets a password.
	*w.now = w.now.Add(startOverReadyFor + time.Hour)
	if s, _ := call(t, w.h, "POST /recovery/start", jsonBody(map[string]string{"email": mfaEmail}), nil, nil); s != http.StatusAccepted {
		t.Fatalf("start: %d", s)
	}
	if code, err := w.h.Store.GetTestCode(context.Background(), mfaEmail, w.h.Now()); err == nil && code != "" {
		if s, _ := startOver(t, w.h, code, ""); s == http.StatusOK {
			t.Fatal("start-over finished after its 7 days")
		}
	}
}
