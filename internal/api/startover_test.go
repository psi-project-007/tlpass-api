package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/reset"
	"github.com/psi-project-007/tlpass-api/internal/session"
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

// later moves the clock past the token's lifetime and the one-code-a-minute limit.
func later(h *Handler, d time.Duration) {
	now := h.Now().Add(d)
	h.Now = func() time.Time { return now }
	if h.Resets != nil {
		h.Resets.Now = h.Now
	}
}

// A start-over proven with the authenticator stays finishable when its response is lost or
// its token runs out: a new email code alone gives a new token for 7 days.
func TestStartOverResumesAfterALostToken(t *testing.T) {
	h, _, cognito, _ := recoveryHandler(t)
	addItems(t, h, 2)
	if s, res := startOver(t, h, startRecovery(t, h), rightTOTP); s != http.StatusOK {
		t.Fatalf("start over: %d %v", s, res)
	}
	emptied(t, h)
	later(h, recoveryTokenTTL+time.Minute)
	s, res := startOver(t, h, startRecovery(t, h), "")
	if s != http.StatusOK || res["recoveryToken"] == nil {
		t.Fatalf("resume: %d %v", s, res)
	}
	if s, res := completeStartOver(t, h, res["recoveryToken"].(string)); s != http.StatusNoContent || len(cognito.set) != 1 {
		t.Fatalf("complete: %d %v", s, res)
	}
}

// A start-over proven with the authenticator that fails part way is finished by a new email
// code: the rest of the account is emptied then, and the token works.
func TestStartOverFinishesAfterAFailedStep(t *testing.T) {
	h, _, _, _ := recoveryHandler(t)
	mfa := h.MFA.(*fakeMFA)
	addItems(t, h, 2)
	mfa.failDisable = true
	if s, _ := startOver(t, h, startRecovery(t, h), rightTOTP); s != http.StatusInternalServerError {
		t.Fatalf("failed run: %d", s)
	}
	mfa.failDisable = false
	later(h, recoveryResendGap+time.Second)
	s, res := startOver(t, h, startRecovery(t, h), "")
	if s != http.StatusOK || res["recoveryToken"] == nil {
		t.Fatalf("finish: %d %v", s, res)
	}
	emptied(t, h)
	if mfa.disabled != 1 || sessionCount(t, h) != 0 {
		t.Fatalf("disabled %d, sessions %d", mfa.disabled, sessionCount(t, h))
	}
	if s, res := completeStartOver(t, h, res["recoveryToken"].(string)); s != http.StatusNoContent {
		t.Fatalf("complete: %d %v", s, res)
	}
}

// A timed start-over whose run fails after the timer fired keeps its reset for the retry, and
// an email code finishes it too; a later redelivery of the timer then does nothing.
func TestTimedStartOverStaysFinishable(t *testing.T) {
	w := waitHandler(t)
	addItems(t, w.h, 2)
	if s, res := startOver(t, w.h, startRecovery(t, w.h), ""); s != http.StatusAccepted {
		t.Fatalf("start over: %d %v", s, res)
	}
	var name string
	for n := range w.timers.set {
		name = n
	}
	fired := reset.Fired{UserID: userA, Type: reset.TypeStartOver, ScheduleName: name}
	*w.now = w.now.Add(2 * time.Minute)
	w.mfa.failDisable = true
	if err := w.h.CompleteReset(context.Background(), fired); err == nil {
		t.Fatal("expected the failure")
	}
	if p, err := w.h.Store.GetProfile(context.Background(), userA); err != nil || p.PendingReset == nil {
		t.Fatalf("reset not kept for the retry: %+v %v", p.PendingReset, err)
	}
	w.mfa.failDisable = false
	s, res := startOver(t, w.h, startRecovery(t, w.h), "")
	if s != http.StatusOK || res["recoveryToken"] == nil {
		t.Fatalf("finish by email code: %d %v", s, res)
	}
	emptied(t, w.h)
	if len(w.timers.set) != 0 {
		t.Fatalf("timer left %v", w.timers.set)
	}
	if err := w.h.CompleteReset(context.Background(), fired); err != nil || w.mfa.disabled != 1 {
		t.Fatalf("redelivery: %v, disabled %d", err, w.mfa.disabled)
	}
	if s, res := completeStartOver(t, w.h, res["recoveryToken"].(string)); s != http.StatusNoContent {
		t.Fatalf("complete: %d %v", s, res)
	}
}

// staleProfiles hides the pending reset, as a profile read before a parallel request
// started one would.
type staleProfiles struct{ store.Store }

func (s staleProfiles) GetProfile(ctx context.Context, user string) (store.Profile, error) {
	p, err := s.Store.GetProfile(ctx, user)
	p.PendingReset = nil
	return p, err
}

// Two start-overs racing with the same email code: the one that loses gets 409, not a crash.
func TestStartOverRaceIsAConflict(t *testing.T) {
	w := waitHandler(t)
	if s, _ := startOver(t, w.h, startRecovery(t, w.h), ""); s != http.StatusAccepted {
		t.Fatalf("first: %d", s)
	}
	*w.now = w.now.Add(time.Minute + time.Second)
	code := startRecovery(t, w.h)
	w.h.Store = staleProfiles{w.h.Store}
	if s, res := startOver(t, w.h, code, ""); s != http.StatusConflict || res["error"] != "reset_pending" {
		t.Fatalf("second: %d %v", s, res)
	}
}

// The start-over record lives as long as its 7-day ready marker, also after a token is issued.
func TestStartOverRecordOutlivesTheToken(t *testing.T) {
	h, _, _, _ := recoveryHandler(t)
	if s, res := startOver(t, h, startRecovery(t, h), rightTOTP); s != http.StatusOK {
		t.Fatalf("start over: %d %v", s, res)
	}
	r, err := h.Store.GetRecovery(context.Background(), userA)
	if err != nil || r.TTL < h.Now().Add(startOverReadyFor).Unix() {
		t.Fatalf("record TTL %d, ready until %s (%v)", r.TTL, r.StartOverReadyUntil, err)
	}
}

// slowPasswords runs another completion while the first one is setting its password.
type slowPasswords struct {
	*fakeCognito
	during func()
}

func (s *slowPasswords) SetPassword(ctx context.Context, user, hash string) error {
	if s.during != nil {
		during := s.during
		s.during = nil
		during()
	}
	return s.fakeCognito.SetPassword(ctx, user, hash)
}

// Two completions of one start-over token with different passwords: the first binds the token,
// the other is refused before it reaches Cognito. Fake data.
func TestStartOverCompletionIsBoundToOnePassword(t *testing.T) {
	h, _, cognito, _ := recoveryHandler(t)
	_, res := startOver(t, h, startRecovery(t, h), rightTOTP)
	token := res["recoveryToken"].(string)
	var other int
	var otherRes map[string]any
	h.Passwords = &slowPasswords{fakeCognito: cognito, during: func() {
		other, otherRes = call(t, h, "POST /recovery/complete", jsonBody(map[string]string{"recoveryToken": token, "authHash": oldHash}), nil, nil)
	}}
	if s, res := completeStartOver(t, h, token); s != http.StatusNoContent {
		t.Fatalf("first: %d %v", s, res)
	}
	if other != http.StatusConflict || otherRes["error"] != "recovery_in_progress" || len(cognito.set) != 1 || cognito.set[0] != newHash {
		t.Fatalf("other: %d %v, passwords set %v", other, otherRes, cognito.set)
	}
}

// Only one start-over request proves MFA at a time: a parallel one with the same code is
// refused before it gives Cognito another temporary password. Fake data.
func TestStartOverMFAIsOneAtATime(t *testing.T) {
	h, admin, _, _ := recoveryHandler(t)
	code := startRecovery(t, h)
	var inner int
	var innerRes map[string]any
	h.Recovery = &nestedAdmin{fakeRecoveryAdmin: admin, during: func() { inner, innerRes = startOver(t, h, code, rightTOTP) }}
	if s, res := startOver(t, h, code, rightTOTP); s != http.StatusOK {
		t.Fatalf("first: %d %v", s, res)
	}
	if inner != http.StatusConflict || innerRes["error"] != "mfa_in_progress" || admin.temps != 1 {
		t.Fatalf("parallel: %d %v, temporary passwords %d", inner, innerRes, admin.temps)
	}
}

// failNote fails the test inbox's email notes while fail is set, as a mail outage would.
type failNote struct {
	store.Store
	fail *bool
}

func (f failNote) PutTestNote(ctx context.Context, email, note string, at time.Time) error {
	if *f.fail {
		return errors.New("mail unavailable")
	}
	return f.Store.PutTestNote(ctx, email, note, at)
}

// failCodeUse fails the write that makes the email code unusable while fail is set.
type failCodeUse struct {
	store.Store
	fail *bool
}

func (f failCodeUse) PutRecovery(ctx context.Context, user string, prev int, r store.Recovery) error {
	if *f.fail && r.CodeHash == "" {
		return errors.New("throttled")
	}
	return f.Store.PutRecovery(ctx, user, prev, r)
}

// Without the warning email (and its cancel link) or without using up the email code, the
// timed start-over is not accepted: the reset and its timer are cancelled, 500 keeps the code,
// and the same request succeeds once things work. Once accepted and cancelled, the same code
// cannot schedule it again. Fake data.
func TestStartOverWaitNeedsTheEmailAndUsesUpTheCode(t *testing.T) {
	w := waitHandler(t)
	code := startRecovery(t, w.h)
	base := w.h.Store
	fail := true
	w.h.Store = failNote{base, &fail}
	if s, _ := startOver(t, w.h, code, ""); s != http.StatusInternalServerError {
		t.Fatalf("without the email: %d", s)
	}
	if p, _ := base.GetProfile(context.Background(), userA); p.PendingReset != nil || len(w.timers.set) != 0 {
		t.Fatalf("reset kept without its email: %+v %v", p.PendingReset, w.timers.set)
	}
	w.h.Store = failCodeUse{base, &fail}
	if s, _ := startOver(t, w.h, code, ""); s != http.StatusInternalServerError {
		t.Fatalf("code not used up: %d", s)
	}
	if p, _ := base.GetProfile(context.Background(), userA); p.PendingReset != nil || len(w.timers.set) != 0 {
		t.Fatalf("reset kept with the code usable: %+v %v", p.PendingReset, w.timers.set)
	}
	fail = false
	if s, res := startOver(t, w.h, code, ""); s != http.StatusAccepted {
		t.Fatalf("retry: %d %v", s, res)
	}
	p, _ := base.GetProfile(context.Background(), userA)
	if s, _ := call(t, w.h, "DELETE /profile/pending-reset", "", nil, map[string]string{"sub": userA}); s != http.StatusOK || p.PendingReset == nil {
		t.Fatalf("cancel: %d", s)
	}
	if s, _ := startOver(t, w.h, code, ""); s != http.StatusBadRequest {
		t.Fatalf("the same code again: %d", s)
	}
	if len(w.timers.set) != 0 {
		t.Fatalf("scheduled again: %v", w.timers.set)
	}
}

// Two requests with the same email code on a ready account: the late one stops before it
// empties anything, so a fresh vault the first one's token set up meanwhile stays. Fake data.
func TestStartOverLateCodeKeepsTheFreshVault(t *testing.T) {
	h, _, _, _ := recoveryHandler(t)
	ctx := context.Background()
	if s, res := startOver(t, h, startRecovery(t, h), rightTOTP); s != http.StatusOK {
		t.Fatalf("start over: %d %v", s, res)
	}
	later(h, recoveryResendGap+time.Second)
	code := startRecovery(t, h)
	base := h.Store
	inner := 0
	h.Store = &profileHookStore{Store: base, before: func() {
		s, res := startOver(t, h, code, "")
		if inner = s; s != http.StatusOK {
			return
		}
		if s, res := completeStartOver(t, h, res["recoveryToken"].(string)); s != http.StatusNoContent {
			t.Errorf("complete: %d %v", s, res)
		}
		if s, res := call(t, h, "POST /profile", profileJSON, nil, map[string]string{"sub": userA, "email": mfaEmail}); s != http.StatusOK {
			t.Errorf("fresh vault: %d %v", s, res)
		}
	}}
	s, _ := startOver(t, h, code, "")
	h.Store = base
	if inner == http.StatusOK {
		if s != http.StatusBadRequest {
			t.Errorf("late copy: %d", s)
		}
		if _, err := base.GetProfile(ctx, userA); err != nil {
			t.Fatalf("the late copy emptied the fresh vault: %v", err)
		}
	} else if s != http.StatusOK {
		t.Fatalf("neither copy went on: %d, %d", s, inner)
	}
}

// A start-over waits for a running master password change instead of removing its slot
// (409 change_in_progress, nothing deleted); once that change has gone stale, a new email
// code finishes it. Fake data.
func TestStartOverWaitsForARunningPasswordChange(t *testing.T) {
	h, _, _, _ := recoveryHandler(t)
	ctx := context.Background()
	addItems(t, h, 2)
	now := h.Now().UTC()
	if err := h.Store.SetPendingMaster(ctx, userA, "running", now.Format(time.RFC3339Nano), now.Add(-changeStale).Format(time.RFC3339Nano), basisOf(t, h)); err != nil {
		t.Fatal(err)
	}
	if s, res := startOver(t, h, startRecovery(t, h), rightTOTP); s != http.StatusConflict || res["error"] != "change_in_progress" {
		t.Fatalf("beside a running change: %d %v", s, res)
	}
	if items, _ := h.Store.ListItems(ctx, userA); len(items) != 2 || profileOf(t, h).Slots.MasterPending != "running" {
		t.Fatalf("emptied beside a running change: %d items", len(items))
	}
	later(h, changeStale+recoveryResendGap)
	if s, res := startOver(t, h, startRecovery(t, h), ""); s != http.StatusOK || res["recoveryToken"] == nil {
		t.Fatalf("after the change went stale: %d %v", s, res)
	}
	emptied(t, h)
}

// Codex (api #27): a timer that has published the ready marker and is still emptying the
// account does not run beside an email-code request: that request waits (409
// start_over_in_progress) instead of finishing, so no fresh vault exists for the timer to
// delete, and once the timer is done the email code finishes the start-over. Fake data.
func TestStartOverTimerAndEmailCodeTakeTurns(t *testing.T) {
	w := waitHandler(t)
	ctx := context.Background()
	addItems(t, w.h, 2)
	if s, res := startOver(t, w.h, startRecovery(t, w.h), ""); s != http.StatusAccepted {
		t.Fatalf("start over: %d %v", s, res)
	}
	*w.now = w.now.Add(2 * time.Minute) // the wait is over
	var inner int
	var innerRes map[string]any
	w.h.MFA = &hookMFA{fakeMFA: w.mfa, during: func() {
		// The timer has published the ready marker; the owner asks for a code now.
		inner, innerRes = startOver(t, w.h, startRecovery(t, w.h), "")
		if inner != http.StatusOK {
			return
		}
		if s, res := completeStartOver(t, w.h, innerRes["recoveryToken"].(string)); s != http.StatusNoContent {
			t.Errorf("complete: %d %v", s, res)
		}
		if s, res := call(t, w.h, "POST /profile", profileJSON, nil, map[string]string{"sub": userA, "email": mfaEmail}); s != http.StatusOK {
			t.Errorf("fresh vault: %d %v", s, res)
		}
	}}
	for name := range w.timers.set {
		if err := w.h.CompleteReset(ctx, reset.Fired{UserID: userA, Type: reset.TypeStartOver, ScheduleName: name}); err != nil {
			t.Fatal(err)
		}
	}
	if inner != http.StatusConflict || innerRes["error"] != "start_over_in_progress" {
		if _, err := w.h.Store.GetProfile(ctx, userA); err != nil {
			t.Fatalf("the timer emptied the fresh vault (email code: %d %v)", inner, innerRes)
		}
		t.Fatalf("email code beside the timer: %d %v", inner, innerRes)
	}
	emptied(t, w.h)
	*w.now = w.now.Add(time.Minute + time.Second)
	s, res := startOver(t, w.h, startRecovery(t, w.h), "")
	if s != http.StatusOK {
		t.Fatalf("finish after the timer: %d %v", s, res)
	}
	if s, res := completeStartOver(t, w.h, res["recoveryToken"].(string)); s != http.StatusNoContent {
		t.Fatalf("complete: %d %v", s, res)
	}
}

// Codex (api #27): a sign-in made with the old password during the ready window (the
// start-over fence allows sessions) ends when the start-over completes; if it cannot be
// ended the token stays for the same request to try again. Fake data.
func TestStartOverCompletionEndsSessionsMadeMeanwhile(t *testing.T) {
	h, _, _, _ := recoveryHandler(t)
	ctx := context.Background()
	s, res := startOver(t, h, startRecovery(t, h), rightTOTP)
	if s != http.StatusOK {
		t.Fatalf("start over: %d %v", s, res)
	}
	token := res["recoveryToken"].(string)
	if err := h.Store.CreateSession(ctx, userA, session.New("old-password-jti", "test", "", h.Now())); err != nil {
		t.Fatal(err)
	}
	base := h.Store
	h.Store = &failSessionStore{Store: base, fail: "old-password-jti"}
	if s, _ := completeStartOver(t, h, token); s != http.StatusInternalServerError {
		t.Fatalf("session stuck: %d", s)
	}
	h.Store = base
	if s, res := completeStartOver(t, h, token); s != http.StatusNoContent {
		t.Fatalf("retry: %d %v", s, res)
	}
	if n := sessionCount(t, h); n != 0 {
		t.Fatalf("sessions left: %d", n)
	}
}
