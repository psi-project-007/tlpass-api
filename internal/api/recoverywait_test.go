package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/reset"
	"github.com/psi-project-007/tlpass-api/internal/store"
)

// TPASS-226, TPASS-227 tests (TLP-039, the authenticator is lost too). Fake data only.

type waitSetup struct {
	h      *Handler
	mfa    *fakeMFA
	timers *fakeTimers
	now    *time.Time
}

func waitHandler(t *testing.T) waitSetup {
	t.Helper()
	h, mfa, timers := mfaHandler(t)
	now := fixedNow
	h.Now = func() time.Time { return now }
	h.Resets.Now = h.Now
	h.Recovery, h.Passwords = &fakeRecoveryAdmin{}, &fakeCognito{}
	return waitSetup{h, mfa, timers, &now}
}

// provenToken passes the email code and the recovery key.
func provenToken(t *testing.T, h *Handler) (int, map[string]any) {
	t.Helper()
	return verifyRecovery(t, h, startRecovery(t, h), rightKey)
}

func requestWait(t *testing.T, h *Handler, token string) (int, map[string]any) {
	t.Helper()
	return call(t, h, "POST /recovery/request-wait", jsonBody(map[string]string{"recoveryToken": token}), nil, nil)
}

// fire runs the one timer that is set, as EventBridge Scheduler would.
func (w waitSetup) fire(t *testing.T) {
	t.Helper()
	if len(w.timers.set) != 1 {
		t.Fatalf("timers %v", w.timers.set)
	}
	for name := range w.timers.set {
		if err := w.h.CompleteReset(context.Background(), reset.Fired{UserID: userA, Type: reset.TypeRecovery, ScheduleName: name}); err != nil {
			t.Fatal(err)
		}
	}
}

// Story AC1-AC5, TPASS-226 AC1-AC3, TPASS-227 AC1-AC2: email code and recovery key start a
// timed recovery with an email holding the cancel link, a second request is 409, and nothing
// is released before the timer. When it fires, the TOTP device is removed, sessions end and an
// email says to finish; then the email code and key release the slot without MFA, and complete
// clears the reset.
func TestRecoveryWithoutAuthenticator(t *testing.T) {
	w := waitHandler(t)
	_, res := provenToken(t, w.h)
	token := res["recoveryToken"].(string)
	s, res := requestWait(t, w.h, token)
	if s != http.StatusAccepted || res["completesAt"] != fixedNow.Add(2*time.Minute).UTC().Format(time.RFC3339) {
		t.Fatalf("request wait: %d %v", s, res)
	}
	noSlot(t, "request wait", res)
	p, _ := w.h.Store.GetProfile(context.Background(), userA)
	if p.PendingReset == nil || p.PendingReset.Type != reset.TypeRecovery || p.PendingReset.Ready || len(w.timers.set) != 1 {
		t.Fatalf("pending %+v, timers %v", p.PendingReset, w.timers.set)
	}
	if n := mfaNotes(t, w.h); len(n) != 1 || !strings.HasPrefix(n[0], recoveryWaitSubject+" "+portalBase+"/reset/cancel#"+userA+".") {
		t.Fatalf("notes %v", n)
	}
	if s, _ := recoveryMFA(t, w.h, token, rightTOTP); s != http.StatusForbidden {
		t.Fatalf("the token is used up: %d", s)
	}
	s, res = call(t, w.h, "GET /profile", "", nil, map[string]string{"sub": userA})
	if pr, _ := res["pendingReset"].(map[string]any); s != http.StatusOK || pr["type"] != "recovery" {
		t.Fatalf("banner data: %d %v", s, res)
	}

	// Before the timer: a second request is refused and the key alone releases nothing.
	*w.now = w.now.Add(time.Minute)
	_, res = provenToken(t, w.h)
	noSlot(t, "verify while waiting", res)
	if s, res := requestWait(t, w.h, res["recoveryToken"].(string)); s != http.StatusConflict || res["error"] != "reset_pending" {
		t.Fatalf("second request: %d %v", s, res)
	}

	w.fire(t)
	p, _ = w.h.Store.GetProfile(context.Background(), userA)
	if w.mfa.disabled != 1 || sessionCount(t, w.h) != 0 || !p.PendingReset.ReadyRecovery(w.h.Now()) {
		t.Fatalf("disabled %d, sessions %d, reset %+v", w.mfa.disabled, sessionCount(t, w.h), p.PendingReset)
	}
	if n := mfaNotes(t, w.h); len(n) != 2 || n[1] != recoveryReadySubject+" "+portalBase+"/recover" {
		t.Fatalf("notes %v", n)
	}

	*w.now = w.now.Add(time.Minute)
	s, res = provenToken(t, w.h)
	slots, _ := res["slots"].(map[string]any)
	if s != http.StatusOK || res["waited"] != true || slots["recovery"] != oldSlot {
		t.Fatalf("verify after the wait: %d %v", s, res)
	}
	if s, res := completeRecovery(t, w.h, res["recoveryToken"].(string)); s != http.StatusNoContent {
		t.Fatalf("complete: %d %v", s, res)
	}
	p, _ = w.h.Store.GetProfile(context.Background(), userA)
	if p.PendingReset != nil || p.Slots.Master != newSlot2 || p.RecoveryConfirmedAt != "" {
		t.Fatalf("profile %+v", p)
	}
}

// Story AC6, TPASS-227 AC3: a cancelled request never becomes ready, and the account stays.
func TestCancelledRecoveryWaitNeverReady(t *testing.T) {
	w := waitHandler(t)
	_, res := provenToken(t, w.h)
	requestWait(t, w.h, res["recoveryToken"].(string))
	var name string
	for n := range w.timers.set {
		name = n
	}
	if s, _ := call(t, w.h, "DELETE /profile/pending-reset", "", nil, map[string]string{"sub": userA}); s != http.StatusOK {
		t.Fatalf("cancel: %d", s)
	}
	if err := w.h.CompleteReset(context.Background(), reset.Fired{UserID: userA, Type: reset.TypeRecovery, ScheduleName: name}); err != nil {
		t.Fatal(err)
	}
	p, _ := w.h.Store.GetProfile(context.Background(), userA)
	if p.PendingReset != nil || w.mfa.disabled != 0 || p.Slots.Master != oldSlot {
		t.Fatalf("after a cancelled timer: %+v, disabled %d", p, w.mfa.disabled)
	}
	*w.now = w.now.Add(time.Minute)
	_, res = provenToken(t, w.h)
	if res["waited"] != nil {
		t.Fatalf("verify after a cancel: %v", res)
	}
	noSlot(t, "verify after a cancel", res)
}

// A ready recovery lasts 7 days.
func TestReadyRecoveryExpires(t *testing.T) {
	w := waitHandler(t)
	_, res := provenToken(t, w.h)
	requestWait(t, w.h, res["recoveryToken"].(string))
	w.fire(t)
	*w.now = w.now.Add(reset.ReadyFor + time.Minute)
	_, res = provenToken(t, w.h)
	if res["waited"] != nil {
		t.Fatalf("verify after 7 days: %v", res)
	}
}

// A timer event delivered again after the reset is ready changes nothing: the ready reset
// stays and no second notice goes out.
func TestRedeliveredTimerKeepsTheReadyRecovery(t *testing.T) {
	w := waitHandler(t)
	_, res := provenToken(t, w.h)
	requestWait(t, w.h, res["recoveryToken"].(string))
	var name string
	for n := range w.timers.set {
		name = n
	}
	w.fire(t)
	before, _ := w.h.Store.GetProfile(context.Background(), userA)
	if err := w.h.CompleteReset(context.Background(), reset.Fired{UserID: userA, Type: reset.TypeRecovery, ScheduleName: name}); err != nil {
		t.Fatal(err)
	}
	p, _ := w.h.Store.GetProfile(context.Background(), userA)
	if !p.PendingReset.ReadyRecovery(w.h.Now()) || p.PendingReset.ReadyUntil != before.PendingReset.ReadyUntil || w.mfa.disabled != 1 {
		t.Fatalf("after a redelivery: %+v, disabled %d", p.PendingReset, w.mfa.disabled)
	}
	if n := mfaNotes(t, w.h); len(n) != 2 {
		t.Fatalf("notes %v", n)
	}
}

// An expired ready recovery does not block a new request.
func TestExpiredReadyRecoveryAllowsANewWait(t *testing.T) {
	w := waitHandler(t)
	_, res := provenToken(t, w.h)
	requestWait(t, w.h, res["recoveryToken"].(string))
	w.fire(t)
	*w.now = w.now.Add(reset.ReadyFor + time.Minute)
	_, res = provenToken(t, w.h)
	s, res := requestWait(t, w.h, res["recoveryToken"].(string))
	if s != http.StatusAccepted {
		t.Fatalf("new wait after expiry: %d %v", s, res)
	}
	p, _ := w.h.Store.GetProfile(context.Background(), userA)
	if p.PendingReset == nil || p.PendingReset.Ready {
		t.Fatalf("pending %+v", p.PendingReset)
	}
	if _, ok := w.timers.set[p.PendingReset.ScheduleName]; !ok {
		t.Fatalf("no timer for %s: %v", p.PendingReset.ScheduleName, w.timers.set)
	}
}

// When the cancel-link email cannot go out, no reset is left running and the token still works.
func TestRecoveryWaitWithoutEmailKeepsTheToken(t *testing.T) {
	w := waitHandler(t)
	_, res := provenToken(t, w.h)
	token := res["recoveryToken"].(string)
	w.mfa.failEmail = true
	if s, _ := requestWait(t, w.h, token); s != http.StatusInternalServerError {
		t.Fatalf("without email: %d", s)
	}
	p, _ := w.h.Store.GetProfile(context.Background(), userA)
	if p.PendingReset != nil || len(w.timers.set) != 0 {
		t.Fatalf("pending %+v, timers %v", p.PendingReset, w.timers.set)
	}
	w.mfa.failEmail = false
	if s, res := requestWait(t, w.h, token); s != http.StatusAccepted {
		t.Fatalf("retry: %d %v", s, res)
	}
}

// failClear fails ClearPendingReset while fail is set, as a throttled table would.
type failClear struct {
	store.Store
	fail *bool
}

func (f failClear) ClearPendingReset(ctx context.Context, user, name string) error {
	if *f.fail {
		return errors.New("throttled")
	}
	return f.Store.ClearPendingReset(ctx, user, name)
}

// Removing the ready recovery is part of completing it: a failure answers 500 and keeps the
// token, the retry removes it, and /recovery/verify then asks for MFA again.
func TestRecoveryCompleteEndsTheReadyRecovery(t *testing.T) {
	w := waitHandler(t)
	_, res := provenToken(t, w.h)
	requestWait(t, w.h, res["recoveryToken"].(string))
	w.fire(t)
	*w.now = w.now.Add(time.Minute)
	_, res = provenToken(t, w.h)
	token := res["recoveryToken"].(string)
	fail := true
	w.h.Store = failClear{w.h.Store, &fail}
	if s, _ := completeRecovery(t, w.h, token); s != http.StatusInternalServerError {
		t.Fatalf("failed cleanup: %d", s)
	}
	fail = false
	if s, res := completeRecovery(t, w.h, token); s != http.StatusNoContent {
		t.Fatalf("retry: %d %v", s, res)
	}
	if p, _ := w.h.Store.GetProfile(context.Background(), userA); p.PendingReset != nil {
		t.Fatalf("ready recovery left: %+v", p.PendingReset)
	}
	*w.now = w.now.Add(time.Minute)
	_, res = provenToken(t, w.h)
	if res["waited"] != nil {
		t.Fatalf("verify after completion still skips MFA: %v", res)
	}
}

// failDeleteRecovery fails DeleteRecovery while fail is set.
type failDeleteRecovery struct {
	store.Store
	fail *bool
}

func (f failDeleteRecovery) DeleteRecovery(ctx context.Context, user string, version int) error {
	if *f.fail {
		return errors.New("throttled")
	}
	return f.Store.DeleteRecovery(ctx, user, version)
}

// Using up the token is required: if it cannot be removed, the wait stops and the same token
// can try again; once accepted, the token cannot start the wait a second time after a cancel.
func TestRecoveryWaitUsesUpTheToken(t *testing.T) {
	w := waitHandler(t)
	_, res := provenToken(t, w.h)
	token := res["recoveryToken"].(string)
	fail := true
	base := w.h.Store
	w.h.Store = failDeleteRecovery{base, &fail}
	if s, _ := requestWait(t, w.h, token); s != http.StatusInternalServerError {
		t.Fatalf("token kept: %d", s)
	}
	if p, _ := base.GetProfile(context.Background(), userA); p.PendingReset != nil || len(w.timers.set) != 0 {
		t.Fatalf("wait left running: %+v %v", p.PendingReset, w.timers.set)
	}
	fail = false
	if s, res := requestWait(t, w.h, token); s != http.StatusAccepted {
		t.Fatalf("retry: %d %v", s, res)
	}
	if s, _ := call(t, w.h, "DELETE /profile/pending-reset", "", nil, map[string]string{"sub": userA}); s != http.StatusOK {
		t.Fatalf("cancel: %d", s)
	}
	if s, _ := requestWait(t, w.h, token); s != http.StatusForbidden {
		t.Fatalf("used token started the wait again: %d", s)
	}
}

// hookMFA runs during once, as the timer's ready step starts removing the TOTP device.
type hookMFA struct {
	*fakeMFA
	during func()
}

func (f *hookMFA) DisableMFA(ctx context.Context, user string) error {
	if d := f.during; d != nil {
		f.during = nil
		d()
	}
	return f.fakeMFA.DisableMFA(ctx, user)
}

// A recovery completed with MFA while the wait's timer is firing stays complete: the reset is
// still on the profile (firing), so the completion removes it, and the timer's ready step then
// finds it gone and does not let a later email code skip MFA. Fake data.
func TestRecoveryCompletedWhileTheTimerFires(t *testing.T) {
	w := waitHandler(t)
	_, res := provenToken(t, w.h)
	requestWait(t, w.h, res["recoveryToken"].(string))
	*w.now = w.now.Add(time.Minute)
	_, res = provenToken(t, w.h)
	token := res["recoveryToken"].(string)
	if s, res := recoveryMFA(t, w.h, token, rightTOTP); s != http.StatusOK {
		t.Fatalf("mfa: %d %v", s, res)
	}
	var done int
	w.h.MFA = &hookMFA{fakeMFA: w.mfa, during: func() { done, _ = completeRecovery(t, w.h, token) }}
	w.fire(t)
	if done != http.StatusNoContent {
		t.Fatalf("completion during the timer: %d", done)
	}
	if p, _ := w.h.Store.GetProfile(context.Background(), userA); p.PendingReset != nil {
		t.Fatalf("reset after completion: %+v", p.PendingReset)
	}
	*w.now = w.now.Add(time.Minute)
	if _, res = provenToken(t, w.h); res["waited"] != nil {
		t.Fatalf("verify after completion skips MFA: %v", res)
	}
}

// A token whose completion is claimed (it changed the slot, then failed) cannot start a wait:
// 409 recovery_in_progress, and the completion's retry still finishes. Fake data.
func TestRecoveryWaitRefusesAClaimedToken(t *testing.T) {
	w := waitHandler(t)
	_, res := provenToken(t, w.h)
	token := res["recoveryToken"].(string)
	recoveryMFA(t, w.h, token, rightTOTP)
	cognito := w.h.Passwords.(*fakeCognito)
	cognito.fail = map[int]bool{1: true}
	if s, _ := completeRecovery(t, w.h, token); s != http.StatusInternalServerError {
		t.Fatalf("Cognito down: %d", s)
	}
	if s, res := requestWait(t, w.h, token); s != http.StatusConflict || res["error"] != "recovery_in_progress" {
		t.Fatalf("wait on a claimed token: %d %v", s, res)
	}
	if len(w.timers.set) != 0 {
		t.Fatalf("timer set: %v", w.timers.set)
	}
	if s, res := completeRecovery(t, w.h, token); s != http.StatusNoContent {
		t.Fatalf("retry: %d %v", s, res)
	}
}

// A cancel that arrives while the wait's timer is firing is refused (409 reset_completing):
// the timer turns MFA off and ends sessions anyway, so a cancel must not report success. The
// reset then becomes ready as usual. Fake data.
func TestRecoveryWaitCancelRefusedWhileTheTimerFires(t *testing.T) {
	w := waitHandler(t)
	_, res := provenToken(t, w.h)
	requestWait(t, w.h, res["recoveryToken"].(string))
	var cancel int
	var cancelRes map[string]any
	w.h.MFA = &hookMFA{fakeMFA: w.mfa, during: func() {
		cancel, cancelRes = call(t, w.h, "DELETE /profile/pending-reset", "", nil, map[string]string{"sub": userA})
	}}
	w.fire(t)
	if cancel != http.StatusConflict || cancelRes["error"] != "reset_completing" {
		t.Fatalf("cancel while firing: %d %v", cancel, cancelRes)
	}
	if p, _ := w.h.Store.GetProfile(context.Background(), userA); p.PendingReset == nil || !p.PendingReset.Ready {
		t.Fatalf("reset not ready after the timer: %+v", p.PendingReset)
	}
}

// Codex (api #26): a wait whose token a recovery completion used up after the wait checked it
// is refused (403 invalid_token) and its reset and timer are rolled back, so no timer turns
// MFA off and ends sessions after the recovery is complete. Fake data.
func TestRecoveryWaitRefusedAfterACompletionUsedItsToken(t *testing.T) {
	w := waitHandler(t)
	_, res := provenToken(t, w.h)
	token := res["recoveryToken"].(string)
	if s, res := recoveryMFA(t, w.h, token, rightTOTP); s != http.StatusOK {
		t.Fatalf("mfa: %d %v", s, res)
	}
	base := w.h.Store
	var done int
	w.h.Store = &profileHookStore{Store: base, after: func() { done, _ = completeRecovery(t, w.h, token) }}
	if s, res := requestWait(t, w.h, token); s != http.StatusForbidden || res["error"] != "invalid_token" {
		t.Fatalf("wait on a used token: %d %v", s, res)
	}
	if done != http.StatusNoContent {
		t.Fatalf("completion: %d", done)
	}
	if p, _ := base.GetProfile(context.Background(), userA); p.PendingReset != nil || len(w.timers.set) != 0 {
		t.Fatalf("wait left running: %+v %v", p.PendingReset, w.timers.set)
	}
}
