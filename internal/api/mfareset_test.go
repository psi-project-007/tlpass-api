package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/reset"
	"github.com/psi-project-007/tlpass-api/internal/session"
	"github.com/psi-project-007/tlpass-api/internal/store"
)

// TPASS-148, TPASS-149, TPASS-150 tests. Fake data only.

const (
	mfaEmail   = "lost@example.test"
	rightHash  = "RRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRR"
	wrongHash  = "WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW"
	rightKey   = "KKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKK"
	wrongKey   = "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
	portalBase = "https://portal.example.test"
)

// fakeMFA knows one password (rightHash) for userA.
type fakeMFA struct {
	disabled    int
	failDisable bool
	// failEmail makes the address lookup fail.
	failEmail bool
}

func (f *fakeMFA) CheckPassword(_ context.Context, user, hash string) (bool, error) {
	return user == userA && hash == rightHash, nil
}

func (f *fakeMFA) DisableMFA(context.Context, string) error {
	if f.failDisable {
		return errors.New("cognito unavailable")
	}
	f.disabled++
	return nil
}

func (f *fakeMFA) Email(context.Context, string) (string, error) {
	if f.failEmail {
		return "", errors.New("cognito unavailable")
	}
	return mfaEmail, nil
}

// fakeTimers keeps the timers that are set.
type fakeTimers struct {
	set     map[string]time.Time
	inputs  map[string][]byte
	deleted []string
	fail    bool
	// deleteFail makes Delete fail, as an unavailable scheduler would.
	deleteFail bool
}

func (f *fakeTimers) Create(_ context.Context, name string, at time.Time, input []byte) error {
	if f.fail {
		return errors.New("scheduler unavailable")
	}
	f.set[name], f.inputs[name] = at, input
	return nil
}

func (f *fakeTimers) Delete(_ context.Context, name string) error {
	if f.deleteFail {
		return errors.New("scheduler unavailable")
	}
	delete(f.set, name)
	f.deleted = append(f.deleted, name)
	return nil
}

// mfaHandler has userA with a set-up vault, recovery key rightKey and two sessions.
func mfaHandler(t *testing.T) (*Handler, *fakeMFA, *fakeTimers) {
	t.Helper()
	ctx := context.Background()
	h := newHandler()
	h.TestInbox, h.PortalURL = true, portalBase
	mfa := &fakeMFA{}
	timers := &fakeTimers{set: map[string]time.Time{}, inputs: map[string][]byte{}}
	h.MFA = mfa
	h.Resets = &reset.Pending{Store: h.Store, Timers: timers, Now: h.Now, Wait: 2 * time.Minute}
	hash := store.EmailHash(mfaEmail)
	if err := h.Store.CreateSignup(ctx, userA, hash, "2026-12-09T09:00:00Z", store.Verification{CodeHash: "h"}); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(rightKey))
	p := store.Profile{KDF: store.DefaultKDF, Slots: store.Slots{Master: oldSlot, Recovery: oldSlot},
		RecoveryVerifierHash: hex.EncodeToString(sum[:]), Settings: store.DefaultSettings, CreatedAt: "2026-12-09T09:00:00Z"}
	if err := h.Store.CreateProfile(ctx, userA, hash, p); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"jti-phone", "jti-laptop"} {
		if err := h.Store.CreateSession(ctx, userA, session.New(id, "test", "", h.Now())); err != nil {
			t.Fatal(err)
		}
	}
	return h, mfa, timers
}

func mfaBody(email, hash, key string) string {
	b, _ := json.Marshal(mfaResetBody{Email: email, AuthHash: hash, Verifier: key})
	return string(b)
}

func sessionCount(t *testing.T, h *Handler) int {
	t.Helper()
	all, err := h.Store.ListSessions(context.Background(), userA)
	if err != nil {
		t.Fatal(err)
	}
	return len(all)
}

func mfaNotes(t *testing.T, h *Handler) []string {
	t.Helper()
	n, err := h.Store.GetTestNotes(context.Background(), mfaEmail, h.Now())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Story AC1, TPASS-148 AC1: the right password and recovery key turn off the TOTP device at
// once, end every session and send the email (story AC5).
func TestMFAResetWithRecoveryKey(t *testing.T) {
	h, mfa, _ := mfaHandler(t)
	s, res := call(t, h, "POST /mfa/reset", mfaBody(" Lost@Example.test ", rightHash, rightKey), nil, nil)
	if s != http.StatusOK || res["reset"] != "done" {
		t.Fatalf("reset: %d %v", s, res)
	}
	if mfa.disabled != 1 || sessionCount(t, h) != 0 {
		t.Fatalf("disabled %d, sessions %d", mfa.disabled, sessionCount(t, h))
	}
	if n := mfaNotes(t, h); len(n) != 1 || n[0] != mfaResetSubject {
		t.Fatalf("notes %v", n)
	}
}

// Old sessions must not outlive a reset: when they cannot be ended, the request fails and can
// be sent again, which finishes the job.
func TestMFAResetFailsWhileSessionsStay(t *testing.T) {
	h, mfa, _ := mfaHandler(t)
	real := h.Store
	h.Store = failingSessionEnd{real}
	if s, _ := call(t, h, "POST /mfa/reset", mfaBody(mfaEmail, rightHash, rightKey), nil, nil); s != http.StatusInternalServerError {
		t.Fatalf("reset with sessions left: %d", s)
	}
	h.Store = real
	if s, res := call(t, h, "POST /mfa/reset", mfaBody(mfaEmail, rightHash, rightKey), nil, nil); s != http.StatusOK || res["reset"] != "done" {
		t.Fatalf("reset again: %d %v", s, res)
	}
	if mfa.disabled != 2 || sessionCount(t, h) != 0 {
		t.Fatalf("disabled %d, sessions %d", mfa.disabled, sessionCount(t, h))
	}
}

// Story AC6, TPASS-148 AC2: an unknown email, a wrong password or a wrong key give the same
// answer and change nothing; the 5th wrong key in a row blocks the path for an hour, with
// one email, and then even the right key is refused until the hour is over.
func TestMFAResetRefusals(t *testing.T) {
	h, mfa, timers := mfaHandler(t)
	for name, body := range map[string]string{
		"unknown email":         mfaBody("nobody@example.test", rightHash, rightKey),
		"wrong password":        mfaBody(mfaEmail, wrongHash, rightKey),
		"wrong password, timed": mfaBody(mfaEmail, wrongHash, ""),
		"wrong key":             mfaBody(mfaEmail, rightHash, wrongKey),
	} {
		s, res := call(t, h, "POST /mfa/reset", body, nil, nil)
		if s != http.StatusForbidden || len(res) != 1 || res["error"] != "reset_refused" {
			t.Fatalf("%s: %d %v", name, s, res)
		}
	}
	if mfa.disabled != 0 || sessionCount(t, h) != 2 || len(timers.set) != 0 || len(mfaNotes(t, h)) != 0 {
		t.Fatalf("changed: disabled %d, sessions %d, timers %v, notes %v", mfa.disabled, sessionCount(t, h), timers.set, mfaNotes(t, h))
	}
	if p, _ := h.Store.GetProfile(context.Background(), userA); p.PendingReset != nil || p.Slots.Master != oldSlot {
		t.Fatalf("profile changed %+v", p)
	}
	for name, body := range map[string]string{
		"bad json":     `{"email":`,
		"bad hash":     mfaBody(mfaEmail, "short", ""),
		"bad verifier": mfaBody(mfaEmail, rightHash, "short"),
		"no email":     mfaBody("", rightHash, ""),
		"extra field":  `{"email":"` + mfaEmail + `","authHash":"` + rightHash + `","x":1}`,
	} {
		if s, _ := call(t, h, "POST /mfa/reset", body, nil, nil); s != http.StatusBadRequest {
			t.Fatalf("%s: %d", name, s)
		}
	}
	for i := 2; i <= store.MaxRecoveryAttempts; i++ {
		if s, _ := call(t, h, "POST /mfa/reset", mfaBody(mfaEmail, rightHash, wrongKey), nil, nil); s != http.StatusForbidden {
			t.Fatalf("wrong key %d: %d", i, s)
		}
	}
	if n := mfaNotes(t, h); len(n) != 1 || n[0] != recoveryBlockedSubj {
		t.Fatalf("block email %v", n)
	}
	if s, res := call(t, h, "POST /mfa/reset", mfaBody(mfaEmail, rightHash, rightKey), nil, nil); s != http.StatusTooManyRequests || res["error"] != "recovery_blocked" {
		t.Fatalf("right key while blocked: %d %v", s, res)
	}
	if mfa.disabled != 0 {
		t.Fatal("reset while blocked")
	}
	h.Now = func() time.Time { return fixedNow.Add(time.Hour) }
	if s, _ := call(t, h, "POST /mfa/reset", mfaBody(mfaEmail, rightHash, rightKey), nil, nil); s != http.StatusOK || mfa.disabled != 1 {
		t.Fatalf("after the hour: %d, disabled %d", s, mfa.disabled)
	}
}

// Story AC2, AC3, TPASS-149, TPASS-150: without a key the request waits for its timer; the
// email holds a one-time cancel link, logged-in sessions see the reset, and a cancelled reset
// cannot complete when its timer fires.
func TestMFAResetTimedAndCancelled(t *testing.T) {
	h, mfa, timers := mfaHandler(t)
	s, res := call(t, h, "POST /mfa/reset", mfaBody(mfaEmail, rightHash, ""), nil, nil)
	if s != http.StatusAccepted || res["reset"] != "pending" || res["completesAt"] != "2026-12-09T12:02:00Z" {
		t.Fatalf("start: %d %v", s, res)
	}
	if len(timers.set) != 1 || mfa.disabled != 0 || sessionCount(t, h) != 2 {
		t.Fatalf("timers %v, disabled %d", timers.set, mfa.disabled)
	}
	var name string
	for n, at := range timers.set {
		name = n
		if !strings.HasPrefix(n, "mfa-"+userA+"-") || !at.Equal(fixedNow.Add(2*time.Minute)) {
			t.Fatalf("timer %s at %v", n, at)
		}
	}
	if s, res := call(t, h, "POST /mfa/reset", mfaBody(mfaEmail, rightHash, ""), nil, nil); s != http.StatusConflict || res["completesAt"] != "2026-12-09T12:02:00Z" {
		t.Fatalf("second request: %d %v", s, res)
	}
	n := mfaNotes(t, h)
	if len(n) != 1 || !strings.HasPrefix(n[0], mfaRequestedSubject+" "+portalBase+"/reset/cancel#"+userA+".") {
		t.Fatalf("notes %v", n)
	}
	token := n[0][strings.Index(n[0], "#")+1:]
	p, _ := h.Store.GetProfile(context.Background(), userA)
	if p.PendingReset == nil || p.PendingReset.CancelTokenHash == "" || strings.Contains(p.PendingReset.CancelTokenHash, token[len(userA)+1:]) {
		t.Fatalf("stored %+v", p.PendingReset)
	}
	s, res = call(t, h, "GET /profile", "", nil, map[string]string{"sub": userA})
	pending, _ := res["pendingReset"].(map[string]any)
	if s != http.StatusOK || pending["type"] != "mfa" || pending["completesAt"] != "2026-12-09T12:02:00Z" || pending["cancelTokenHash"] != nil || pending["scheduleName"] != nil {
		t.Fatalf("profile: %d %v", s, res)
	}

	if s, _ := call(t, h, "POST /reset/cancel", `{"token":"`+userA+`.wrong"}`, nil, nil); s != http.StatusNotFound {
		t.Fatalf("wrong token: %d", s)
	}
	// TPASS-150 AC3: a timer that cannot be deleted fails the cancel and keeps the reset
	// pending, so the same link works again.
	timers.deleteFail = true
	if s, _ := call(t, h, "POST /reset/cancel", `{"token":"`+token+`"}`, nil, nil); s != http.StatusInternalServerError {
		t.Fatalf("cancel with the scheduler down: %d", s)
	}
	if p, _ := h.Store.GetProfile(context.Background(), userA); p.PendingReset == nil || len(timers.set) != 1 {
		t.Fatalf("reset or timer lost: %+v %v", p.PendingReset, timers.set)
	}
	timers.deleteFail = false
	if s, res := call(t, h, "POST /reset/cancel", `{"token":"`+token+`"}`, nil, nil); s != http.StatusOK || res["cancelled"] != "mfa" {
		t.Fatalf("cancel: %d %v", s, res)
	}
	if len(timers.set) != 0 || len(timers.deleted) != 1 {
		t.Fatalf("timer not deleted: %v", timers.set)
	}
	if s, _ := call(t, h, "POST /reset/cancel", `{"token":"`+token+`"}`, nil, nil); s != http.StatusNotFound {
		t.Fatalf("cancel twice: %d", s)
	}
	// The timer fires anyway (it was already on its way): nothing happens.
	if err := h.CompleteReset(context.Background(), reset.Fired{UserID: userA, Type: reset.TypeMFA, ScheduleName: name}); err != nil {
		t.Fatal(err)
	}
	// Two sessions plus the one GET /profile used.
	if mfa.disabled != 0 || sessionCount(t, h) != 3 {
		t.Fatalf("cancelled reset completed: disabled %d", mfa.disabled)
	}
}

// TPASS-149 AC2: the timer completes the reset only while it is pending under that schedule
// name; it completes once, and a failed completion is put back for the retry.
func TestMFAResetCompletes(t *testing.T) {
	h, mfa, timers := mfaHandler(t)
	ctx := context.Background()
	if s, _ := call(t, h, "POST /mfa/reset", mfaBody(mfaEmail, rightHash, ""), nil, nil); s != http.StatusAccepted {
		t.Fatal(s)
	}
	var input []byte
	for _, in := range timers.inputs {
		input = in
	}
	var ev reset.Event
	if err := json.Unmarshal(input, &ev); err != nil || ev.Reset == nil || ev.Reset.UserID != userA || ev.Reset.Type != reset.TypeMFA {
		t.Fatalf("timer input %s: %v", input, err)
	}
	if err := h.CompleteReset(ctx, reset.Fired{UserID: userA, Type: reset.TypeMFA, ScheduleName: "mfa-other"}); err != nil || mfa.disabled != 0 {
		t.Fatalf("another schedule: %v, disabled %d", err, mfa.disabled)
	}
	mfa.failDisable = true
	if err := h.CompleteReset(ctx, *ev.Reset); err == nil {
		t.Fatal("failure not returned")
	}
	if p, _ := h.Store.GetProfile(ctx, userA); p.PendingReset == nil || p.PendingReset.ScheduleName != ev.Reset.ScheduleName {
		t.Fatalf("not restored %+v", p.PendingReset)
	}
	mfa.failDisable = false
	// Lambda delivers the timer event through Invoke.
	if _, err := h.Invoke(ctx, input); err != nil {
		t.Fatal(err)
	}
	if mfa.disabled != 1 || sessionCount(t, h) != 0 {
		t.Fatalf("disabled %d, sessions %d", mfa.disabled, sessionCount(t, h))
	}
	if n := mfaNotes(t, h); n[len(n)-1] != mfaResetSubject {
		t.Fatalf("notes %v", n)
	}
	if p, _ := h.Store.GetProfile(ctx, userA); p.PendingReset != nil {
		t.Fatalf("still pending %+v", p.PendingReset)
	}
	if err := h.CompleteReset(ctx, *ev.Reset); err != nil || mfa.disabled != 1 {
		t.Fatalf("second firing: %v, disabled %d", err, mfa.disabled)
	}
}

type failingSessionEnd struct{ store.Store }

func (failingSessionEnd) DeleteSession(context.Context, string, string) error {
	return errors.New("table unavailable")
}

type failingNotes struct{ store.Store }

func (failingNotes) PutTestNote(context.Context, string, string, time.Time) error {
	return errors.New("mail unavailable")
}

// Story AC5, TPASS-150 AC1: a reset never goes ahead without its emails. When the cancel
// link cannot be sent, no reset starts (503 notice_failed) and the request can be sent again.
// When the completion email cannot be sent at the end of the wait, nothing changes: the reset
// is put back with a retry timer, which completes it once the email goes out.
func TestMFAResetNeedsItsNotices(t *testing.T) {
	h, mfa, timers := mfaHandler(t)
	ctx := context.Background()
	real := h.Store
	h.Store = failingNotes{real}
	if s, res := call(t, h, "POST /mfa/reset", mfaBody(mfaEmail, rightHash, ""), nil, nil); s != http.StatusServiceUnavailable || res["error"] != "notice_failed" {
		t.Fatalf("start without the cancel email: %d %v", s, res)
	}
	if p, _ := real.GetProfile(ctx, userA); p.PendingReset != nil || len(timers.set) != 0 {
		t.Fatalf("reset started without its email: %+v, timers %v", p.PendingReset, timers.set)
	}
	h.Store = real
	if s, _ := call(t, h, "POST /mfa/reset", mfaBody(mfaEmail, rightHash, ""), nil, nil); s != http.StatusAccepted {
		t.Fatalf("start again: %d", s)
	}
	if n := mfaNotes(t, h); len(n) != 1 || !strings.HasPrefix(n[0], mfaRequestedSubject+" "+portalBase+"/reset/cancel#") {
		t.Fatalf("notes %v", n)
	}
	p, _ := real.GetProfile(ctx, userA)
	fired := reset.Fired{UserID: userA, Type: reset.TypeMFA, ScheduleName: p.PendingReset.ScheduleName}

	h.Store = failingNotes{real}
	if err := h.CompleteReset(ctx, fired); err == nil {
		t.Fatal("completion without its email returned nil")
	}
	if mfa.disabled != 0 || sessionCount(t, h) != 2 {
		t.Fatalf("reset went ahead without its email: disabled %d, sessions %d", mfa.disabled, sessionCount(t, h))
	}
	if p, _ := real.GetProfile(ctx, userA); p.PendingReset == nil || p.PendingReset.ScheduleName != fired.ScheduleName {
		t.Fatalf("not put back: %+v", p.PendingReset)
	}
	var retry []byte
	for name, in := range timers.inputs {
		if name != fired.ScheduleName && strings.HasPrefix(name, fired.ScheduleName+"-r") {
			retry = in
			if want := h.Now().Add(reset.RetryAfter).Truncate(time.Second); !timers.set[name].Equal(want) {
				t.Fatalf("retry at %v, want %v", timers.set[name], want)
			}
		}
	}
	if retry == nil {
		t.Fatalf("no retry timer: %v", timers.set)
	}

	h.Store = real
	if _, err := h.Invoke(ctx, retry); err != nil {
		t.Fatal(err)
	}
	if mfa.disabled != 1 || sessionCount(t, h) != 0 {
		t.Fatalf("retry: disabled %d, sessions %d", mfa.disabled, sessionCount(t, h))
	}
	if n := mfaNotes(t, h); n[len(n)-1] != mfaResetSubject {
		t.Fatalf("notes %v", n)
	}
	if p, _ := real.GetProfile(ctx, userA); p.PendingReset != nil {
		t.Fatalf("still pending %+v", p.PendingReset)
	}
}

// clickingNotes delivers each test note, then follows its cancel link at once, while the
// request that sent it is still running.
type clickingNotes struct {
	store.Store
	h      *Handler
	t      *testing.T
	status int
}

func (c *clickingNotes) PutTestNote(ctx context.Context, email, note string, now time.Time) error {
	if err := c.Store.PutTestNote(ctx, email, note, now); err != nil {
		return err
	}
	if i := strings.Index(note, "#"); i >= 0 {
		c.status, _ = call(c.t, c.h, "POST /reset/cancel", `{"token":"`+note[i+1:]+`"}`, nil, nil)
	}
	return nil
}

// TPASS-150 AC1/AC3: the cancel link works the moment it is delivered, even before the
// request that sent it has answered; the cancelled reset never completes.
func TestMFAResetLinkWorksWhileTheRequestRuns(t *testing.T) {
	h, mfa, timers := mfaHandler(t)
	ctx := context.Background()
	real := h.Store
	clicker := &clickingNotes{Store: real, h: h, t: t}
	h.Store = clicker
	if s, _ := call(t, h, "POST /mfa/reset", mfaBody(mfaEmail, rightHash, ""), nil, nil); s != http.StatusAccepted {
		t.Fatalf("start: %d", s)
	}
	h.Store = real
	if clicker.status != http.StatusOK {
		t.Fatalf("link followed on arrival: %d", clicker.status)
	}
	var input []byte
	for _, in := range timers.inputs {
		input = in
	}
	if p, _ := real.GetProfile(ctx, userA); p.PendingReset != nil || len(timers.set) != 0 {
		t.Fatalf("still pending: %+v, timers %v", p.PendingReset, timers.set)
	}
	if _, err := h.Invoke(ctx, input); err != nil || mfa.disabled != 0 {
		t.Fatalf("cancelled reset completed: %v, disabled %d", err, mfa.disabled)
	}
}

// A reset whose cancel email was never confirmed (the mark stayed) is dropped by its timer.
func TestMFAResetUnannouncedIsDropped(t *testing.T) {
	h, mfa, _ := mfaHandler(t)
	ctx := context.Background()
	r, _, err := h.Resets.Prepare(userA, reset.TypeMFA)
	if err != nil {
		t.Fatal(err)
	}
	r.Unannounced = true
	if err := h.Resets.Begin(ctx, userA, r); err != nil {
		t.Fatal(err)
	}
	if err := h.CompleteReset(ctx, reset.Fired{UserID: userA, Type: reset.TypeMFA, ScheduleName: r.ScheduleName}); err != nil {
		t.Fatal(err)
	}
	if p, _ := h.Store.GetProfile(ctx, userA); mfa.disabled != 0 || sessionCount(t, h) != 2 || p.PendingReset != nil {
		t.Fatalf("unannounced reset: disabled %d, sessions %d, pending %+v", mfa.disabled, sessionCount(t, h), p.PendingReset)
	}
}

// TPASS-150 AC3: a cancel during the retry wait deletes the retry timer too.
func TestMFAResetCancelDeletesTheRetryTimer(t *testing.T) {
	h, mfa, timers := mfaHandler(t)
	ctx := context.Background()
	if s, _ := call(t, h, "POST /mfa/reset", mfaBody(mfaEmail, rightHash, ""), nil, nil); s != http.StatusAccepted {
		t.Fatal(s)
	}
	token := mfaNotes(t, h)[0][strings.Index(mfaNotes(t, h)[0], "#")+1:]
	p, _ := h.Store.GetProfile(ctx, userA)
	fired := reset.Fired{UserID: userA, Type: reset.TypeMFA, ScheduleName: p.PendingReset.ScheduleName}
	delete(timers.set, fired.ScheduleName) // the timer ran and deleted itself
	mfa.failDisable = true
	if err := h.CompleteReset(ctx, fired); err == nil {
		t.Fatal("failure not returned")
	}
	mfa.failDisable = false
	p, _ = h.Store.GetProfile(ctx, userA)
	if p.PendingReset == nil || p.PendingReset.RetryTimer == "" || len(timers.set) != 1 {
		t.Fatalf("retry not set up: %+v, timers %v", p.PendingReset, timers.set)
	}
	// The same event delivered again a minute later fails too: still one retry timer.
	h.Now = func() time.Time { return fixedNow.Add(time.Minute) }
	h.Resets.Now = h.Now
	mfa.failDisable = true
	if err := h.CompleteReset(ctx, fired); err == nil {
		t.Fatal("second failure not returned")
	}
	mfa.failDisable = false
	if p, _ := h.Store.GetProfile(ctx, userA); p.PendingReset == nil || len(timers.set) != 1 || timers.set[p.PendingReset.RetryTimer].IsZero() {
		t.Fatalf("retry timers after a second failure: %+v, %v", p.PendingReset, timers.set)
	}
	if s, _ := call(t, h, "POST /reset/cancel", `{"token":"`+token+`"}`, nil, nil); s != http.StatusOK {
		t.Fatalf("cancel: %d", s)
	}
	if len(timers.set) != 0 {
		t.Fatalf("timers left after the cancel: %v", timers.set)
	}
}

// The banner's cancel button, an instant reset cancelling a waiting one, and a timer that
// cannot be set leaving nothing pending.
func TestMFAResetCancelPaths(t *testing.T) {
	h, mfa, timers := mfaHandler(t)
	ctx := context.Background()
	me := map[string]string{"sub": userA}
	if s, _ := call(t, h, "DELETE /profile/pending-reset", "", nil, me); s != http.StatusNotFound {
		t.Fatalf("nothing pending: %d", s)
	}
	call(t, h, "POST /mfa/reset", mfaBody(mfaEmail, rightHash, ""), nil, nil)
	if s, res := call(t, h, "DELETE /profile/pending-reset", "", nil, me); s != http.StatusOK || res["cancelled"] != "mfa" || len(timers.set) != 0 {
		t.Fatalf("banner cancel: %d %v", s, res)
	}
	call(t, h, "POST /mfa/reset", mfaBody(mfaEmail, rightHash, ""), nil, nil)
	if s, _ := call(t, h, "POST /mfa/reset", mfaBody(mfaEmail, rightHash, rightKey), nil, nil); s != http.StatusOK || mfa.disabled != 1 {
		t.Fatalf("instant: %d", s)
	}
	if p, _ := h.Store.GetProfile(ctx, userA); p.PendingReset != nil || len(timers.set) != 0 {
		t.Fatalf("waiting reset left: %+v %v", p.PendingReset, timers.set)
	}
	timers.fail = true
	if s, _ := call(t, h, "POST /mfa/reset", mfaBody(mfaEmail, rightHash, ""), nil, nil); s != http.StatusInternalServerError {
		t.Fatalf("timer failure: %d", s)
	}
	if p, _ := h.Store.GetProfile(ctx, userA); p.PendingReset != nil {
		t.Fatalf("pending without a timer %+v", p.PendingReset)
	}
	h.MFA = nil
	if s, _ := call(t, h, "POST /mfa/reset", mfaBody(mfaEmail, rightHash, ""), nil, nil); s != http.StatusNotImplemented {
		t.Fatalf("not configured: %d", s)
	}
}
