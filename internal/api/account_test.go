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

// TPASS-158 tests. Fake data only.

type fakeUsers struct {
	deleted []string
	fail    bool
}

func (f *fakeUsers) DeleteUser(_ context.Context, user string) error {
	if f.fail {
		return errors.New("cognito unavailable")
	}
	f.deleted = append(f.deleted, user)
	return nil
}

// deleteHandler is masterHandler's account (vault, one entry, three sessions) with a pending
// MFA reset whose timer is set.
func deleteHandler(t *testing.T) (*Handler, *fakeUsers, *fakeTimers) {
	t.Helper()
	h, _ := masterHandler(t)
	users := &fakeUsers{}
	timers := &fakeTimers{set: map[string]time.Time{}, inputs: map[string][]byte{}}
	h.Users = users
	h.Resets = &reset.Pending{Store: h.Store, Timers: timers, Now: h.Now, Wait: time.Hour}
	if _, _, err := h.Resets.Start(context.Background(), userA, reset.TypeMFA); err != nil {
		t.Fatal(err)
	}
	if len(timers.set) != 1 {
		t.Fatal("no timer")
	}
	return h, users, timers
}

// AC1: without a sign-in from the last 5 minutes, nothing is deleted.
func TestDeleteAccountNeedsARecentSignIn(t *testing.T) {
	h, users, _ := deleteHandler(t)
	if s, res := call(t, h, "DELETE /account", "", nil, masterClaims(301)); s != http.StatusForbidden || res["error"] != "reauth_required" {
		t.Fatalf("%d %v", s, res)
	}
	if _, err := h.Store.GetProfile(context.Background(), userA); err != nil || len(users.deleted) != 0 {
		t.Fatalf("deleted anyway: %v %v", err, users.deleted)
	}
}

// AC2, AC3, story AC3-AC5: every record, the timer and the Cognito user go; the email says
// backups are cleared within 30 days; the same email can sign up again.
func TestDeleteAccount(t *testing.T) {
	h, users, timers := deleteHandler(t)
	ctx := context.Background()
	if s, res := call(t, h, "DELETE /account", "", nil, masterClaims(0)); s != http.StatusNoContent {
		t.Fatalf("%d %v", s, res)
	}
	if _, err := h.Store.GetProfile(ctx, userA); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("profile: %v", err)
	}
	if items, _ := h.Store.ListItems(ctx, userA); len(items) != 0 {
		t.Errorf("items %d", len(items))
	}
	if n := len(liveSessions(t, h)); n != 0 {
		t.Errorf("sessions %d", n)
	}
	if len(timers.set) != 0 || len(timers.deleted) != 1 {
		t.Errorf("timer left: %v", timers.set)
	}
	if len(users.deleted) != 1 || users.deleted[0] != userA {
		t.Errorf("cognito %v", users.deleted)
	}
	n := notes(t, h)
	if len(n) != 1 || !strings.HasPrefix(n[0], accountDeletedSubject) || !strings.Contains(n[0], "within 30 days") {
		t.Errorf("notes %v", n)
	}
	if _, err := h.Store.GetPrelogin(ctx, store.EmailHash("mp@example.test")); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("prelogin: %v", err)
	}
	if err := h.Store.CreateSignup(ctx, "new-user", store.EmailHash("mp@example.test"), "2026-12-19T12:00:00Z", store.Verification{CodeHash: "h"}); err != nil {
		t.Errorf("sign up again: %v", err)
	}
}

// A failure part way can be retried with the same sign-in, which finishes the job.
func TestDeleteAccountRetries(t *testing.T) {
	h, users, _ := deleteHandler(t)
	users.fail = true
	if s, _ := call(t, h, "DELETE /account", "", nil, masterClaims(0)); s != http.StatusInternalServerError {
		t.Fatalf("with Cognito down: %d", s)
	}
	if len(liveSessions(t, h)) == 0 {
		t.Fatal("sessions gone before the Cognito user")
	}
	users.fail = false
	if s, res := call(t, h, "DELETE /account", "", nil, masterClaims(0)); s != http.StatusNoContent {
		t.Fatalf("retry: %d %v", s, res)
	}
	if len(users.deleted) != 1 || len(liveSessions(t, h)) != 0 {
		t.Errorf("after retry: %v, %d sessions", users.deleted, len(liveSessions(t, h)))
	}
}

// failSessionStore fails deleting one session, as a throttled table would.
type failSessionStore struct {
	store.Store
	fail string
}

func (f *failSessionStore) DeleteSession(ctx context.Context, user, id string) error {
	if id == f.fail {
		return errors.New("throttled")
	}
	return f.Store.DeleteSession(ctx, user, id)
}

// The asking sign-in's session is deleted only after every other one, so when another
// session cannot be deleted the same sign-in can send the request again and finish.
func TestDeleteAccountKeepsTheAskingSessionUntilLast(t *testing.T) {
	h, users, _ := deleteHandler(t)
	var other string
	for _, s := range liveSessions(t, h) {
		if s != "jti-here" {
			other = s
		}
	}
	base := h.Store
	h.Store = &failSessionStore{Store: base, fail: other}
	if s, _ := call(t, h, "DELETE /account", "", nil, masterClaims(0)); s != http.StatusInternalServerError {
		t.Fatalf("with a session stuck: %d", s)
	}
	if _, err := base.GetSession(context.Background(), userA, "jti-here"); err != nil {
		t.Fatalf("the asking session went first: %v", err)
	}
	h.Store = base
	if s, res := call(t, h, "DELETE /account", "", nil, masterClaims(0)); s != http.StatusNoContent {
		t.Fatalf("retry: %d %v", s, res)
	}
	if len(users.deleted) != 2 || len(liveSessions(t, h)) != 0 {
		t.Errorf("after retry: %v, %d sessions", users.deleted, len(liveSessions(t, h)))
	}
}

// A sign-in registered while the deletion runs (POST /sessions in flight) is refused, so no
// session or device record is left behind. Fake data.
func TestDeleteAccountRefusesLateSignIns(t *testing.T) {
	h, _, _ := deleteHandler(t)
	if s, res := call(t, h, "DELETE /account", "", nil, masterClaims(0)); s != http.StatusNoContent {
		t.Fatalf("%d %v", s, res)
	}
	claims := map[string]string{"sub": userA, "email": "mp@example.test", "origin_jti": "jti-late"}
	if s, res := callWith(t, h, "POST /sessions", map[string]string{"user-agent": chromeMac}, claims); s != http.StatusGone || res["error"] != "account_closed" {
		t.Fatalf("late sign-in: %d %v", s, res)
	}
	if n := len(liveSessions(t, h)); n != 0 {
		t.Errorf("sessions %d", n)
	}
}

// A deletion that failed part-way can be sent again after the 5-minute sign-in window: the
// started deletion is the proof that the user asked. A sign-in this old with no deletion
// started is still refused (TestDeleteAccountNeedsARecentSignIn). Fake data.
func TestDeleteAccountResumesAfterTheReauthWindow(t *testing.T) {
	h, users, _ := deleteHandler(t)
	users.fail = true
	if s, _ := call(t, h, "DELETE /account", "", nil, masterClaims(0)); s != http.StatusInternalServerError {
		t.Fatalf("with Cognito down: %d", s)
	}
	users.fail = false
	if s, res := call(t, h, "DELETE /account", "", nil, masterClaims(3600)); s != http.StatusNoContent {
		t.Fatalf("retry an hour later: %d %v", s, res)
	}
	if len(users.deleted) != 1 || len(liveSessions(t, h)) != 0 {
		t.Errorf("after retry: %v, %d sessions", users.deleted, len(liveSessions(t, h)))
	}
}

// hookTimers runs before once, as the first Create starts, to put another request in between
// storing a reset and setting its timer.
type hookTimers struct {
	*fakeTimers
	before func()
}

func (f *hookTimers) Create(ctx context.Context, name string, at time.Time, input []byte) error {
	if b := f.before; b != nil {
		f.before = nil
		b()
	}
	return f.fakeTimers.Create(ctx, name, at, input)
}

// A lost-MFA reset that races the deletion leaves no timer: stored before the deletion read
// the profile, its timer is removed after it is set; asked after, it is refused. Fake data.
func TestDeleteAccountLeavesNoResetTimer(t *testing.T) {
	h, _ := masterHandler(t)
	ctx := context.Background()
	h.Users = &fakeUsers{}
	timers := &hookTimers{fakeTimers: &fakeTimers{set: map[string]time.Time{}, inputs: map[string][]byte{}}}
	h.Resets = &reset.Pending{Store: h.Store, Timers: timers, Now: h.Now, Wait: time.Hour}
	timers.before = func() {
		if s, res := call(t, h, "DELETE /account", "", nil, masterClaims(0)); s != http.StatusNoContent {
			t.Errorf("deletion: %d %v", s, res)
		}
	}
	if _, _, err := h.Resets.Start(ctx, userA, reset.TypeMFA); !errors.Is(err, store.ErrClosed) {
		t.Errorf("reset during the deletion: %v", err)
	}
	if len(timers.set) != 0 {
		t.Errorf("timer left: %v", timers.set)
	}
	if _, _, err := h.Resets.Start(ctx, userA, reset.TypeMFA); !errors.Is(err, store.ErrClosed) {
		t.Errorf("reset after the deletion: %v", err)
	}
	if len(timers.set) != 0 {
		t.Errorf("timer set after the deletion: %v", timers.set)
	}
}

// closingErrStore fails the deletion check that follows a reset's timer.
type closingErrStore struct{ store.Store }

func (closingErrStore) AccountClosing(context.Context, string) (bool, error) {
	return false, errors.New("read failed")
}

func TestResetStartRollsBackWhenTheDeletionCheckFails(t *testing.T) {
	h, _ := masterHandler(t)
	ctx := context.Background()
	timers := &fakeTimers{set: map[string]time.Time{}, inputs: map[string][]byte{}}
	h.Resets = &reset.Pending{Store: closingErrStore{h.Store}, Timers: timers, Now: h.Now, Wait: time.Hour}
	if _, _, err := h.Resets.Start(ctx, userA, reset.TypeMFA); err == nil {
		t.Fatal("reset started without the deletion check")
	}
	if len(timers.set) != 0 {
		t.Errorf("timer left: %v", timers.set)
	}
	if p, _ := h.Store.GetProfile(ctx, userA); p.PendingReset != nil {
		t.Errorf("pending reset left without a timer: %+v", p.PendingReset)
	}
	// A retry is not refused as reset_pending.
	h.Resets.Store = h.Store
	if _, _, err := h.Resets.Start(ctx, userA, reset.TypeMFA); err != nil {
		t.Errorf("retry: %v", err)
	}
}

func TestUnlockResetRefusedWhileTheAccountIsDeleted(t *testing.T) {
	h, _ := masterHandler(t)
	if err := h.Store.CloseAccount(context.Background(), userA); err != nil {
		t.Fatal(err)
	}
	if s, res := call(t, h, "POST /unlock/succeeded", `{"reset":"r-0123456789abcdef"}`, nil, masterClaims(0)); s != http.StatusGone {
		t.Errorf("reset during the deletion: %d %v", s, res)
	}
}
