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
