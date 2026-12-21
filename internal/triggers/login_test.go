package triggers

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/store"
)

const lockUser = "7c1d2e3f-4a5b-4c6d-8e9f-0a1b2c3d4e5f"

// lockHandler has a sign-up record for lockUser at a clock the test moves.
func lockHandler(t *testing.T, email string) (*Handler, *store.Memory, *time.Time, *fakeCheck) {
	t.Helper()
	mem := store.NewMemory()
	clock := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	check := &fakeCheck{}
	h := &Handler{Store: mem, Now: func() time.Time { return clock }, TestInbox: true, HumanCheck: check}
	if err := mem.CreateSignup(context.Background(), lockUser, store.EmailHash(email), clock.Format(time.RFC3339), store.Verification{}); err != nil {
		t.Fatal(err)
	}
	return h, mem, &clock, check
}

// fakeCheck passes only the token Turnstile's always-pass test keys produce.
type fakeCheck struct {
	tokens []string
	during func() // runs while the token is being verified
}

func (f *fakeCheck) Verify(_ context.Context, token string) (bool, error) {
	f.tokens = append(f.tokens, token)
	if f.during != nil {
		run := f.during
		f.during = nil
		run()
	}
	return token == "XXXX.DUMMY.TOKEN.XXXX", nil
}

func authEv(source, email, token string) json.RawMessage {
	req := map[string]any{"userAttributes": map[string]string{"email": email}}
	if token != "" {
		req["validationData"] = map[string]string{TurnstileField: token}
	}
	b, _ := json.Marshal(map[string]any{"triggerSource": source, "userName": lockUser, "request": req, "response": map[string]any{}})
	return b
}

// attempt runs the pre-authentication trigger and reports whether Cognito may go on.
func attempt(t *testing.T, h *Handler, email, token string) bool {
	t.Helper()
	in := authEv("PreAuthentication_Authentication", email, token)
	out, err := h.Handle(context.Background(), in)
	if err != nil {
		if err.Error() != HumanCheckRequired {
			t.Fatalf("unexpected error %v", err)
		}
		return false
	}
	if string(out) != string(in) {
		t.Fatalf("event changed: %s", out)
	}
	return true
}

func success(t *testing.T, h *Handler, email string) {
	t.Helper()
	if _, err := h.Handle(context.Background(), authEv("PostAuthentication_Authentication", email, "")); err != nil {
		t.Fatal(err)
	}
}

// TPASS-139 AC1, AC2 (api #20 review): the 5th attempt in 15 minutes without a success sets
// lockedUntil = now + 15 minutes and the human check, and sends one email, at once, with
// no further request. It goes on to the password check; every attempt after it during the
// lock is refused with the same error, even one that would succeed.
func TestFifthAttemptLocksForFifteenMinutes(t *testing.T) {
	const email = "lock@example.test"
	h, mem, clock, _ := lockHandler(t, email)
	for i := 1; i < LoginLimit; i++ {
		if !attempt(t, h, email, "") {
			t.Fatalf("attempt %d refused", i)
		}
		*clock = clock.Add(time.Minute)
	}
	if l, _ := mem.GetLoginLockout(context.Background(), lockUser); l.LockedUntil != "" || l.CaptchaRequired {
		t.Fatalf("locked after 4 attempts: %+v", l)
	}
	fifth := *clock
	if !attempt(t, h, email, "") {
		t.Fatal("the 5th attempt was not let through to the password check")
	}
	// Read before any other request, with the clock where the 5th attempt left it.
	l, _ := mem.GetLoginLockout(context.Background(), lockUser)
	if want := fifth.Add(LoginLock).Format(time.RFC3339); l.LockedUntil != want || !l.CaptchaRequired {
		t.Fatalf("lockout %+v, want lockedUntil %s", l, want)
	}
	notes, _ := mem.GetTestNotes(context.Background(), email, *clock)
	if len(notes) != 1 || notes[0] != lockSubject {
		t.Fatalf("lock emails after the 5th attempt %q", notes)
	}
	for i := 0; i < 3; i++ {
		*clock = clock.Add(4 * time.Minute)
		if attempt(t, h, email, "XXXX.DUMMY.TOKEN.XXXX") {
			t.Fatal("attempt during the lock was let through")
		}
	}
	if l2, _ := mem.GetLoginLockout(context.Background(), lockUser); l2.LockedUntil != l.LockedUntil {
		t.Fatalf("a later attempt moved the lock: %+v", l2)
	}
	notes, _ = mem.GetTestNotes(context.Background(), email, *clock)
	if len(notes) != 1 {
		t.Fatalf("lock emails %q", notes)
	}
}

// The 5th attempt that succeeds (its post-authentication runs) ends the lock it started and
// its human check; the next sign-in needs neither. Its lock email has gone out.
func TestFifthAttemptThatSucceedsEndsTheLock(t *testing.T) {
	const email = "fifth@example.test"
	h, mem, _, _ := lockHandler(t, email)
	for i := 1; i <= LoginLimit; i++ {
		if !attempt(t, h, email, "") {
			t.Fatalf("attempt %d refused", i)
		}
	}
	success(t, h, email)
	if l, _ := mem.GetLoginLockout(context.Background(), lockUser); l != (store.LoginLockout{}) {
		t.Fatalf("after the 5th succeeded %+v", l)
	}
	if !attempt(t, h, email, "") {
		t.Fatal("the next sign-in was refused")
	}
}

// TPASS-27 AC4 and TPASS-140 AC1: the lock ends by itself; after it, an attempt without a
// passing Turnstile token is refused, and one with it goes on and clears the check flag.
func TestAfterTheLockAHumanCheckComesFirst(t *testing.T) {
	const email = "after@example.test"
	h, mem, clock, check := lockHandler(t, email)
	for i := 0; i <= LoginLimit; i++ {
		attempt(t, h, email, "")
	}
	*clock = clock.Add(LoginLock)
	if attempt(t, h, email, "") {
		t.Fatal("no token after the lock was let through")
	}
	if attempt(t, h, email, "a-failing-token") {
		t.Fatal("failing token was let through")
	}
	if !attempt(t, h, email, "XXXX.DUMMY.TOKEN.XXXX") {
		t.Fatal("passing token refused after the lock")
	}
	if l, _ := mem.GetLoginLockout(context.Background(), lockUser); l.CaptchaRequired || l.Attempts != 1 {
		t.Fatalf("after the check %+v", l)
	}
	if !attempt(t, h, email, "") {
		t.Fatal("attempt after a passed check was refused")
	}
	if len(check.tokens) != 2 {
		t.Fatalf("checked tokens %q", check.tokens)
	}
	// Still a single lock email.
	if notes, _ := mem.GetTestNotes(context.Background(), email, *clock); len(notes) != 1 {
		t.Fatalf("lock emails %q", notes)
	}
}

// A check that was slow to verify answers the lock it was asked for. When a newer lock
// has started meanwhile, the attempt is refused and the newer lock still asks for a check
// once it ends.
func TestSlowCheckDoesNotClearANewerLock(t *testing.T) {
	const email = "slow@example.test"
	h, mem, clock, check := lockHandler(t, email)
	for i := 0; i <= LoginLimit; i++ {
		attempt(t, h, email, "")
	}
	*clock = clock.Add(LoginLock)
	check.during = func() {
		// Another attempt passes its check and five more fail, then the sixth locks again.
		inner := &Handler{Store: h.Store, Now: h.Now, TestInbox: true, HumanCheck: &fakeCheck{}}
		for i := 0; i <= LoginLimit+1; i++ {
			attempt(t, inner, email, "XXXX.DUMMY.TOKEN.XXXX")
		}
	}
	if attempt(t, h, email, "XXXX.DUMMY.TOKEN.XXXX") {
		t.Fatal("a slow check was let through during a newer lock")
	}
	l, _ := mem.GetLoginLockout(context.Background(), lockUser)
	if !l.CaptchaRequired || l.LockedUntil <= clock.Format(time.RFC3339) {
		t.Fatalf("newer lock lost its check %+v", l)
	}
	*clock = clock.Add(LoginLock)
	if attempt(t, h, email, "") {
		t.Fatal("no token after the newer lock was let through")
	}
}

// TPASS-27 AC5: a successful sign-in clears the count: 4 failures, 1 success (the 5th
// attempt, which started a lock and sent its email), then 4 more failures do not lock.
func TestSuccessResetsTheCount(t *testing.T) {
	const email = "reset@example.test"
	h, mem, _, _ := lockHandler(t, email)
	for i := 0; i < 4; i++ {
		attempt(t, h, email, "")
	}
	if !attempt(t, h, email, "") {
		t.Fatal("5th attempt refused")
	}
	success(t, h, email)
	for i := 1; i < LoginLimit; i++ {
		if !attempt(t, h, email, "") {
			t.Fatalf("attempt %d after the success refused", i)
		}
	}
	if l, _ := mem.GetLoginLockout(context.Background(), lockUser); l.LockedUntil != "" || l.Attempts != LoginLimit-1 {
		t.Fatalf("lockout %+v", l)
	}
}

// The window is 15 minutes from its first attempt: attempts spread wider never lock.
func TestAttemptsOutsideTheWindowDoNotLock(t *testing.T) {
	const email = "slow@example.test"
	h, _, clock, _ := lockHandler(t, email)
	for i := 0; i < 12; i++ {
		if !attempt(t, h, email, "") {
			t.Fatalf("attempt %d refused", i+1)
		}
		*clock = clock.Add(4 * time.Minute)
	}
}

// The lock email goes through Brevo for a real address, never to the test inbox, and a
// .test address without the test inbox gets nothing.
func TestLockEmailDelivery(t *testing.T) {
	mail := &recordMail{}
	h, mem, _, _ := lockHandler(t, "real@example.com")
	h.Mail = mail
	for i := 0; i <= LoginLimit; i++ {
		attempt(t, h, "real@example.com", "")
	}
	if len(mail.to) != 1 || mail.to[0] != "real@example.com" {
		t.Fatalf("sent to %q", mail.to)
	}
	if notes, _ := mem.GetTestNotes(context.Background(), "real@example.com", time.Now()); len(notes) != 0 {
		t.Fatalf("test inbox %q", notes)
	}

	h2, mem2, clock2, _ := lockHandler(t, "quiet@example.test")
	h2.TestInbox = false
	h2.Mail = mail
	for i := 0; i <= LoginLimit; i++ {
		attempt(t, h2, "quiet@example.test", "")
	}
	if notes, _ := mem2.GetTestNotes(context.Background(), "quiet@example.test", *clock2); len(notes) != 0 || len(mail.to) != 1 {
		t.Fatalf("dropped notice went out: %q %q", notes, mail.to)
	}
}

// Without a checker (or with one that errors) a sign-in that needs a check is refused.
func TestNoHumanCheckRefuses(t *testing.T) {
	const email = "nocheck@example.test"
	h, _, clock, _ := lockHandler(t, email)
	h.HumanCheck = nil
	for i := 0; i <= LoginLimit; i++ {
		attempt(t, h, email, "")
	}
	*clock = clock.Add(LoginLock)
	if attempt(t, h, email, "XXXX.DUMMY.TOKEN.XXXX") {
		t.Fatal("let through without a checker")
	}
}

// Cognito calls pre-authentication with userNotFound for an unknown user (the app client
// prevents user existence errors), and an account the cleanup removed has no record: both
// pass through so Cognito answers as for any failed sign-in.
func TestUnknownUsersPassThrough(t *testing.T) {
	h, _ := handler()
	for _, in := range []string{
		`{"triggerSource":"PreAuthentication_Authentication","userName":"x","request":{"userNotFound":true},"response":{}}`,
		`{"triggerSource":"PreAuthentication_Authentication","userName":"gone","request":{},"response":{}}`,
		`{"triggerSource":"PostAuthentication_Authentication","userName":"gone","request":{},"response":{}}`,
	} {
		out, err := h.Handle(context.Background(), json.RawMessage(in))
		if err != nil || string(out) != in {
			t.Errorf("%s: out %s err %v", in, out, err)
		}
	}
}
