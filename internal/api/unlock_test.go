package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-lambda-go/events"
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

var attempts atomic.Int64

// newAttempt is a fresh attempt id, as the portal makes one per wrong master password.
func newAttempt() string { return fmt.Sprintf("attempt-%08d", attempts.Add(1)) }

func attemptBody(id string) string { return `{"attempt":"` + id + `"}` }

func resetBody(id string) string { return `{"reset":"` + id + `"}` }

func wrongUnlock(t *testing.T, h *Handler) (int, map[string]any) {
	t.Helper()
	return call(t, h, "POST /unlock/failed", attemptBody(newAttempt()), nil, unlockClaims)
}

func TestFifthWrongUnlockEndsTheSession(t *testing.T) {
	h, m := newUnlockHandler(t)
	h.TestInbox = true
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
	if notes := testNotes(t, h, "demo@example.test"); len(notes) != 0 {
		t.Fatalf("notice before the 5th: %v", notes)
	}
	status, body := wrongUnlock(t, h)
	if status != http.StatusOK || body["ended"] != true || body["attemptsLeft"] != float64(0) {
		t.Fatalf("5th: %d %v", status, body)
	}
	// One notice to the token's address: a .test address goes to the test inbox, never email.
	if notes := testNotes(t, h, "demo@example.test"); len(notes) != 1 || notes[0] != wrongUnlockSubject {
		t.Errorf("test inbox %v", notes)
	}
	if len(m.to) != 0 {
		t.Errorf("emailed a .test address: %v", m.to)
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
		if status, body := call(t, h, "POST /unlock/succeeded", resetBody(newAttempt()), nil, unlockClaims); status != http.StatusNoContent {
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
	if status, body := call(t, h, "POST /unlock/failed", attemptBody(newAttempt()), nil, map[string]string{"sub": userA}); status != http.StatusNotFound || body["error"] != "no_profile" {
		t.Errorf("%d %v", status, body)
	}
}

// testNotes reads the notices in the test inbox of a .test address.
func testNotes(t *testing.T, h *Handler, email string) []string {
	t.Helper()
	res, err := h.Handle(context.Background(), request{RouteKey: "GET /test-inbox",
		QueryStringParameters: map[string]string{"email": email}})
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode == http.StatusNotFound {
		return nil
	}
	var got testInboxView
	if err := json.Unmarshal([]byte(res.Body), &got); err != nil {
		t.Fatal(err)
	}
	return got.Notifications
}

// A real address gets the notice by email, and nothing lands in the test inbox.
func TestFifthWrongUnlockEmailsARealAddress(t *testing.T) {
	h, m := newUnlockHandler(t)
	h.TestInbox = true
	claims := map[string]string{"sub": userA, "email": "demo@example.com", "origin_jti": "jti-u"}
	for i := 0; i < MaxWrongUnlocks; i++ {
		call(t, h, "POST /unlock/failed", attemptBody(newAttempt()), nil, claims)
	}
	if len(m.to) != 1 || m.to[0] != "demo@example.com" || m.subjects[0] != wrongUnlockSubject {
		t.Errorf("mail %v %v", m.to, m.subjects)
	}
	if notes := testNotes(t, h, "demo@example.test"); len(notes) != 0 {
		t.Errorf("test inbox %v", notes)
	}
}

// Without TestInbox (production) a .test address gets nothing at all.
func TestWrongUnlockNoticeIsDroppedWithoutTestInbox(t *testing.T) {
	h, m := newUnlockHandler(t)
	for i := 0; i < MaxWrongUnlocks; i++ {
		wrongUnlock(t, h)
	}
	if len(m.to) != 0 {
		t.Errorf("mail %v", m.to)
	}
	if n, _ := h.Store.GetTestNotes(context.Background(), "demo@example.test", h.Now()); len(n) != 0 {
		t.Errorf("stored %v", n)
	}
}

// Two wrong passwords at once after the 4th: both pass the session check, but only the one
// that ends the session sends the notice. The other finds it gone, resets the count and
// sends nothing.
func TestOverlappingFifthWrongUnlockSendsOneNotice(t *testing.T) {
	h, _ := newUnlockHandler(t)
	h.TestInbox = true
	for i := 1; i < MaxWrongUnlocks; i++ {
		wrongUnlock(t, h)
	}
	req := request{RouteKey: "POST /unlock/failed", Body: attemptBody(newAttempt())}
	req.RequestContext.Authorizer = &events.APIGatewayV2HTTPRequestContextAuthorizerDescription{
		JWT: &events.APIGatewayV2HTTPRequestContextAuthorizerJWTDescription{Claims: unlockClaims},
	}
	ctx := context.Background()
	// Both requests are past the session check: the first ends the session ...
	if res := h.unlockFailed(ctx, req, userA); res.StatusCode != http.StatusOK || !strings.Contains(res.Body, `"ended":true`) {
		t.Fatalf("first: %d %s", res.StatusCode, res.Body)
	}
	// ... and the second, counted as the 6th before the first reset, finds it ended.
	if _, err := h.Store.AddWrongUnlock(ctx, userA, newAttempt(), nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxWrongUnlocks-2; i++ {
		_, _ = h.Store.AddWrongUnlock(ctx, userA, newAttempt(), nil)
	}
	req.Body = attemptBody(newAttempt())
	if res := h.unlockFailed(ctx, req, userA); res.StatusCode != http.StatusOK || !strings.Contains(res.Body, `"ended":true`) {
		t.Fatalf("second: %d %s", res.StatusCode, res.Body)
	}
	if notes := testNotes(t, h, "demo@example.test"); len(notes) != 1 {
		t.Errorf("notices %v", notes)
	}
	if p, _ := h.Store.GetProfile(ctx, userA); p.Lockout.WrongUnlock != 0 {
		t.Errorf("count %d", p.Lockout.WrongUnlock)
	}
}

// TPASS-174: a report sent again with the same attempt id (its answer was lost) is not counted
// twice, and a body without a valid id is refused. Codex's case: the first report counted but
// its answer was lost; four wrong passwords must still leave one attempt.
func TestResentWrongUnlockIsCountedOnce(t *testing.T) {
	h, m := newUnlockHandler(t)
	for _, body := range []string{"", "{}", `{"attempt":"short"}`, `{"attempt":"has spaces in it"}`} {
		if status, res := call(t, h, "POST /unlock/failed", body, nil, unlockClaims); status != http.StatusBadRequest || res["error"] != "invalid_attempt" {
			t.Fatalf("body %q: %d %v", body, status, res)
		}
	}
	first := newAttempt()
	for i := 0; i < 2; i++ {
		if status, res := call(t, h, "POST /unlock/failed", attemptBody(first), nil, unlockClaims); status != http.StatusOK || res["attemptsLeft"] != float64(4) {
			t.Fatalf("report %d of the first attempt: %d %v", i+1, status, res)
		}
	}
	for want := 3; want >= 1; want-- {
		if _, res := wrongUnlock(t, h); res["attemptsLeft"] != float64(want) || res["ended"] != false {
			t.Fatalf("want %d left: %v", want, res)
		}
	}
	if len(m.to) != 0 {
		t.Fatalf("notice after 4 attempts: %v", m.to)
	}
	// After a reset the ids are forgotten, so the count starts again.
	call(t, h, "POST /unlock/succeeded", resetBody(newAttempt()), nil, unlockClaims)
	if _, res := call(t, h, "POST /unlock/failed", attemptBody(first), nil, unlockClaims); res["attemptsLeft"] != float64(4) {
		t.Fatalf("after reset: %v", res)
	}
}

// A right password's reset sent again because its answer was lost does not clear the wrong
// passwords entered after it (in another tab), and a reset needs an id.
func TestResentResetIsAppliedOnce(t *testing.T) {
	h, _ := newUnlockHandler(t)
	for _, body := range []string{"", `{}`, `{"reset":"short"}`, `{"reset":"has spaces in it"}`} {
		if status, res := call(t, h, "POST /unlock/succeeded", body, nil, unlockClaims); status != http.StatusBadRequest || res["error"] != "invalid_reset" {
			t.Fatalf("body %q: %d %v", body, status, res)
		}
	}
	reset := newAttempt()
	if status, _ := call(t, h, "POST /unlock/succeeded", resetBody(reset), nil, unlockClaims); status != http.StatusNoContent {
		t.Fatalf("reset: %d", status)
	}
	for i := 1; i < MaxWrongUnlocks; i++ {
		wrongUnlock(t, h)
	}
	if status, _ := call(t, h, "POST /unlock/succeeded", resetBody(reset), nil, unlockClaims); status != http.StatusNoContent {
		t.Fatalf("resent reset: %d", status)
	}
	if _, res := wrongUnlock(t, h); res["ended"] != true {
		t.Fatalf("5th wrong password after a resent reset: %v", res)
	}
}

// A wrong password reported with an older reset than the last one applied (it was on its way
// while another tab's right password reset the count) is not counted: 200 stale with the
// last reset, and 5 wrong passwords after that reset still end the session. Fake data.
func TestWrongUnlockOvertakenByAResetIsNotCounted(t *testing.T) {
	h, _ := newUnlockHandler(t)
	since := func(id, reset string) string { return `{"attempt":"` + id + `","since":"` + reset + `"}` }
	old, reset := newAttempt(), newAttempt()
	if status, _ := call(t, h, "POST /unlock/succeeded", resetBody(old), nil, unlockClaims); status != http.StatusNoContent {
		t.Fatalf("first reset: %d", status)
	}
	if status, _ := call(t, h, "POST /unlock/succeeded", resetBody(reset), nil, unlockClaims); status != http.StatusNoContent {
		t.Fatalf("reset: %d", status)
	}
	status, res := call(t, h, "POST /unlock/failed", since(newAttempt(), old), nil, unlockClaims)
	if status != http.StatusOK || res["stale"] != true || res["reset"] != reset || res["attemptsLeft"] != float64(MaxWrongUnlocks) {
		t.Fatalf("overtaken report: %d %v", status, res)
	}
	if status, _ := call(t, h, "POST /unlock/failed", `{"attempt":"`+newAttempt()+`","since":"bad id"}`, nil, unlockClaims); status != http.StatusBadRequest {
		t.Fatalf("bad since: %d", status)
	}
	for i := 1; i < MaxWrongUnlocks; i++ {
		if _, res := call(t, h, "POST /unlock/failed", since(newAttempt(), reset), nil, unlockClaims); res["attemptsLeft"] != float64(MaxWrongUnlocks-i) {
			t.Fatalf("failure %d: %v", i, res)
		}
	}
	if _, res := call(t, h, "POST /unlock/failed", since(newAttempt(), reset), nil, unlockClaims); res["ended"] != true {
		t.Fatalf("5th: %v", res)
	}
}
