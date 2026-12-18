package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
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

func wrongUnlock(t *testing.T, h *Handler) (int, map[string]any) {
	t.Helper()
	return call(t, h, "POST /unlock/failed", "", nil, unlockClaims)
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
		call(t, h, "POST /unlock/failed", "", nil, claims)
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
	req := request{RouteKey: "POST /unlock/failed"}
	req.RequestContext.Authorizer = &events.APIGatewayV2HTTPRequestContextAuthorizerDescription{
		JWT: &events.APIGatewayV2HTTPRequestContextAuthorizerJWTDescription{Claims: unlockClaims},
	}
	ctx := context.Background()
	// Both requests are past the session check: the first ends the session ...
	if res := h.unlockFailed(ctx, req, userA); res.StatusCode != http.StatusOK || !strings.Contains(res.Body, `"ended":true`) {
		t.Fatalf("first: %d %s", res.StatusCode, res.Body)
	}
	// ... and the second, counted as the 6th before the first reset, finds it ended.
	if _, err := h.Store.AddWrongUnlock(ctx, userA); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxWrongUnlocks-2; i++ {
		_, _ = h.Store.AddWrongUnlock(ctx, userA)
	}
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
