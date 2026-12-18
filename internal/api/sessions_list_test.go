package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/session"
)

// signIns records three sign-ins of userA (jti-1 on a Mac, jti-2 and jti-3 on phones) and one
// of userB (jti-b), and returns the claims of each.
func signIns(t *testing.T, h *Handler) (a1, a2, a3, b map[string]string) {
	t.Helper()
	iphone := "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"
	a1 = map[string]string{"sub": userA, "origin_jti": "jti-1"}
	a2 = map[string]string{"sub": userA, "origin_jti": "jti-2"}
	a3 = map[string]string{"sub": userA, "origin_jti": "jti-3"}
	b = map[string]string{"sub": userB, "origin_jti": "jti-b"}
	for i, c := range []struct {
		claims map[string]string
		ua     string
	}{{a1, chromeMac}, {a2, iphone}, {a3, iphone}, {b, chromeMac}} {
		// Each later sign-in is a minute newer, so the list order is known.
		at := fixedNow.Add(time.Duration(i) * time.Minute)
		rec := session.New(c.claims["origin_jti"], c.ua, "Cairo, EG", at)
		if err := h.Store.CreateSession(context.Background(), c.claims["sub"], rec); err != nil {
			t.Fatal(err)
		}
	}
	return
}

func sessionIDs(body map[string]any) (ids []string, current []bool) {
	list, _ := body["sessions"].([]any)
	for _, v := range list {
		s := v.(map[string]any)
		ids = append(ids, s["id"].(string))
		current = append(current, s["current"].(bool))
	}
	return
}

func TestListSessionsMarksTheCaller(t *testing.T) {
	h := newVerifiedHandler(t)
	_, a2, _, _ := signIns(t, h)

	status, body := call(t, h, "GET /sessions", "", nil, a2)
	if status != http.StatusOK {
		t.Fatalf("%d %v", status, body)
	}
	ids, current := sessionIDs(body)
	// The caller first, then by last activity, newest first; never userB's session.
	if len(ids) != 3 || ids[0] != "jti-2" || ids[1] != "jti-3" || ids[2] != "jti-1" {
		t.Fatalf("ids %v", ids)
	}
	if !current[0] || current[1] || current[2] {
		t.Errorf("current %v", current)
	}
	first := body["sessions"].([]any)[2].(map[string]any)
	for k, want := range map[string]string{"device": "Mac", "browser": "Chrome", "location": "Cairo, EG", "lastActiveAt": "2026-12-09T12:00:00Z"} {
		if first[k] != want {
			t.Errorf("%s = %v, want %s", k, first[k], want)
		}
	}
}

func TestListSessionsLeavesOutExpired(t *testing.T) {
	h := newVerifiedHandler(t)
	ctx := context.Background()
	old := session.New("jti-old", chromeMac, "", fixedNow.Add(-session.Lifetime))
	if err := h.Store.CreateSession(ctx, userA, old); err != nil {
		t.Fatal(err)
	}
	_, _, a3, _ := signIns(t, h)
	_, body := call(t, h, "GET /sessions", "", nil, a3)
	if ids, _ := sessionIDs(body); len(ids) != 3 {
		t.Errorf("ids %v", ids)
	}
}

func TestEndOneSession(t *testing.T) {
	h := newVerifiedHandler(t)
	a1, a2, a3, b := signIns(t, h)

	// Another account's session id is not found in the caller's partition and stays alive.
	if status, body := call(t, h, "DELETE /sessions/{id}", "", map[string]string{"id": "jti-b"}, a1); status != http.StatusNotFound || body["error"] != "session_not_found" {
		t.Fatalf("other account: %d %v", status, body)
	}
	if status, _ := call(t, h, "GET /sessions", "", nil, b); status != http.StatusOK {
		t.Errorf("userB after: %d", status)
	}

	if status, body := call(t, h, "DELETE /sessions/{id}", "", map[string]string{"id": "jti-2"}, a1); status != http.StatusNoContent {
		t.Fatalf("end jti-2: %d %v", status, body)
	}
	// The ended sign-in is refused on every route; refreshed tokens keep its origin_jti.
	for _, route := range []string{"GET /items", "GET /profile", "GET /sessions"} {
		if status, body := call(t, h, route, "", nil, a2); status != http.StatusUnauthorized || body["error"] != "session_ended" {
			t.Errorf("%s: %d %v", route, status, body)
		}
	}
	for _, c := range []map[string]string{a1, a3} {
		if status, _ := call(t, h, "GET /items", "", nil, c); status != http.StatusOK {
			t.Errorf("%s: %d", c["origin_jti"], status)
		}
	}
	if status, _ := call(t, h, "DELETE /sessions/{id}", "", map[string]string{"id": "jti-2"}, a1); status != http.StatusNotFound {
		t.Errorf("again: %d", status)
	}
}

func TestEndOtherSessions(t *testing.T) {
	h := newVerifiedHandler(t)
	a1, a2, a3, b := signIns(t, h)

	if status, body := call(t, h, "DELETE /sessions", "", nil, a1); status != http.StatusBadRequest || body["error"] != "others_required" {
		t.Fatalf("without others: %d %v", status, body)
	}
	status, body := call(t, h, "DELETE /sessions?others=true", "", nil, a1)
	if status != http.StatusOK || body["ended"] != float64(2) {
		t.Fatalf("others: %d %v", status, body)
	}
	// The caller stays signed in, the others are refused, and userB is untouched.
	if status, _ := call(t, h, "GET /items", "", nil, a1); status != http.StatusOK {
		t.Errorf("caller: %d", status)
	}
	for _, c := range []map[string]string{a2, a3} {
		if status, _ := call(t, h, "GET /items", "", nil, c); status != http.StatusUnauthorized {
			t.Errorf("%s: %d", c["origin_jti"], status)
		}
	}
	if status, _ := call(t, h, "GET /items", "", nil, b); status != http.StatusOK {
		t.Errorf("userB: %d", status)
	}
	_, body = call(t, h, "GET /sessions", "", nil, a1)
	if ids, current := sessionIDs(body); len(ids) != 1 || ids[0] != "jti-1" || !current[0] {
		t.Errorf("left %v %v", ids, current)
	}
	// Nothing else to end.
	if _, body := call(t, h, "DELETE /sessions?others=true", "", nil, a1); body["ended"] != float64(0) {
		t.Errorf("second run %v", body)
	}
}
