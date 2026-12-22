package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/aws/aws-lambda-go/events"
	"github.com/psi-project-007/tlpass-api/internal/store"
)

const chromeMac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

var sessionClaims = map[string]string{"sub": userA, "email": "demo@example.test", "origin_jti": "jti-1"}

func callWith(t *testing.T, h *Handler, routeKey string, headers, claims map[string]string) (int, map[string]any) {
	t.Helper()
	req := events.APIGatewayV2HTTPRequest{RouteKey: routeKey, Headers: headers}
	req.RequestContext.Authorizer = &events.APIGatewayV2HTTPRequestContextAuthorizerDescription{
		JWT: &events.APIGatewayV2HTTPRequestContextAuthorizerJWTDescription{Claims: claims},
	}
	res, err := h.Handle(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if res.Headers["Cache-Control"] != "no-store" {
		t.Errorf("%s: Cache-Control = %q", routeKey, res.Headers["Cache-Control"])
	}
	out := map[string]any{}
	if res.Body != "" {
		_ = jsonUnmarshal(res.Body, &out)
	}
	return res.StatusCode, out
}

func TestCreateSessionStoresTheSignIn(t *testing.T) {
	h := newHandler()
	status, body := callWith(t, h, "POST /sessions",
		map[string]string{"user-agent": chromeMac, "CF-IPCity": "Cairo", "CF-IPCountry": "EG"}, sessionClaims)
	if status != http.StatusCreated {
		t.Fatalf("status %d %v", status, body)
	}
	want := map[string]any{
		"id": "jti-1", "device": "Mac", "browser": "Chrome", "location": "Cairo, EG",
		"createdAt": "2026-12-09T12:00:00Z", "lastActiveAt": "2026-12-09T12:00:00Z", "expiresAt": "2026-12-16T12:00:00Z",
	}
	for k, v := range want {
		if body[k] != v {
			t.Errorf("%s = %v, want %v", k, body[k], v)
		}
	}
	if _, ok := body["ttl"]; ok {
		t.Error("ttl is internal and must not be returned")
	}
	rec, err := h.Store.GetSession(context.Background(), userA, "jti-1")
	if err != nil {
		t.Fatal(err)
	}
	if rec.TTL != time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC).Unix() {
		t.Errorf("ttl %d", rec.TTL)
	}

	// The same sign-in again keeps the first record.
	h.Now = func() time.Time { return fixedNow.Add(time.Hour) }
	status, body = callWith(t, h, "POST /sessions", map[string]string{"user-agent": "other"}, sessionClaims)
	if status != http.StatusOK || body["createdAt"] != "2026-12-09T12:00:00Z" || body["browser"] != "Chrome" {
		t.Errorf("repeat: %d %v", status, body)
	}
}

func TestCreateSessionWithoutCloudflareIsUnknown(t *testing.T) {
	status, body := callWith(t, newHandler(), "POST /sessions", nil, sessionClaims)
	if status != http.StatusCreated || body["location"] != "Unknown" || body["device"] != "Unknown" || body["browser"] != "Unknown" {
		t.Errorf("%d %v", status, body)
	}
}

func TestCreateSessionNeedsOriginJti(t *testing.T) {
	status, _ := callWith(t, newHandler(), "POST /sessions", nil, map[string]string{"sub": userA})
	if status != http.StatusUnauthorized {
		t.Errorf("status %d", status)
	}
}

func TestRoutesNeedALiveSession(t *testing.T) {
	h := newVerifiedHandler(t)
	mem := h.Store.(*store.Memory)

	// No session recorded yet.
	if status, body := callWith(t, h, "GET /items", nil, sessionClaims); status != http.StatusUnauthorized || body["error"] != "session_ended" {
		t.Fatalf("before POST /sessions: %d %v", status, body)
	}
	// A token without origin_jti.
	if status, _ := callWith(t, h, "GET /items", nil, map[string]string{"sub": userA}); status != http.StatusUnauthorized {
		t.Fatalf("no origin_jti: %d", status)
	}

	if status, _ := callWith(t, h, "POST /sessions", nil, sessionClaims); status != http.StatusCreated {
		t.Fatal(status)
	}
	if status, _ := callWith(t, h, "GET /items", nil, sessionClaims); status != http.StatusOK {
		t.Fatalf("live session: %d", status)
	}

	// Another user's session id does not count for this user.
	other := map[string]string{"sub": "22222222-bbbb-4bbb-8bbb-222222222222", "origin_jti": "jti-1"}
	if status, _ := callWith(t, h, "GET /items", nil, other); status != http.StatusUnauthorized {
		t.Errorf("other user: %d", status)
	}

	// Ending the session (deleting the record) ends access on every route.
	_ = mem.DeleteSession(context.Background(), userA, "jti-1")
	for route := range routes {
		if status, _ := callWith(t, h, route, nil, sessionClaims); status != http.StatusUnauthorized {
			t.Errorf("%s after ending: %d", route, status)
		}
	}
}

func TestExpiredSessionIsRefused(t *testing.T) {
	h := newHandler()
	if status, _ := callWith(t, h, "POST /sessions", nil, sessionClaims); status != http.StatusCreated {
		t.Fatal(status)
	}
	h.Now = func() time.Time { return fixedNow.Add(7 * 24 * time.Hour) }
	if status, _ := callWith(t, h, "GET /items", nil, sessionClaims); status != http.StatusUnauthorized {
		t.Errorf("status %d", status)
	}
}

func TestLastActiveAtMovesAtMostOnceAMinute(t *testing.T) {
	h := newVerifiedHandler(t)
	callWith(t, h, "POST /sessions", nil, sessionClaims)
	at := func(d time.Duration) string {
		h.Now = func() time.Time { return fixedNow.Add(d) }
		if status, _ := callWith(t, h, "GET /items", nil, sessionClaims); status != http.StatusOK {
			t.Fatalf("status %d", status)
		}
		rec, _ := h.Store.GetSession(context.Background(), userA, "jti-1")
		return rec.LastActiveAt
	}
	if got := at(30 * time.Second); got != "2026-12-09T12:00:00Z" {
		t.Errorf("after 30s: %s", got)
	}
	if got := at(61 * time.Second); got != "2026-12-09T12:01:01Z" {
		t.Errorf("after 61s: %s", got)
	}
}

func jsonUnmarshal(s string, v any) error { return json.Unmarshal([]byte(s), v) }

func TestLogoutDeletesTheSession(t *testing.T) {
	h := newVerifiedHandler(t)
	if status, _ := callWith(t, h, "POST /sessions", nil, sessionClaims); status != http.StatusCreated {
		t.Fatal(status)
	}
	// A second sign-in of the same user stays open.
	other := map[string]string{"sub": userA, "origin_jti": "jti-2"}
	if status, _ := callWith(t, h, "POST /sessions", nil, other); status != http.StatusCreated {
		t.Fatal(status)
	}

	if status, body := callWith(t, h, "DELETE /sessions/current", nil, sessionClaims); status != http.StatusNoContent || len(body) != 0 {
		t.Fatalf("logout: %d %v", status, body)
	}
	if _, err := h.Store.GetSession(context.Background(), userA, "jti-1"); err == nil {
		t.Error("session record still there")
	}
	// The same token is refused everywhere afterwards, logout included.
	for _, route := range []string{"GET /profile", "GET /items", "DELETE /sessions/current"} {
		if status, body := callWith(t, h, route, nil, sessionClaims); status != http.StatusUnauthorized || body["error"] != "session_ended" {
			t.Errorf("%s after logout: %d %v", route, status, body)
		}
	}
	if status, _ := callWith(t, h, "GET /items", nil, other); status != http.StatusOK {
		t.Errorf("other sign-in: %d", status)
	}
}
