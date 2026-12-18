package api

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

// TPASS-212 AC2: GET /items?since=<t> returns only the entries changed at or after t, Trash included.
func TestListItemsSince(t *testing.T) {
	h := newVerifiedHandler(t)
	clock := fixedNow
	h.Now = func() time.Time { return clock }
	ids := []string{"00000000-0000-4000-8000-000000000101", "00000000-0000-4000-8000-000000000102", "00000000-0000-4000-8000-000000000103"}
	for i, id := range ids {
		clock = fixedNow.Add(time.Duration(i) * time.Minute)
		if s, _ := call(t, h, "POST /items", `{"id":"`+id+`","data":"`+blob+`","priority":"low","lastChangedAt":"2026-12-09T10:00:00Z"}`, nil, userClaims); s != http.StatusCreated {
			t.Fatalf("create %d: %d", i, s)
		}
	}
	clock = fixedNow.Add(5 * time.Minute)
	if s, _ := call(t, h, "POST /items/{id}/trash", "", map[string]string{"id": ids[0]}, userClaims); s != http.StatusOK {
		t.Fatalf("trash: %d", s)
	}

	since := func(ts string) []any {
		s, body := call(t, h, "GET /items?since="+url.QueryEscape(ts), "", nil, userClaims)
		if s != http.StatusOK {
			t.Fatalf("since %s: %d %v", ts, s, body)
		}
		return body["items"].([]any)
	}
	// 12:01: the second and third entries, plus the first, trashed at 12:05.
	if got := since("2026-12-09T12:01:00Z"); len(got) != 3 {
		t.Errorf("since 12:01: %d", len(got))
	}
	got := since("2026-12-09T12:03:00Z")
	if len(got) != 1 || got[0].(map[string]any)["id"] != ids[0] || got[0].(map[string]any)["deletedAt"] == nil {
		t.Errorf("since 12:03: %v", got)
	}
	if got := since("2026-12-09T12:05:01Z"); len(got) != 0 {
		t.Errorf("quiet poll: %v", got)
	}
	// Another user's changes never show.
	if s, body := call(t, h, "GET /items?since=2026-12-09T00:00:00Z", "", nil, map[string]string{"sub": userB}); s != http.StatusOK || len(body["items"].([]any)) != 0 {
		t.Errorf("other user: %d %v", s, body)
	}
	if s, _ := call(t, h, "GET /items?since=yesterday", "", nil, userClaims); s != http.StatusBadRequest {
		t.Errorf("bad since: %d", s)
	}
}
