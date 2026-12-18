package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/store"
)

// TPASS-212 AC2 and AC3: GET /items?since=<cursor> returns only the entries changed strictly
// after the cursor, Trash included; saves in the same second are all found; a poll with the
// returned cursor once the saves have settled reads nothing.
func TestListItemsSince(t *testing.T) {
	h := newVerifiedHandler(t)
	clock := fixedNow
	h.Now = func() time.Time { return clock }
	ids := []string{"00000000-0000-4000-8000-000000000101", "00000000-0000-4000-8000-000000000102", "00000000-0000-4000-8000-000000000103"}
	create := func(id string) {
		t.Helper()
		if s, _ := call(t, h, "POST /items", `{"id":"`+id+`","data":"`+blob+`","priority":"low","lastChangedAt":"2026-12-09T10:00:00Z"}`, nil, userClaims); s != http.StatusCreated {
			t.Fatalf("create %s: %d", id, s)
		}
	}
	since := func(cursor string) ([]string, string) {
		t.Helper()
		s, body := call(t, h, "GET /items?since="+url.QueryEscape(cursor), "", nil, userClaims)
		if s != http.StatusOK {
			t.Fatalf("since %s: %d %v", cursor, s, body)
		}
		var got []string
		for _, it := range body["items"].([]any) {
			m := it.(map[string]any)
			id := m["id"].(string)
			id = id[len(id)-3:]
			if m["deletedAt"] != nil {
				id += " trashed"
			}
			got = append(got, id)
		}
		c, _ := body["cursor"].(string)
		return got, c
	}

	create(ids[0])
	got, cursor := since("2026-12-09T11:00:00Z")
	if strings.Join(got, ",") != "101" {
		t.Fatalf("first poll: %v", got)
	}
	// The cursor stays syncSettle behind the clock while the save is that recent.
	if cursor != "2026-12-09T11:59:58.000000Z" {
		t.Fatalf("cursor %s", cursor)
	}

	// Two more saves in the same second, 300 ms apart, and a trash 3 s later.
	clock = fixedNow.Add(5 * time.Second)
	create(ids[1])
	clock = clock.Add(300 * time.Millisecond)
	create(ids[2])
	clock = clock.Add(3 * time.Second)
	if s, _ := call(t, h, "POST /items/{id}/trash", "", map[string]string{"id": ids[0]}, userClaims); s != http.StatusOK {
		t.Fatalf("trash: %d", s)
	}
	clock = clock.Add(10 * time.Second)
	got, cursor = since(cursor)
	if strings.Join(got, ",") != "102,103,101 trashed" {
		t.Fatalf("after the saves: %v", got)
	}
	// Strictly after: since = the first same-second save still finds the second.
	if got, _ := since("2026-12-09T12:00:05.000000Z"); strings.Join(got, ",") != "103,101 trashed" {
		t.Errorf("after the first same-second save: %v", got)
	}
	// The saves have settled: the cursor is the newest change, and polls with it read nothing.
	if cursor != "2026-12-09T12:00:08.300000Z" {
		t.Fatalf("settled cursor %s", cursor)
	}
	for i := 0; i < 3; i++ {
		got, next := since(cursor)
		if len(got) != 0 || next != cursor {
			t.Fatalf("quiet poll %d: %v %s", i, got, next)
		}
	}
	// Another user's changes never show.
	if s, body := call(t, h, "GET /items?since=2026-12-09T00:00:00Z", "", nil, map[string]string{"sub": userB}); s != http.StatusOK || len(body["items"].([]any)) != 0 {
		t.Errorf("other user: %d %v", s, body)
	}
	for _, bad := range []string{"since=yesterday", "since=2026-12-09T00:00:00Z&nextToken=%21", "since=2026-12-09T00:00:00Z&nextToken=e30"} {
		if s, _ := call(t, h, "GET /items?"+bad, "", nil, userClaims); s != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, s)
		}
	}
}

// Sync answers in pages of sincePageSize; the client keeps since and follows nextToken, and
// only the last page has the cursor.
func TestListItemsSincePages(t *testing.T) {
	h := newVerifiedHandler(t)
	clock := fixedNow
	h.Now = func() time.Time { return clock }
	n := sincePageSize + 5
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("00000000-0000-4000-8000-%012d", i)
		if s, body := call(t, h, "POST /items", `{"id":"`+id+`","data":"`+blob+`","priority":"low","lastChangedAt":"2026-12-09T10:00:00Z"}`, nil, userClaims); s != http.StatusCreated {
			t.Fatalf("create %d: %d %v", i, s, body)
		}
	}
	clock = clock.Add(time.Minute)
	seen := map[string]bool{}
	token, cursor := "", ""
	for pages := 1; ; pages++ {
		q := "GET /items?since=2026-12-09T11:00:00Z"
		if token != "" {
			q += "&nextToken=" + token
		}
		s, body := call(t, h, q, "", nil, userClaims)
		if s != http.StatusOK {
			t.Fatalf("page %d: %d %v", pages, s, body)
		}
		for _, it := range body["items"].([]any) {
			seen[it.(map[string]any)["id"].(string)] = true
		}
		token, _ = body["nextToken"].(string)
		if token == "" {
			cursor, _ = body["cursor"].(string)
			if pages != 2 {
				t.Errorf("pages %d", pages)
			}
			break
		}
		if body["cursor"] != nil {
			t.Errorf("cursor on page %d", pages)
		}
	}
	if len(seen) != n || cursor != "2026-12-09T12:00:00.000000Z" {
		t.Errorf("seen %d, cursor %s", len(seen), cursor)
	}
}

// A save stamped just before the first page's last entry that lands while later pages are read
// sorts before their position. The final cursor stays at the watermark set before the first
// page, so the next poll still finds it, however late the last page is read.
func TestListItemsSinceKeepsTheFirstPageWatermark(t *testing.T) {
	h := newVerifiedHandler(t)
	clock := fixedNow
	h.Now = func() time.Time { return clock }
	for i := 0; i < sincePageSize+5; i++ {
		id := fmt.Sprintf("00000000-0000-4000-8000-%012d", i)
		if s, _ := call(t, h, "POST /items", `{"id":"`+id+`","data":"`+blob+`","priority":"low","lastChangedAt":"2026-12-09T10:00:00Z"}`, nil, userClaims); s != http.StatusCreated {
			t.Fatalf("create %d", i)
		}
	}
	clock = fixedNow.Add(500 * time.Millisecond)
	_, first := call(t, h, "GET /items?since=2026-12-09T11:00:00Z", "", nil, userClaims)
	token, _ := first["nextToken"].(string)
	if token == "" {
		t.Fatal("no second page")
	}
	// Stamped 100 ms before the entries already read, stored only now.
	late := store.Item{ID: "00000000-0000-4000-8000-999999999999", Data: blob, Priority: "low", LastChangedAt: "2026-12-09T10:00:00Z",
		Version: 1, UpdatedAt: fixedNow.Add(-100 * time.Millisecond).UTC().Format(store.TimeLayout)}
	if err := h.Store.CreateItem(context.Background(), userA, late); err != nil {
		t.Fatal(err)
	}
	clock = fixedNow.Add(10 * time.Second)
	_, last := call(t, h, "GET /items?since=2026-12-09T11:00:00Z&nextToken="+token, "", nil, userClaims)
	cursor, _ := last["cursor"].(string)
	if cursor != "2026-12-09T11:59:58.500000Z" {
		t.Fatalf("cursor %q", cursor)
	}
	_, next := call(t, h, "GET /items?since="+url.QueryEscape(cursor), "", nil, userClaims)
	found := false
	for _, it := range next["items"].([]any) {
		found = found || it.(map[string]any)["id"] == late.ID
	}
	if !found {
		t.Errorf("the late save was skipped: %v", next["items"])
	}
}

// Entries saved before microsecond times keep a whole-second updatedAt. A cursor taken from one
// is kept as written, so a quiet poll with it reads nothing.
func TestListItemsSinceWithSecondPrecisionEntries(t *testing.T) {
	h := newVerifiedHandler(t)
	h.Now = func() time.Time { return fixedNow.Add(time.Hour) }
	for i, at := range []string{"2026-12-09T11:00:00Z", "2026-12-09T11:30:00Z"} {
		it := store.Item{ID: fmt.Sprintf("00000000-0000-4000-8000-%012d", i), Data: blob, Priority: "low", LastChangedAt: at, Version: 1, UpdatedAt: at}
		if err := h.Store.CreateItem(context.Background(), userA, it); err != nil {
			t.Fatal(err)
		}
	}
	_, body := call(t, h, "GET /items?since=2026-12-09T10:00:00Z", "", nil, userClaims)
	if len(body["items"].([]any)) != 2 || body["cursor"] != "2026-12-09T11:30:00Z" {
		t.Fatalf("first poll: %v", body)
	}
	for i := 0; i < 3; i++ {
		_, body = call(t, h, "GET /items?since=2026-12-09T11:30:00Z", "", nil, userClaims)
		if len(body["items"].([]any)) != 0 || body["cursor"] != "2026-12-09T11:30:00Z" {
			t.Fatalf("quiet poll %d: %v", i, body)
		}
	}
	if _, body = call(t, h, "GET /items?since=2026-12-09T11:00:00Z", "", nil, userClaims); len(body["items"].([]any)) != 1 {
		t.Errorf("after the first: %v", body)
	}
}
