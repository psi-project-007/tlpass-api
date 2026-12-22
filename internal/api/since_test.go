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
	if cursor != "2026-12-09T11:59:55.000000Z" {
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
	if cursor != "2026-12-09T11:59:55.500000Z" {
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

// Entries saved before microsecond times keep a whole-second updatedAt, which sorts after every
// microsecond time of its second. Sync compares by time all the same: a later microsecond save
// in the same second is found, the whole-second entry is not read again, and a quiet poll with
// the returned cursor, or with the old whole-second one, reads nothing.
func TestListItemsSinceWithSecondPrecisionEntries(t *testing.T) {
	h := newVerifiedHandler(t)
	h.Now = func() time.Time { return fixedNow.Add(time.Hour) }
	for i, at := range []string{"2026-12-09T11:00:00Z", "2026-12-09T11:00:00.500000Z", "2026-12-09T11:30:00Z"} {
		it := store.Item{ID: fmt.Sprintf("00000000-0000-4000-8000-%012d", i), Data: blob, Priority: "low", LastChangedAt: "2026-12-09T10:00:00Z", Version: 1, UpdatedAt: at}
		if err := h.Store.CreateItem(context.Background(), userA, it); err != nil {
			t.Fatal(err)
		}
	}
	poll := func(since string) (string, string) {
		t.Helper()
		_, body := call(t, h, "GET /items?since="+url.QueryEscape(since), "", nil, userClaims)
		var ids []string
		for _, it := range body["items"].([]any) {
			id := it.(map[string]any)["id"].(string)
			ids = append(ids, id[len(id)-1:])
		}
		c, _ := body["cursor"].(string)
		return strings.Join(ids, ","), c
	}
	// In sort-key order: the microsecond time sorts before the whole-second one of its second.
	if got, cursor := poll("2026-12-09T10:00:00Z"); got != "1,0,2" || cursor != "2026-12-09T11:30:00.000000Z" {
		t.Fatalf("first poll: %s %s", got, cursor)
	}
	// Strictly after 11:00:00: the save at 11:00:00.5 and the later one, not the 11:00:00 entry.
	for _, since := range []string{"2026-12-09T11:00:00Z", "2026-12-09T11:00:00.000000Z"} {
		if got, _ := poll(since); got != "1,2" {
			t.Errorf("since %s: %s", since, got)
		}
	}
	if got, _ := poll("2026-12-09T11:00:00.500000Z"); got != "2" {
		t.Errorf("after the microsecond save: %s", got)
	}
	for _, cursor := range []string{"2026-12-09T11:30:00.000000Z", "2026-12-09T11:30:00Z", "2026-12-09T11:30:00.999999Z"} {
		for i := 0; i < 3; i++ {
			if got, next := poll(cursor); got != "" || next != "2026-12-09T11:30:00.000000Z" && next != "2026-12-09T11:30:00.999999Z" {
				t.Fatalf("quiet poll %s: %q %s", cursor, got, next)
			}
		}
	}
}

// slowStore holds entry writes until their context ends, like a DynamoDB call that never
// answers.
type slowStore struct{ store.Store }

func (s slowStore) CreateItem(ctx context.Context, _ string, _ store.Item) error {
	<-ctx.Done()
	return ctx.Err()
}

// An entry write that has not finished within itemWriteTimeout of its stamp is abandoned, so
// no write can land later than the sync cursor allows for (syncSettle).
func TestEntryWritesHaveADeadline(t *testing.T) {
	if itemWriteTimeout >= syncSettle {
		t.Fatalf("itemWriteTimeout %v must be well under syncSettle %v", itemWriteTimeout, syncSettle)
	}
	h := newVerifiedHandler(t)
	h.Store = slowStore{h.Store}
	start := time.Now()
	s, _ := call(t, h, "POST /items", `{"id":"00000000-0000-4000-8000-000000000777","data":"`+blob+`","priority":"low","lastChangedAt":"2026-12-09T10:00:00Z"}`, nil, userClaims)
	if s != http.StatusInternalServerError {
		t.Errorf("status %d", s)
	}
	if took := time.Since(start); took < itemWriteTimeout || took > itemWriteTimeout+time.Second {
		t.Errorf("took %v", took)
	}
}

// TLP-033 / web #40 review: Delete for good and Empty Trash reach other sessions as
// {"id", "updatedAt", "gone": true} in the sync answer, with no entry data.
func TestSyncReportsPermanentDeletes(t *testing.T) {
	h := newVerifiedHandler(t)
	clock := fixedNow
	h.Now = func() time.Time { return clock }
	ids := []string{"00000000-0000-4000-8000-000000000201", "00000000-0000-4000-8000-000000000202"}
	for _, id := range ids {
		if s, _ := call(t, h, "POST /items", `{"id":"`+id+`","data":"`+blob+`","priority":"low","lastChangedAt":"2026-12-09T10:00:00Z"}`, nil, userClaims); s != http.StatusCreated {
			t.Fatalf("create %s: %d", id, s)
		}
		clock = clock.Add(time.Second)
		if s, body := call(t, h, "POST /items/{id}/trash", "", map[string]string{"id": id}, userClaims); s != http.StatusOK {
			t.Fatalf("trash %s: %d %v", id, s, body)
		}
	}
	cursor := fixedNow.Add(5 * time.Second).UTC().Format(time.RFC3339Nano)
	clock = fixedNow.Add(10 * time.Second)
	if s, _ := call(t, h, "DELETE /items/{id}", "", map[string]string{"id": ids[0]}, userClaims); s != http.StatusNoContent {
		t.Fatalf("delete: %d", s)
	}
	clock = clock.Add(time.Second)
	if s, _ := call(t, h, "DELETE /items/trash", "", nil, userClaims); s != http.StatusNoContent {
		t.Fatalf("empty trash: %d", s)
	}
	clock = clock.Add(time.Minute)
	s, body := call(t, h, "GET /items?since="+url.QueryEscape(cursor), "", nil, userClaims)
	if s != http.StatusOK {
		t.Fatalf("since: %d %v", s, body)
	}
	items := body["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("items %v", items)
	}
	for i, it := range items {
		m := it.(map[string]any)
		if m["id"] != ids[i] || m["gone"] != true || m["data"] != "" || m["updatedAt"] == "" {
			t.Fatalf("item %d: %v", i, m)
		}
	}
	if s, body := call(t, h, "GET /items", "", nil, userClaims); s != http.StatusOK || len(body["items"].([]any)) != 0 {
		t.Fatalf("full list: %d %v", s, body)
	}
}

// A full read in pages ends with a cursor for the first sync poll (web #40 review): the server
// clock less syncSettle when the first page was read. An entry saved on another device while
// later pages are read can be on a page already read; the first poll from this cursor finds it.
func TestListItemsFullReadCursor(t *testing.T) {
	h := newVerifiedHandler(t)
	h.PageSize = 2
	clock := fixedNow
	h.Now = func() time.Time { return clock }
	ids := []string{
		"00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002", "00000000-0000-4000-8000-000000000003",
	}
	for _, id := range ids {
		if s, body := call(t, h, "POST /items", `{"id":"`+id+`","data":"`+blob+`","priority":"low","lastChangedAt":"2026-12-09T10:00:00Z"}`, nil, userClaims); s != http.StatusCreated {
			t.Fatalf("create: %d %v", s, body)
		}
	}
	clock = clock.Add(time.Hour)
	readStart := clock
	s, body := call(t, h, "GET /items", "", nil, userClaims)
	token, _ := body["nextToken"].(string)
	if s != http.StatusOK || token == "" || body["cursor"] != nil {
		t.Fatalf("page 1: %d %v", s, body)
	}

	// Another device edits the first entry (already read) and, later, the last one (not yet read).
	clock = clock.Add(2 * time.Second)
	if s, b := call(t, h, "PUT /items/{id}", `{"id":"`+ids[0]+`","data":"`+blob+`","priority":"low","version":1,"lastChangedAt":"2026-12-09T10:00:00Z"}`, map[string]string{"id": ids[0]}, userClaims); s != http.StatusOK {
		t.Fatalf("edit first: %d %v", s, b)
	}
	clock = clock.Add(10 * time.Second)
	if s, b := call(t, h, "PUT /items/{id}", `{"id":"`+ids[2]+`","data":"`+blob+`","priority":"low","version":1,"lastChangedAt":"2026-12-09T10:00:00Z"}`, map[string]string{"id": ids[2]}, userClaims); s != http.StatusOK {
		t.Fatalf("edit last: %d %v", s, b)
	}
	s, body = call(t, h, "GET /items?nextToken="+token, "", nil, userClaims)
	cursor, _ := body["cursor"].(string)
	if s != http.StatusOK || body["nextToken"] != nil {
		t.Fatalf("page 2: %d %v", s, body)
	}
	if want := readStart.Add(-syncSettle).UTC().Format(store.TimeLayout); cursor != want {
		t.Fatalf("cursor %q, want %q", cursor, want)
	}

	clock = clock.Add(time.Minute)
	_, body = call(t, h, "GET /items?since="+cursor, "", nil, userClaims)
	got := map[string]float64{}
	for _, it := range body["items"].([]any) {
		m := it.(map[string]any)
		got[m["id"].(string)] = m["version"].(float64)
	}
	if got[ids[0]] != 2 || got[ids[2]] != 2 {
		t.Fatalf("first poll after the read: %v", got)
	}
}
