package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// TPASS-212: ListItemsSince returns the user's items changed strictly after a time, Trash
// included, oldest change first, in pages that never drop an entry sharing a time with the
// page boundary.
func TestListItemsSinceContract(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			at := func(id, updated string) Item {
				return Item{ID: id, Data: "v1.x", Priority: "low", LastChangedAt: "2026-12-09T10:00:00Z", Version: 1, UpdatedAt: updated}
			}
			// b and c are saved in the same second; d and e at the same microsecond (one import batch).
			for _, it := range []Item{
				at("a", "2026-12-09T10:00:00.000000Z"),
				at("b", "2026-12-09T10:00:05.100000Z"),
				at("c", "2026-12-09T10:00:05.700000Z"),
				at("d", "2026-12-09T10:00:09.000000Z"),
				at("e", "2026-12-09T10:00:09.000000Z"),
			} {
				if err := s.CreateItem(ctx, "u1", it); err != nil {
					t.Fatal(err)
				}
			}
			trashed := at("a", "2026-12-09T10:01:00.000000Z")
			trashed.Version, trashed.DeletedAt, trashed.PurgeAt = 2, "2026-12-09T10:01:00Z", "2027-01-08T10:01:00Z"
			if _, err := s.UpdateItem(ctx, "u1", trashed); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateItem(ctx, "u2", at("z", "2026-12-09T11:00:00.000000Z")); err != nil {
				t.Fatal(err)
			}
			// A session record of the same user also has no place in the answer.
			if err := s.CreateSession(ctx, "u1", Session{ID: "s1", CreatedAt: "2026-12-09T10:02:00Z", LastActiveAt: "2026-12-09T10:02:00Z", ExpiresAt: "2026-12-10T10:02:00Z"}); err != nil {
				t.Fatal(err)
			}

			// all reads every page of limit records and returns the ids in order.
			all := func(since string, limit int) string {
				var ids []string
				var after *SincePos
				for pages := 0; pages < 10; pages++ {
					items, next, err := s.ListItemsSince(ctx, "u1", since, after, limit)
					if err != nil {
						t.Fatal(err)
					}
					for _, it := range items {
						ids = append(ids, it.ID)
					}
					if next == nil {
						return strings.Join(ids, ",")
					}
					after = next
				}
				t.Fatal("no last page")
				return ""
			}
			for _, limit := range []int{100, 1, 2} {
				if got := all("2026-12-09T09:00:00.000000Z", limit); got != "b,c,d,e,a" {
					t.Errorf("limit %d: %s", limit, got)
				}
				// Strictly after: the boundary entry is not read again, its same-second neighbour is.
				if got := all("2026-12-09T10:00:05.100000Z", limit); got != "c,d,e,a" {
					t.Errorf("limit %d after b: %s", limit, got)
				}
			}
			if got := all("2026-12-09T10:00:09.000000Z", 1); got != "a" {
				t.Errorf("after d and e: %s", got)
			}
			// AC3: polling again with the newest time reads nothing.
			if got := all("2026-12-09T10:01:00.000000Z", 100); got != "" {
				t.Errorf("quiet: %s", got)
			}
		})
	}
}

// Whole-second updatedAt values (before TPASS-212) compare by time in both stores, in pages of
// any size: strictly after 10:00:05.000000 keeps a microsecond save later in that second and
// drops the whole-second entry of that second.
func TestListItemsSinceWholeSecondEntries(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			at := func(id, updated string) Item {
				return Item{ID: id, Data: "v1.x", Priority: "low", LastChangedAt: "2026-12-09T10:00:00Z", Version: 1, UpdatedAt: updated}
			}
			for _, it := range []Item{
				at("a", "2026-12-09T10:00:05Z"),
				at("b", "2026-12-09T10:00:05.300000Z"),
				at("c", "2026-12-09T10:00:05.999999Z"),
				at("d", "2026-12-09T10:00:06Z"),
				at("e", "2026-12-09T10:00:06.100000Z"),
			} {
				if err := s.CreateItem(ctx, "u3", it); err != nil {
					t.Fatal(err)
				}
			}
			all := func(since string, limit int) string {
				var ids []string
				var after *SincePos
				for pages := 0; pages < 10; pages++ {
					items, next, err := s.ListItemsSince(ctx, "u3", since, after, limit)
					if err != nil {
						t.Fatal(err)
					}
					for _, it := range items {
						ids = append(ids, it.ID)
					}
					if next == nil {
						return strings.Join(ids, ",")
					}
					after = next
				}
				t.Fatal("no last page")
				return ""
			}
			for _, limit := range []int{100, 1, 2} {
				for since, want := range map[string]string{
					"2026-12-09T10:00:04.000000Z": "b,c,a,e,d",
					"2026-12-09T10:00:05.000000Z": "b,c,e,d",
					"2026-12-09T10:00:05.300000Z": "c,e,d",
					"2026-12-09T10:00:05.999999Z": "e,d",
					"2026-12-09T10:00:06.000000Z": "e",
					"2026-12-09T10:00:06.100000Z": "",
				} {
					if got := all(since, limit); got != want {
						t.Errorf("limit %d since %s: %s, want %s", limit, since, got, want)
					}
				}
			}
		})
	}
}

// TLP-033 / web #40 review: a permanent delete leaves a GONE#<id> record that ListItemsSince
// returns as a Gone item in updatedAt order, also across pages, while the full list and
// GetItem no longer have the entry.
func TestListItemsSinceReturnsPermanentDeletes(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			at := func(id, updated string) Item {
				return Item{ID: id, Data: "v1.x", Priority: "low", LastChangedAt: "2026-12-09T10:00:00Z", Version: 1, UpdatedAt: updated}
			}
			for _, it := range []Item{at("a", "2026-12-09T10:00:00.000000Z"), at("b", "2026-12-09T10:00:01.000000Z")} {
				if err := s.CreateItem(ctx, "g1", it); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.DeleteItem(ctx, "g1", "a", "2026-12-09T10:00:02.000000Z"); err != ErrNotFound {
				t.Fatalf("delete outside Trash: %v", err)
			}
			trashed := at("a", "2026-12-09T10:00:02.000000Z")
			trashed.Version, trashed.DeletedAt, trashed.PurgeAt = 2, "2026-12-09T10:00:02Z", "2027-01-08T10:00:02Z"
			if _, err := s.UpdateItem(ctx, "g1", trashed); err != nil {
				t.Fatal(err)
			}
			if err := s.DeleteItem(ctx, "g1", "a", "2026-12-09T10:00:03.000000Z"); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateItem(ctx, "g1", at("c", "2026-12-09T10:00:04.000000Z")); err != nil {
				t.Fatal(err)
			}
			for _, limit := range []int{100, 1} {
				var got []string
				var after *SincePos
				for pages := 0; pages < 10; pages++ {
					items, next, err := s.ListItemsSince(ctx, "g1", "2026-12-09T10:00:00.500000Z", after, limit)
					if err != nil {
						t.Fatal(err)
					}
					for _, it := range items {
						if it.Gone && (it.Data != "" || it.Version != 0) {
							t.Fatalf("gone item carries entry fields: %+v", it)
						}
						got = append(got, fmt.Sprintf("%s:%v@%s", it.ID, it.Gone, it.UpdatedAt[17:19]))
					}
					if next == nil {
						break
					}
					after = next
				}
				if want := "b:false@01,a:true@03,c:false@04"; strings.Join(got, ",") != want {
					t.Fatalf("limit %d: %s, want %s", limit, strings.Join(got, ","), want)
				}
			}
			list, _ := s.ListItems(ctx, "g1")
			if len(list) != 2 {
				t.Fatalf("full list %+v", list)
			}
			if _, err := s.GetItem(ctx, "g1", "a"); err != ErrNotFound {
				t.Fatalf("get deleted: %v", err)
			}
		})
	}
}
