package store

import (
	"context"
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
