package store

import (
	"context"
	"sort"
	"testing"
)

// TPASS-212: ListItemsSince returns the user's items changed at or after a second, Trash included.
func TestListItemsSinceContract(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			at := func(id, updated string) Item {
				return Item{ID: id, Data: "v1.x", Priority: "low", LastChangedAt: "2026-12-09T10:00:00Z", Version: 1, UpdatedAt: updated}
			}
			for _, it := range []Item{at("a", "2026-12-09T10:00:00Z"), at("b", "2026-12-09T10:00:05Z"), at("c", "2026-12-09T10:00:09Z")} {
				if err := s.CreateItem(ctx, "u1", it); err != nil {
					t.Fatal(err)
				}
			}
			trashed := at("c", "2026-12-09T10:01:00Z")
			trashed.Version, trashed.DeletedAt, trashed.PurgeAt = 2, "2026-12-09T10:01:00Z", "2027-01-08T10:01:00Z"
			if _, err := s.UpdateItem(ctx, "u1", trashed); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateItem(ctx, "u2", at("z", "2026-12-09T11:00:00Z")); err != nil {
				t.Fatal(err)
			}
			// A session record of the same user also has no place in the answer.
			if err := s.CreateSession(ctx, "u1", Session{ID: "s1", CreatedAt: "2026-12-09T10:02:00Z", LastActiveAt: "2026-12-09T10:02:00Z", ExpiresAt: "2026-12-10T10:02:00Z"}); err != nil {
				t.Fatal(err)
			}

			ids := func(since string) []string {
				items, err := s.ListItemsSince(ctx, "u1", since)
				if err != nil {
					t.Fatal(err)
				}
				var out []string
				for _, it := range items {
					out = append(out, it.ID+"/"+it.DeletedAt)
				}
				sort.Strings(out)
				return out
			}
			if got := ids("2026-12-09T10:00:05Z"); len(got) != 2 || got[0] != "b/" || got[1] != "c/2026-12-09T10:01:00Z" {
				t.Errorf("since 10:00:05: %v", got)
			}
			if got := ids("2026-12-09T10:00:06Z"); len(got) != 1 || got[0] != "c/2026-12-09T10:01:00Z" {
				t.Errorf("since 10:00:06: %v", got)
			}
			if got := ids("2026-12-09T10:05:00Z"); len(got) != 0 {
				t.Errorf("quiet: %v", got)
			}
		})
	}
}
