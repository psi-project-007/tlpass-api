package store

import (
	"context"
	"testing"
)

// TPASS-156: a device is new once per account. Fake data only.
func TestDeviceStoreContract(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			for i, c := range []struct {
				user, hash string
				fresh      bool
			}{{"dv1", "h1", true}, {"dv1", "h1", false}, {"dv1", "h2", true}, {"dv2", "h1", true}, {"dv2", "h1", false}} {
				fresh, err := s.AddDevice(ctx, c.user, c.hash, "2026-12-19T10:00:00Z")
				if err != nil || fresh != c.fresh {
					t.Fatalf("step %d: %v %v", i, fresh, err)
				}
			}
		})
	}
}
