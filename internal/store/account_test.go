package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// TPASS-158: deleting an account removes every record but the sessions (deleted last by the
// caller), and the email's prelogin record; the same email can then sign up again. Fake data.
func TestDeleteAccountContract(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if err := s.CreateSignup(ctx, "da1", "dae1", "2026-12-19T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: "m", Recovery: "r"}, RecoveryVerifierHash: "h",
				Settings: DefaultSettings, CreatedAt: "2026-12-19T10:00:00Z"}
			if err := s.CreateProfile(ctx, "da1", "dae1", p); err != nil {
				t.Fatal(err)
			}
			// More than one batch of 25.
			for i := 0; i < 30; i++ {
				it := Item{ID: fmt.Sprintf("i%02d", i), Data: "d", Priority: "low", LastChangedAt: "2026-12-19T10:00:00Z", Version: 1, UpdatedAt: "t"}
				if err := s.CreateItem(ctx, "da1", it); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.AddDevice(ctx, "da1", "dh1", "2026-12-19T10:00:00Z"); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateSession(ctx, "da1", Session{ID: "sess1", CreatedAt: "2026-12-19T10:00:00Z"}); err != nil {
				t.Fatal(err)
			}
			// Another account stays as it is.
			if err := s.CreateSignup(ctx, "da2", "dae2", "2026-12-19T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}

			for run := 0; run < 2; run++ { // a second run finishes nothing more and does not fail
				if err := s.DeleteAccountData(ctx, "da1", "dae1"); err != nil {
					t.Fatalf("run %d: %v", run, err)
				}
			}
			if _, err := s.GetProfile(ctx, "da1"); !errors.Is(err, ErrNotFound) {
				t.Errorf("profile: %v", err)
			}
			if _, err := s.GetPrelogin(ctx, "dae1"); !errors.Is(err, ErrNotFound) {
				t.Errorf("prelogin: %v", err)
			}
			if items, err := s.ListItems(ctx, "da1"); err != nil || len(items) != 0 {
				t.Errorf("items %d %v", len(items), err)
			}
			if hasDevice(t, s, "da1", "dh1") {
				t.Error("device record left")
			}
			if _, err := s.AddDevice(ctx, "da1", "dh2", "2026-12-19T11:00:00Z"); !errors.Is(err, ErrClosed) {
				t.Errorf("device recorded after the deletion: %v", err)
			}
			if err := s.CreateSession(ctx, "da1", Session{ID: "late", CreatedAt: "2026-12-19T11:00:00Z"}); !errors.Is(err, ErrClosed) {
				t.Errorf("session recorded after the deletion: %v", err)
			}
			if all, err := s.ListSessions(ctx, "da1"); err != nil || len(all) != 1 {
				t.Errorf("sessions are deleted last by the caller: %d %v", len(all), err)
			}
			// The same id signing up again (Cognito gives a new id; the offline build reuses it)
			// starts without the deleted account's fence.
			if err := s.CreateSignup(ctx, "da1", "dae1", "2026-12-19T12:00:00Z", Verification{}); err != nil {
				t.Fatalf("sign up again: %v", err)
			}
			if err := s.CreateSession(ctx, "da1", Session{ID: "again", CreatedAt: "2026-12-19T12:00:00Z"}); err != nil {
				t.Errorf("session after signing up again: %v", err)
			}
			if err := s.CreateSignup(ctx, "da2", "dae2", "2026-12-19T10:00:00Z", Verification{}); !errors.Is(err, ErrExists) {
				t.Errorf("other account touched: %v", err)
			}
			// The same email signs up again as a new account (story AC5).
			if err := s.CreateSignup(ctx, "da3", "dae1", "2026-12-19T12:00:00Z", Verification{}); err != nil {
				t.Errorf("sign up again: %v", err)
			}
		})
	}
}

// TPASS-158: once deletion has begun, no entry can be created, so a save that was already on
// its way when the sessions ended cannot leave a record behind (single and batch creates).
func TestDeleteAccountFencesNewEntries(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if err := s.CreateItem(ctx, "df1", Item{ID: "before", Data: "d", Priority: "low", LastChangedAt: "t", Version: 1, UpdatedAt: "t"}); err != nil {
				t.Fatal(err)
			}
			if err := s.DeleteAccountData(ctx, "df1", ""); err != nil {
				t.Fatal(err)
			}
			late := Item{ID: "late", Data: "d", Priority: "low", LastChangedAt: "t", Version: 1, UpdatedAt: "t"}
			if err := s.CreateItem(ctx, "df1", late); !errors.Is(err, ErrClosed) {
				t.Errorf("single create after deletion: %v", err)
			}
			if _, _, err := s.CreateItems(ctx, "df1", []Item{late}); !errors.Is(err, ErrClosed) {
				t.Errorf("batch create after deletion: %v", err)
			}
			if items, _ := s.ListItems(ctx, "df1"); len(items) != 0 {
				t.Errorf("items left %d", len(items))
			}
			// Another account is not fenced.
			if err := s.CreateItem(ctx, "df2", late); err != nil {
				t.Errorf("other account: %v", err)
			}
		})
	}
}

// TPASS-158 review: once the deletion's fence is up, no reset is stored (so no timer is left
// for a deleted account) and no permanent-delete record lands; AccountClosing reports the
// started deletion so its retry can finish. Fake data.
func TestCloseAccountFencesResetsAndPermanentDeletes(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: "m", Recovery: "r"}, RecoveryVerifierHash: "h",
				Settings: DefaultSettings, CreatedAt: "2026-12-19T10:00:00Z"}
			if err := s.CreateSignup(ctx, "dc1", "dce1", "2026-12-19T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateProfile(ctx, "dc1", "dce1", p); err != nil {
				t.Fatal(err)
			}
			trashed := Item{ID: "t1", Data: "d", Priority: "low", LastChangedAt: "t", Version: 1, UpdatedAt: "t", DeletedAt: "2026-12-19T10:00:00Z"}
			if err := s.CreateItem(ctx, "dc1", trashed); err != nil {
				t.Fatal(err)
			}
			if closing, err := s.AccountClosing(ctx, "dc1"); err != nil || closing {
				t.Fatalf("closing before the deletion: %v %v", closing, err)
			}
			if err := s.CloseAccount(ctx, "dc1"); err != nil {
				t.Fatal(err)
			}
			if closing, err := s.AccountClosing(ctx, "dc1"); err != nil || !closing {
				t.Fatalf("not closing after the fence: %v %v", closing, err)
			}
			r := PendingReset{Type: "mfa", ScheduleName: "mfa-dc1-1", StartedAt: "t", CompletesAt: "t", CancelTokenHash: "h"}
			if err := s.StartPendingReset(ctx, "dc1", r); !errors.Is(err, ErrClosed) {
				t.Errorf("reset stored after the fence: %v", err)
			}
			if got, _ := s.GetProfile(ctx, "dc1"); got.PendingReset != nil {
				t.Error("pending reset on a closing account")
			}
			if err := s.DeleteItem(ctx, "dc1", "t1", "2026-12-19T11:00:00.000000Z"); !errors.Is(err, ErrNotFound) {
				t.Errorf("permanent delete after the fence: %v", err)
			}
			// Neither a reset marker nor a cleared count appears after the deletion listed the records.
			if err := s.ResetWrongUnlock(ctx, "dc1", "r1", time.Now()); !errors.Is(err, ErrClosed) {
				t.Errorf("wrong-unlock reset after the fence: %v", err)
			}
			// Another account is not fenced.
			if closing, _ := s.AccountClosing(ctx, "dc2"); closing {
				t.Error("other account closing")
			}
		})
	}
}

// hasDevice reads the device record directly from the store.
func hasDevice(t *testing.T, s Store, userID, hash string) bool {
	t.Helper()
	switch st := s.(type) {
	case *Memory:
		all, ok := memDevices.Load(st)
		if !ok {
			return false
		}
		_, ok = all.(*sync.Map).Load(userID + "/" + hash)
		return ok
	case *Dynamo:
		var v map[string]any
		err := st.get(context.Background(), userPK(userID), devicePrefix+hash, &v)
		if err != nil && !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
		return err == nil
	}
	t.Fatalf("store %T", s)
	return false
}
