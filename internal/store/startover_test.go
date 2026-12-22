package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
)

// TPASS-233: a start-over deletes every entry and the vault's keys but keeps the account, so
// the same account can set up a fresh vault; running it again finishes nothing more. Fake data.
func TestStartOverContract(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if err := s.StartOver(ctx, "so0", "2026-12-19T00:00:00Z"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("no account: %v", err)
			}
			if err := s.CreateSignup(ctx, "so1", "soe1", "2026-12-19T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: "m", Recovery: "r"}, RecoveryVerifierHash: "h",
				Settings: DefaultSettings, CreatedAt: "2026-12-19T10:00:00Z"}
			if err := s.CreateProfile(ctx, "so1", "soe1", p); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 30; i++ { // more than one batch of 25
				it := Item{ID: fmt.Sprintf("i%02d", i), Data: "d", Priority: "low", LastChangedAt: "2026-12-19T10:00:00Z", Version: 1, UpdatedAt: "t"}
				if err := s.CreateItem(ctx, "so1", it); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.CreateSession(ctx, "so1", Session{ID: "sess1", CreatedAt: "2026-12-19T10:00:00Z"}); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateSignup(ctx, "so2", "soe2", "2026-12-19T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateItem(ctx, "so2", Item{ID: "x", Data: "d", Priority: "low", LastChangedAt: "t", Version: 1, UpdatedAt: "t"}); err != nil {
				t.Fatal(err)
			}

			for run := 0; run < 2; run++ {
				if err := s.StartOver(ctx, "so1", "2026-12-19T00:00:00Z"); err != nil {
					t.Fatalf("run %d: %v", run, err)
				}
			}
			if _, err := s.GetProfile(ctx, "so1"); !errors.Is(err, ErrNotFound) {
				t.Errorf("vault left: %v", err)
			}
			if items, err := s.ListItems(ctx, "so1"); err != nil || len(items) != 0 {
				t.Errorf("items %d %v", len(items), err)
			}
			if _, err := s.GetPrelogin(ctx, "soe1"); err != nil {
				t.Errorf("the email still logs in to the account: %v", err)
			}
			if items, _ := s.ListItems(ctx, "so2"); len(items) != 1 {
				t.Errorf("other account touched: %d", len(items))
			}
			// A fresh vault for the same account.
			p.Slots, p.RecoveryVerifierHash = Slots{Master: "m2", Recovery: "r2"}, "h2"
			if err := s.CreateProfile(ctx, "so1", "soe1", p); err != nil {
				t.Fatalf("fresh vault: %v", err)
			}
			if got, err := s.GetProfile(ctx, "so1"); err != nil || got.Slots.Master != "m2" || got.RecoveryVerifierHash != "h2" {
				t.Errorf("fresh vault %+v %v", got, err)
			}
		})
	}
}

// afterQueryDB runs hook once, right after the first Query: a save landing after the
// start-over listed the keys.
type afterQueryDB struct {
	DynamoAPI
	hook func()
	done bool
}

func (a *afterQueryDB) Query(ctx context.Context, in *dynamodb.QueryInput, opts ...func(*dynamodb.Options)) (*dynamodb.QueryOutput, error) {
	out, err := a.DynamoAPI.Query(ctx, in, opts...)
	if !a.done {
		a.done = true
		a.hook()
	}
	return out, err
}

// TPASS-233 AC3, TPASS-57 AC5: saves and deletes racing a start-over leave no old-vault record.
// A save after the keys were listed is refused, and saves running alongside either land before
// the start-over (and are deleted) or are refused. Fake data.
func TestStartOverFencesConcurrentSaves(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if err := s.CreateSignup(ctx, "sf1", "sfe1", "2026-12-19T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: "m", Recovery: "r"}, RecoveryVerifierHash: "h",
				Settings: DefaultSettings, CreatedAt: "2026-12-19T10:00:00Z"}
			if err := s.CreateProfile(ctx, "sf1", "sfe1", p); err != nil {
				t.Fatal(err)
			}
			old := func(id string) Item {
				return Item{ID: id, Data: "old-vault", Priority: "low", LastChangedAt: "t", Version: 1, UpdatedAt: "2026-12-19T10:00:00.000000Z"}
			}
			trashed := old("trashed")
			trashed.DeletedAt = "2026-12-19T10:00:00Z"
			if err := s.CreateItem(ctx, "sf1", trashed); err != nil {
				t.Fatal(err)
			}

			var lateSave, lateDelete error
			if d, ok := s.(*Dynamo); ok {
				d.DB = &afterQueryDB{DynamoAPI: d.DB, hook: func() {
					lateSave = s.CreateItem(ctx, "sf1", old("late"))
					lateDelete = s.DeleteItem(ctx, "sf1", "trashed", "2026-12-19T10:00:01.000000Z")
				}}
			}
			var wg sync.WaitGroup
			results := make([]error, 40)
			for i := range results {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					results[i] = s.CreateItem(ctx, "sf1", old(fmt.Sprintf("racing%02d", i)))
				}(i)
			}
			if err := s.StartOver(ctx, "sf1", "2026-12-19T00:00:00Z"); err != nil {
				t.Fatal(err)
			}
			wg.Wait()
			if _, ok := s.(*Dynamo); ok && (!errors.Is(lateSave, ErrClosed) || !errors.Is(lateDelete, ErrNotFound)) {
				t.Errorf("after the listing: save %v, delete %v", lateSave, lateDelete)
			}
			for i, err := range results {
				if err != nil && !errors.Is(err, ErrClosed) {
					t.Errorf("racing save %d: %v", i, err)
				}
			}
			if items, err := s.ListItems(ctx, "sf1"); err != nil || len(items) != 0 {
				t.Errorf("old-vault records left: %d %v", len(items), err)
			}
			if left, _, err := s.ListItemsSince(ctx, "sf1", "2026-12-01T00:00:00.000000Z", nil, 100); err != nil || len(left) != 0 {
				t.Errorf("records left for sync: %+v %v", left, err)
			}
			if err := s.CreateItem(ctx, "sf1", old("after")); !errors.Is(err, ErrClosed) {
				t.Errorf("save right after the start-over: %v", err)
			}
		})
	}
}

// A start-over waits for a running master password change (ErrExists before anything is
// deleted), and once it runs no change starts until its fence ends (ErrClosed). Its short
// fence never replaces an account deletion's. Fake data only.
func TestStartOverAndMasterChangesTakeTurns(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: "m", Recovery: "r"}, RecoveryVerifierHash: "h",
				Settings: DefaultSettings, CreatedAt: "2026-12-19T10:00:00Z"}
			for _, u := range []string{"st1", "st2"} {
				if err := s.CreateSignup(ctx, u, u+"e", "2026-12-19T10:00:00Z", Verification{}); err != nil {
					t.Fatal(err)
				}
				if err := s.CreateProfile(ctx, u, u+"e", p); err != nil {
					t.Fatal(err)
				}
			}
			basis := MasterBasis{KDF: DefaultKDF, Master: "m"}
			now := time.Now().UTC()
			at := now.Add(-10 * time.Second).Format(time.RFC3339Nano)
			if err := s.SetPendingMaster(ctx, "st1", "p", "", at, now.Add(-time.Minute).Format(time.RFC3339Nano), basis); err != nil {
				t.Fatal(err)
			}
			if err := s.StartOver(ctx, "st1", now.Add(-time.Minute).Format(time.RFC3339Nano)); !errors.Is(err, ErrExists) {
				t.Fatalf("beside a running change: %v", err)
			}
			if got, _ := s.GetProfile(ctx, "st1"); got.Slots.Master != "m" || got.Slots.MasterPending != "p" {
				t.Fatalf("emptied beside a running change: %+v", got.Slots)
			}
			if err := s.StartOver(ctx, "st1", now.Format(time.RFC3339Nano)); err != nil {
				t.Fatalf("after the change went stale: %v", err)
			}
			if err := s.StartOver(ctx, "st2", now.Format(time.RFC3339Nano)); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateProfile(ctx, "st2", "st2e", p); err != nil {
				t.Fatal(err)
			}
			if err := s.SetPendingMaster(ctx, "st2", "q", "", now.Format(time.RFC3339Nano), now.Add(-time.Minute).Format(time.RFC3339Nano), basis); !errors.Is(err, ErrClosed) {
				t.Fatalf("change inside the start-over fence: %v", err)
			}
			if err := s.CloseAccount(ctx, "st2"); err != nil {
				t.Fatal(err)
			}
			if err := s.StartOver(ctx, "st2", now.Format(time.RFC3339Nano)); err != nil {
				t.Fatal(err)
			}
			if closing, err := s.AccountClosing(ctx, "st2"); err != nil || !closing {
				t.Fatalf("start-over shortened the deletion's fence: %v %v", closing, err)
			}
		})
	}
}
