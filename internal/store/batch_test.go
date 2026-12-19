package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

func batchItems(n int) []Item {
	out := make([]Item, n)
	for i := range out {
		out[i] = Item{ID: fmt.Sprintf("i%02d", i), Data: "v1.x", Priority: "low", LastChangedAt: "2026-12-09T10:00:00Z", Version: 1, UpdatedAt: "2026-12-09T12:00:00Z"}
	}
	return out
}

func ids(items []Item) string {
	s := ""
	for _, it := range items {
		s += it.ID + " "
	}
	return s
}

// TPASS-210: CreateItems saves new items, and a replay reports them as existing without
// overwriting a newer version.
func TestCreateItemsContract(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			items := batchItems(25)
			saved, existing, err := s.CreateItems(ctx, "u1", items[:10])
			if err != nil || len(saved) != 10 || len(existing) != 0 {
				t.Fatalf("first batch: %d saved, %v, %v", len(saved), existing, err)
			}
			edited := items[0]
			edited.Version, edited.Data = 2, "v1.edited"
			if _, err := s.UpdateItem(ctx, "u1", edited); err != nil {
				t.Fatal(err)
			}
			saved, existing, err = s.CreateItems(ctx, "u1", items)
			if err != nil || len(saved) != 15 || len(existing) != 10 || saved[0].ID != "i10" {
				t.Fatalf("replay: %s/ %v, %v", ids(saved), existing, err)
			}
			got, err := s.GetItem(ctx, "u1", "i00")
			if err != nil || got.Version != 2 || got.Data != "v1.edited" {
				t.Fatalf("replay overwrote: %+v %v", got, err)
			}
			if all, _ := s.ListItems(ctx, "u1"); len(all) != 25 {
				t.Fatalf("stored %d", len(all))
			}
			if other, _ := s.ListItems(ctx, "u2"); len(other) != 0 {
				t.Fatalf("other user has %d", len(other))
			}
		})
	}
}

// TPASS-210: a delayed delivery of a batch whose ids were saved and then edited must not put
// version 1 back. Both deliveries race through the same create; the edit survives.
func TestDelayedBatchReplayKeepsAnEdit(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			batch := batchItems(3)
			if _, _, err := s.CreateItems(ctx, "u1", batch); err != nil {
				t.Fatal(err)
			}
			edited := batch[1]
			edited.Version, edited.Data = 2, "v1.edited"
			if _, err := s.UpdateItem(ctx, "u1", edited); err != nil {
				t.Fatal(err)
			}
			saved, existing, err := s.CreateItems(ctx, "u1", batch) // the delayed duplicate delivery
			if err != nil || len(saved) != 0 || len(existing) != 3 {
				t.Fatalf("replay: %s/ %v %v", ids(saved), existing, err)
			}
			if got, _ := s.GetItem(ctx, "u1", batch[1].ID); got.Version != 2 || got.Data != "v1.edited" {
				t.Fatalf("edit lost: %+v", got)
			}
		})
	}
}

// transactDB plays scripted TransactWriteItems answers and records each call's ids.
type transactDB struct {
	DynamoAPI
	stored  map[string]bool
	answers []error
	calls   [][]string
}

func (f *transactDB) TransactWriteItems(_ context.Context, in *dynamodb.TransactWriteItemsInput, _ ...func(*dynamodb.Options)) (*dynamodb.TransactWriteItemsOutput, error) {
	var sks []string
	items := in.TransactItems
	// The last write is the fence check (fence.go); no fence is set here, so it passes.
	if last := items[len(items)-1]; last.ConditionCheck == nil || last.ConditionCheck.Key["SK"].(*types.AttributeValueMemberS).Value != fenceSK {
		return nil, errors.New("no fence check")
	}
	items = items[:len(items)-1]
	for _, w := range items {
		if aws.ToString(w.Put.ConditionExpression) != "attribute_not_exists(PK)" {
			return nil, errors.New("unconditional put")
		}
		sks = append(sks, w.Put.Item["SK"].(*types.AttributeValueMemberS).Value)
	}
	f.calls = append(f.calls, sks)
	if n := len(f.calls) - 1; n < len(f.answers) && f.answers[n] != nil {
		return nil, f.answers[n]
	}
	reasons := make([]types.CancellationReason, len(sks)+1)
	reasons[len(sks)].Code = aws.String("None")
	failed := false
	for i, sk := range sks {
		reasons[i].Code = aws.String("None")
		if f.stored[sk] {
			reasons[i].Code, failed = aws.String("ConditionalCheckFailed"), true
		}
	}
	if failed {
		return nil, &types.TransactionCanceledException{CancellationReasons: reasons}
	}
	for _, sk := range sks {
		f.stored[sk] = true
	}
	return &dynamodb.TransactWriteItemsOutput{}, nil
}

func TestCreateItemsIsConditionalAndRetries(t *testing.T) {
	defer func(b func(int) time.Duration) { batchBackoff = b }(batchBackoff)
	batchBackoff = func(int) time.Duration { return 0 }
	ctx := context.Background()
	items := batchItems(10)
	conflict := &types.TransactionCanceledException{CancellationReasons: []types.CancellationReason{{Code: aws.String("TransactionConflict")}}}

	// One stored id cancels the call; the other 9 are written in the next call, none overwritten.
	db := &transactDB{stored: map[string]bool{itemPrefix + "i03": true}}
	saved, existing, err := (&Dynamo{DB: db, Table: "t"}).CreateItems(ctx, "u1", items)
	if err != nil || len(saved) != 9 || len(existing) != 1 || existing[0] != "i03" || len(db.calls) != 2 || len(db.calls[1]) != 9 {
		t.Fatalf("existing id: %s/ %v %v calls %v", ids(saved), existing, err, db.calls)
	}

	// Throttled, then a transaction conflict, then written.
	db = &transactDB{stored: map[string]bool{}, answers: []error{&types.ProvisionedThroughputExceededException{}, conflict}}
	saved, _, err = (&Dynamo{DB: db, Table: "t"}).CreateItems(ctx, "u1", items)
	if err != nil || len(saved) != 10 || len(db.calls) != 3 || len(db.stored) != 10 {
		t.Fatalf("retries: %s/ %v after %d calls", ids(saved), err, len(db.calls))
	}

	// Never written: it gives up after batchAttempts calls with nothing stored.
	db = &transactDB{stored: map[string]bool{}, answers: []error{conflict, conflict, conflict, conflict, conflict, conflict}}
	saved, _, err = (&Dynamo{DB: db, Table: "t"}).CreateItems(ctx, "u1", items)
	if err == nil || len(saved) != 0 || len(db.stored) != 0 || len(db.calls) != batchAttempts {
		t.Fatalf("give up: %s/ %v after %d calls", ids(saved), err, len(db.calls))
	}

	// Any other error stops at once with nothing stored.
	db = &transactDB{stored: map[string]bool{}, answers: []error{errors.New("access denied")}}
	if saved, _, err = (&Dynamo{DB: db, Table: "t"}).CreateItems(ctx, "u1", items); err == nil || len(saved) != 0 || len(db.calls) != 1 {
		t.Fatalf("other error: %v after %d calls", err, len(db.calls))
	}
}
