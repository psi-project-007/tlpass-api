package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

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

// batchDB answers BatchGetItem with the stored keys and plays scripted BatchWriteItem answers:
// each round processes all but `unprocessed[round]` requests, or fails when that is -1.
type batchDB struct {
	DynamoAPI
	stored      map[string]bool
	unprocessed []int
	rounds      int
	gets        int
}

func (f *batchDB) BatchGetItem(_ context.Context, in *dynamodb.BatchGetItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.BatchGetItemOutput, error) {
	f.gets++
	out := &dynamodb.BatchGetItemOutput{Responses: map[string][]map[string]types.AttributeValue{}}
	for table, ka := range in.RequestItems {
		for _, k := range ka.Keys {
			if f.stored[k["SK"].(*types.AttributeValueMemberS).Value] {
				out.Responses[table] = append(out.Responses[table], map[string]types.AttributeValue{"SK": k["SK"]})
			}
		}
	}
	return out, nil
}

func (f *batchDB) BatchWriteItem(_ context.Context, in *dynamodb.BatchWriteItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.BatchWriteItemOutput, error) {
	left := 0
	if f.rounds < len(f.unprocessed) {
		left = f.unprocessed[f.rounds]
	}
	f.rounds++
	if left < 0 {
		return nil, errors.New("throttled")
	}
	out := &dynamodb.BatchWriteItemOutput{UnprocessedItems: map[string][]types.WriteRequest{}}
	for table, reqs := range in.RequestItems {
		done := reqs[:len(reqs)-left]
		for _, r := range done {
			f.stored[r.PutRequest.Item["SK"].(*types.AttributeValueMemberS).Value] = true
		}
		if left > 0 {
			out.UnprocessedItems[table] = reqs[len(reqs)-left:]
		}
	}
	return out, nil
}

func TestCreateItemsRetriesUnprocessedItems(t *testing.T) {
	defer func(b func(int) time.Duration) { batchBackoff = b }(batchBackoff)
	batchBackoff = func(int) time.Duration { return 0 }
	ctx := context.Background()
	items := batchItems(10)

	// Throttled twice, then everything is written; an already stored id is skipped.
	db := &batchDB{stored: map[string]bool{itemPrefix + "i03": true}, unprocessed: []int{4, 1}}
	saved, existing, err := (&Dynamo{DB: db, Table: "t"}).CreateItems(ctx, "u1", items)
	if err != nil || len(saved) != 9 || len(existing) != 1 || existing[0] != "i03" || db.rounds != 3 {
		t.Fatalf("retry: %s/ %v %v after %d rounds", ids(saved), existing, err, db.rounds)
	}

	// The second round fails: the first round's writes are reported, the rest are not.
	db = &batchDB{stored: map[string]bool{}, unprocessed: []int{3, -1}}
	saved, _, err = (&Dynamo{DB: db, Table: "t"}).CreateItems(ctx, "u1", items)
	if err == nil || len(saved) != 7 || len(db.stored) != 7 || ids(saved) != ids(items[:7]) {
		t.Fatalf("failed round: %s/ %v, stored %d", ids(saved), err, len(db.stored))
	}

	// Never fully processed: it gives up after batchAttempts rounds and reports what was written.
	db = &batchDB{stored: map[string]bool{}, unprocessed: []int{8, 8, 8, 8, 8, 8}}
	saved, _, err = (&Dynamo{DB: db, Table: "t"}).CreateItems(ctx, "u1", items)
	if err == nil || len(saved) != 2 || db.rounds != batchAttempts {
		t.Fatalf("give up: %s/ %v after %d rounds", ids(saved), err, db.rounds)
	}
}
