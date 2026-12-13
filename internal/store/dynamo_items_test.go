package store

import (
	"context"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// fakeDB answers Query in fixed pages and records PutItem inputs. Other calls are unused here.
type fakeDB struct {
	DynamoAPI
	pages   [][]map[string]types.AttributeValue
	queries []*dynamodb.QueryInput
	puts    []*dynamodb.PutItemInput
}

func (f *fakeDB) Query(_ context.Context, in *dynamodb.QueryInput, _ ...func(*dynamodb.Options)) (*dynamodb.QueryOutput, error) {
	copied := *in
	f.queries = append(f.queries, &copied)
	page := 0
	if in.ExclusiveStartKey != nil {
		fmt.Sscan(in.ExclusiveStartKey["page"].(*types.AttributeValueMemberN).Value, &page)
	}
	out := &dynamodb.QueryOutput{Items: f.pages[page]}
	if page+1 < len(f.pages) {
		out.LastEvaluatedKey = map[string]types.AttributeValue{"page": &types.AttributeValueMemberN{Value: fmt.Sprint(page + 1)}}
	}
	return out, nil
}

func (f *fakeDB) PutItem(_ context.Context, in *dynamodb.PutItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error) {
	f.puts = append(f.puts, in)
	return &dynamodb.PutItemOutput{}, nil
}

func record(t *testing.T, id string) map[string]types.AttributeValue {
	av, err := itemRecord("u1", Item{ID: id, Data: "v1.x", Priority: "low", LastChangedAt: "2026-12-09T10:00:00Z", Version: 1, UpdatedAt: "2026-12-09T10:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	return av
}

// TPASS-186: a vault larger than one 1 MB query page is read in full, only from the caller's partition.
func TestListItemsReadsEveryPage(t *testing.T) {
	db := &fakeDB{pages: [][]map[string]types.AttributeValue{
		{record(t, "a"), record(t, "b")},
		{record(t, "c")},
		{record(t, "d")},
	}}
	items, err := (&Dynamo{DB: db, Table: "t"}).ListItems(context.Background(), "u1")
	if err != nil {
		t.Fatal(err)
	}
	var ids string
	for _, it := range items {
		ids += it.ID
	}
	if ids != "abcd" || len(db.queries) != 3 {
		t.Fatalf("ids %q after %d queries", ids, len(db.queries))
	}
	for _, q := range db.queries {
		if pk := q.ExpressionAttributeValues[":pk"].(*types.AttributeValueMemberS).Value; pk != "USER#u1" {
			t.Errorf("queried partition %s", pk)
		}
	}
}

// TPASS-202: an item in Trash carries ttl = purgeAt in epoch seconds; restoring writes it without ttl.
func TestTrashSetsAndRestoreClearsTTL(t *testing.T) {
	db := &fakeDB{}
	d := &Dynamo{DB: db, Table: "t"}
	trashed := Item{ID: "a", Data: "v1.x", Priority: "low", LastChangedAt: "2026-12-09T10:00:00Z",
		DeletedAt: "2026-12-09T12:00:00Z", PurgeAt: "2027-01-08T12:00:00Z", Version: 2, UpdatedAt: "2026-12-09T12:00:00Z"}
	if _, err := d.UpdateItem(context.Background(), "u1", trashed); err != nil {
		t.Fatal(err)
	}
	restored := trashed
	restored.DeletedAt, restored.PurgeAt, restored.Version = "", "", 3
	if _, err := d.UpdateItem(context.Background(), "u1", restored); err != nil {
		t.Fatal(err)
	}

	var ttl int64
	if err := attributevalue.Unmarshal(db.puts[0].Item["ttl"], &ttl); err != nil || ttl != 1799409600 {
		t.Fatalf("trash ttl %d %v", ttl, err)
	}
	for _, name := range []string{"ttl", "deletedAt", "purgeAt"} {
		if _, ok := db.puts[1].Item[name]; ok {
			t.Errorf("restore kept %s", name)
		}
	}
}
