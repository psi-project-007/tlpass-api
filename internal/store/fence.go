package store

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// ErrClosed: the account is being deleted or emptied, so no new entry may be stored.
var ErrClosed = errors.New("account closed")

// A fence stops new entries while an account's records are enumerated and deleted (TLP-011,
// TLP-042). A save that passed its session check just before the sessions ended could
// otherwise write an entry after the deletion listed the keys, and that entry would be left
// behind. Every entry create checks, in the same transaction, that no live fence exists; the
// deletion puts the fence first and only then lists the keys, so a create either committed
// before the fence (and is listed) or fails. The fence lives outside the USER# partition so
// the deletion does not remove it, and expires on its own.
const (
	fencePrefix = "FENCE#"
	fenceSK     = "FENCE"
)

func fenceKey(userID string) map[string]types.AttributeValue {
	return key(fencePrefix+userID, fenceSK)
}

func (d *Dynamo) putFence(ctx context.Context, userID string, until time.Time) error {
	_, err := d.DB.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: &d.Table,
		Item: withKey(map[string]types.AttributeValue{
			"until": &types.AttributeValueMemberS{Value: until.UTC().Format(time.RFC3339)},
			"ttl":   &types.AttributeValueMemberN{Value: strconv.FormatInt(until.Add(time.Hour).Unix(), 10)},
		}, fencePrefix+userID, fenceSK),
	})
	return err
}

// fenceCheck is the ConditionCheck an entry create adds to its transaction.
func (d *Dynamo) fenceCheck(userID string, now time.Time) types.TransactWriteItem {
	return types.TransactWriteItem{ConditionCheck: &types.ConditionCheck{
		TableName:                &d.Table,
		Key:                      fenceKey(userID),
		ConditionExpression:      aws.String("attribute_not_exists(PK) OR #u < :now"),
		ExpressionAttributeNames: map[string]string{"#u": "until"},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":now": &types.AttributeValueMemberS{Value: now.UTC().Format(time.RFC3339)},
		},
	}}
}

// memFences holds the in-memory store's fences: *Memory -> user id -> until.
var memFences sync.Map

func (m *Memory) putFence(userID string, until time.Time) {
	all, _ := memFences.LoadOrStore(m, &sync.Map{})
	all.(*sync.Map).Store(userID, until)
}

func (m *Memory) fenced(userID string, now time.Time) bool {
	all, ok := memFences.Load(m)
	if !ok {
		return false
	}
	until, ok := all.(*sync.Map).Load(userID)
	return ok && now.Before(until.(time.Time))
}
