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

// putFence stores the fence. signIns also stops new sessions and device records: an account
// being deleted takes no new sign-in, but an emptied one (start-over) is signed in again at once.
// A fence without signIns never replaces a live one with it, so a start-over cannot shorten an
// account deletion's fence.
func (d *Dynamo) putFence(ctx context.Context, userID string, until time.Time, signIns bool) error {
	item := map[string]types.AttributeValue{
		"until": &types.AttributeValueMemberS{Value: until.UTC().Format(time.RFC3339)},
		"ttl":   &types.AttributeValueMemberN{Value: strconv.FormatInt(until.Add(time.Hour).Unix(), 10)},
	}
	in := &dynamodb.PutItemInput{TableName: &d.Table, Item: withKey(item, fencePrefix+userID, fenceSK)}
	if signIns {
		item["signIns"] = &types.AttributeValueMemberBOOL{Value: true}
	} else {
		in.ConditionExpression = aws.String("attribute_not_exists(#s) OR #u < :now")
		in.ExpressionAttributeNames = map[string]string{"#u": "until", "#s": "signIns"}
		in.ExpressionAttributeValues = map[string]types.AttributeValue{
			":now": &types.AttributeValueMemberS{Value: time.Now().UTC().Format(time.RFC3339)},
		}
	}
	_, err := d.DB.PutItem(ctx, in)
	if isConditionFailed(err) {
		return nil // a deletion's fence is up, and stops more than this one would
	}
	return err
}

// signInFenceCheck is the ConditionCheck that session and device writes add to their transaction.
func (d *Dynamo) signInFenceCheck(userID string, now time.Time) types.TransactWriteItem {
	return types.TransactWriteItem{ConditionCheck: &types.ConditionCheck{
		TableName:                &d.Table,
		Key:                      fenceKey(userID),
		ConditionExpression:      aws.String("attribute_not_exists(PK) OR #u < :now OR attribute_not_exists(#s)"),
		ExpressionAttributeNames: map[string]string{"#u": "until", "#s": "signIns"},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":now": &types.AttributeValueMemberS{Value: now.UTC().Format(time.RFC3339)},
		},
	}}
}

// fencedWrite runs check and the conditional put in one transaction: ErrClosed when the fence
// stopped it, ErrExists when the put's own condition failed.
func (d *Dynamo) fencedWrite(ctx context.Context, check types.TransactWriteItem, put *types.Put) error {
	_, err := d.DB.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{TransactItems: []types.TransactWriteItem{check, {Put: put}}})
	var tce *types.TransactionCanceledException
	if errors.As(err, &tce) && len(tce.CancellationReasons) == 2 {
		if aws.ToString(tce.CancellationReasons[0].Code) == "ConditionalCheckFailed" {
			return ErrClosed
		}
		if aws.ToString(tce.CancellationReasons[1].Code) == "ConditionalCheckFailed" {
			return ErrExists
		}
	}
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

// memFences holds the in-memory store's fences: *Memory -> user id -> memFence.
var memFences sync.Map

type memFence struct {
	until   time.Time
	signIns bool
}

func (m *Memory) putFence(userID string, until time.Time, signIns bool) {
	if !signIns && m.signInsFenced(userID, time.Now()) {
		return // a deletion's fence is up (see Dynamo.putFence)
	}
	all, _ := memFences.LoadOrStore(m, &sync.Map{})
	all.(*sync.Map).Store(userID, memFence{until, signIns})
}

func (m *Memory) fence(userID string, now time.Time) (memFence, bool) {
	all, ok := memFences.Load(m)
	if !ok {
		return memFence{}, false
	}
	f, ok := all.(*sync.Map).Load(userID)
	if !ok || !now.Before(f.(memFence).until) {
		return memFence{}, false
	}
	return f.(memFence), true
}

func (m *Memory) fenced(userID string, now time.Time) bool {
	_, ok := m.fence(userID, now)
	return ok
}

func (m *Memory) signInsFenced(userID string, now time.Time) bool {
	f, ok := m.fence(userID, now)
	return ok && f.signIns
}
