package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// AccountStore deletes an account's records (TLP-011, TPASS-158).
type AccountStore interface {
	// DeleteAccountData deletes every record under USER#<userID> except the session records,
	// and the EMAIL#<emailHash> record if it still names this user. Running it again finishes
	// an interrupted run. Sessions go last (DeleteSession), so the sign-in that asked for the
	// deletion can retry until the whole job is done.
	DeleteAccountData(ctx context.Context, userID, emailHash string) error
	// CloseAccount puts the deletion fence (see fence.go) on its own, so the deletion can fence
	// reset timers and sign-ins before it reads the profile. DeleteAccountData puts it too.
	CloseAccount(ctx context.Context, userID string) error
	// AccountClosing: a deletion of this account has started (its fence is live). A deletion
	// that started was authorized, so its retry need not sign in again.
	AccountClosing(ctx context.Context, userID string) (bool, error)
}

// accountFence is how long a deletion's fence lasts: the account is gone for good.
const accountFence = 24 * time.Hour

func (d *Dynamo) CloseAccount(ctx context.Context, userID string) error {
	return d.putFence(ctx, userID, time.Now().Add(accountFence), true)
}

func (d *Dynamo) AccountClosing(ctx context.Context, userID string) (bool, error) {
	res, err := d.DB.GetItem(ctx, &dynamodb.GetItemInput{TableName: &d.Table, Key: fenceKey(userID), ConsistentRead: aws.Bool(true)})
	if err != nil {
		return false, err
	}
	s, ok := res.Item["signIns"].(*types.AttributeValueMemberBOOL)
	u, _ := res.Item["until"].(*types.AttributeValueMemberS)
	if !ok || !s.Value || u == nil {
		return false, nil
	}
	until, err := time.Parse(time.RFC3339, u.Value)
	return err == nil && time.Now().Before(until), nil
}

func (m *Memory) CloseAccount(_ context.Context, userID string) error {
	m.putFence(userID, time.Now().Add(accountFence), true)
	return nil
}

func (m *Memory) AccountClosing(_ context.Context, userID string) (bool, error) {
	return m.signInsFenced(userID, time.Now()), nil
}

// batchSize is the most deletes one BatchWriteItem takes.
const batchSize = 25

func (d *Dynamo) DeleteAccountData(ctx context.Context, userID, emailHash string) error {
	// No entry may be created once the keys are listed (see fence.go); the account is gone
	// for good, so the fence stays a day.
	if err := d.CloseAccount(ctx, userID); err != nil {
		return err
	}
	in := &dynamodb.QueryInput{
		TableName:                 &d.Table,
		KeyConditionExpression:    aws.String("PK = :pk"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":pk": &types.AttributeValueMemberS{Value: userPK(userID)}},
		ProjectionExpression:      aws.String("PK, SK"),
		ConsistentRead:            aws.Bool(true),
	}
	var keys []map[string]types.AttributeValue
	for {
		res, err := d.DB.Query(ctx, in)
		if err != nil {
			return err
		}
		for _, it := range res.Items {
			if sk, ok := it["SK"].(*types.AttributeValueMemberS); ok && strings.HasPrefix(sk.Value, sessionPrefix) {
				continue
			}
			keys = append(keys, it)
		}
		if len(res.LastEvaluatedKey) == 0 {
			break
		}
		in.ExclusiveStartKey = res.LastEvaluatedKey
	}
	for start := 0; start < len(keys); start += batchSize {
		if err := d.deleteBatch(ctx, keys[start:min(start+batchSize, len(keys))]); err != nil {
			return err
		}
	}
	if emailHash == "" {
		return nil
	}
	_, err := d.DB.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName:                 &d.Table,
		Key:                       key(emailPK(emailHash), preloginSK),
		ConditionExpression:       aws.String("userId = :u"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":u": &types.AttributeValueMemberS{Value: userID}},
	})
	if err != nil && !isConditionFailed(err) {
		return err
	}
	return nil
}

// deleteBatch deletes up to 25 keys, sending unprocessed ones again with a growing pause.
func (d *Dynamo) deleteBatch(ctx context.Context, keys []map[string]types.AttributeValue) error {
	reqs := make([]types.WriteRequest, len(keys))
	for i, k := range keys {
		reqs[i] = types.WriteRequest{DeleteRequest: &types.DeleteRequest{Key: k}}
	}
	for try := 0; len(reqs) > 0; try++ {
		if try == 6 {
			return fmt.Errorf("%d deletes still unprocessed", len(reqs))
		}
		if try > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(50<<try) * time.Millisecond):
			}
		}
		res, err := d.DB.BatchWriteItem(ctx, &dynamodb.BatchWriteItemInput{RequestItems: map[string][]types.WriteRequest{d.Table: reqs}})
		if err != nil {
			return err
		}
		reqs = res.UnprocessedItems[d.Table]
	}
	return nil
}

func (m *Memory) DeleteAccountData(_ context.Context, userID, emailHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.putFence(userID, time.Now().Add(accountFence), true)
	delete(m.signups, userID)
	delete(m.profiles, userID)
	delete(m.verify, userID)
	delete(m.items, userID)
	delete(m.gone, userID)
	for k := range m.resets {
		if strings.HasPrefix(k, userID+"/") {
			delete(m.resets, k)
		}
	}
	if emailHash != "" {
		delete(m.prelogins, emailHash)
	}
	m.deleteMemRecovery(userID)
	if all, ok := memDevices.Load(m); ok {
		all.(interface{ Range(func(k, v any) bool) }).Range(func(k, _ any) bool {
			if strings.HasPrefix(k.(string), userID+"/") {
				all.(interface{ Delete(any) }).Delete(k)
			}
			return true
		})
	}
	return nil
}
