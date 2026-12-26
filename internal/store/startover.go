package store

import (
	"context"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// StartOverStore empties an account whose master password and recovery key are both lost
// (TLP-042, TPASS-233).
type StartOverStore interface {
	// StartOver deletes every entry (ITEM#) and permanent-delete record (GONE#), and removes the
	// slots, the recovery verifier and confirmation, a half-done master password change, any
	// pending reset and the attempt counters from the profile. The KDF, settings, email state
	// and creation time stay, so POST /profile can set up a fresh vault for the same account.
	// Running it again finishes an interrupted run. ErrNotFound when there is no profile.
	// ErrExists, before anything is deleted, while a master password change whose pending slot
	// was set at or after staleBefore may still write Cognito or roll it back; its fence keeps a
	// new change from starting meanwhile (SetPendingMaster).
	StartOver(ctx context.Context, userID, staleBefore string) error
}

// changeRunning: the profile holds a master password change's pending slot set at or after
// staleBefore, so that change may still write Cognito.
func changeRunning(p Profile, staleBefore string) bool {
	return p.Slots.MasterPending != "" && p.MasterPendingSetAt != "" && p.MasterPendingSetAt >= staleBefore
}

// startOverFence is how long a start-over keeps new entries out (see fence.go). The sessions
// ended before it starts, so only a request already past its session check can still write,
// and the API Lambda stops every request after 10 seconds. The fence is short because the
// same account sets up a fresh vault afterwards.
const startOverFence = 15 * time.Second

func (d *Dynamo) StartOver(ctx context.Context, userID, staleBefore string) error {
	// No entry may be created once the keys are listed, and no master password change start.
	if err := d.putFence(ctx, userID, time.Now().Add(startOverFence), false); err != nil {
		return err
	}
	res, err := d.DB.GetItem(ctx, &dynamodb.GetItemInput{TableName: &d.Table, Key: key(userPK(userID), profileSK), ConsistentRead: aws.Bool(true)})
	if err != nil {
		return err
	}
	var p Profile
	if err := attributevalue.UnmarshalMap(res.Item, &p); err != nil {
		return err
	}
	if changeRunning(p, staleBefore) {
		return ErrExists
	}
	var keys []map[string]types.AttributeValue
	for _, prefix := range []string{itemPrefix, gonePrefix} {
		in := &dynamodb.QueryInput{
			TableName:              &d.Table,
			KeyConditionExpression: aws.String("PK = :pk AND begins_with(SK, :p)"),
			ExpressionAttributeValues: map[string]types.AttributeValue{
				":pk": &types.AttributeValueMemberS{Value: userPK(userID)}, ":p": &types.AttributeValueMemberS{Value: prefix},
			},
			ProjectionExpression: aws.String("PK, SK"),
			ConsistentRead:       aws.Bool(true),
		}
		for {
			res, err := d.DB.Query(ctx, in)
			if err != nil {
				return err
			}
			keys = append(keys, res.Items...)
			if len(res.LastEvaluatedKey) == 0 {
				break
			}
			in.ExclusiveStartKey = res.LastEvaluatedKey
		}
	}
	for start := 0; start < len(keys); start += batchSize {
		if err := d.deleteBatch(ctx, keys[start:min(start+batchSize, len(keys))]); err != nil {
			return err
		}
	}
	_, err = d.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName: &d.Table,
		Key:       key(userPK(userID), profileSK),
		UpdateExpression: aws.String("REMOVE slots, recoveryVerifier, recoveryConfirmedAt, masterPendingSetAt, masterPendingAuth, masterUnfinishedAuth, pendingReset, " +
			"lockout, recoveryAttempts, recoveryBlockedUntil"),
		ConditionExpression: aws.String("attribute_exists(PK)"),
	})
	if isConditionFailed(err) {
		return ErrNotFound
	}
	return err
}

func (m *Memory) StartOver(_ context.Context, userID, staleBefore string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, set := m.profiles[userID]
	if _, ok := m.verify[userID]; !ok && !set {
		return ErrNotFound
	}
	if changeRunning(p, staleBefore) {
		return ErrExists
	}
	m.putFence(userID, time.Now().Add(startOverFence), false)
	delete(m.items, userID)
	delete(m.gone, userID)
	for k := range m.resets {
		if strings.HasPrefix(k, userID+"/") {
			delete(m.resets, k)
		}
	}
	// Memory keeps a set-up vault only in profiles; the sign-up record in verify stays, so
	// CreateProfile can set up a fresh vault.
	delete(m.profiles, userID)
	return nil
}
