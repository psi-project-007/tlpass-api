package store

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// MaxRecoveryAttempts wrong recovery keys in a row block the recovery key paths for
// RecoveryBlock (TLP-008, shared with TLP-038).
const (
	MaxRecoveryAttempts = 5
	RecoveryBlock       = time.Hour
)

// PendingReset is a reset that completes when its one-time timer fires (TLP-008, TPASS-149),
// unless it is cancelled first. Only the hash of the cancel link's token is kept.
type PendingReset struct {
	Type            string `json:"type" dynamodbav:"type"`
	ScheduleName    string `json:"-" dynamodbav:"scheduleName"`
	StartedAt       string `json:"startedAt" dynamodbav:"startedAt"`
	CompletesAt     string `json:"completesAt" dynamodbav:"completesAt"`
	CancelTokenHash string `json:"-" dynamodbav:"cancelTokenHash"`
	// Unannounced: stored before its cancel email went out (so the link works as soon as it
	// arrives) and not yet marked sent. A timer that finds it still set drops the reset
	// instead of completing it: no reset completes without its email.
	Unannounced bool `json:"-" dynamodbav:"unannounced,omitempty"`
	// RetryTimer names the extra timer set after a failed completion; a cancel deletes it too.
	RetryTimer string `json:"-" dynamodbav:"retryTimer,omitempty"`
}

// ResetState is part of the profile. RecoveryAttempts counts wrong recovery keys in a row;
// after MaxRecoveryAttempts the paths are blocked until RecoveryBlockedUntil (RFC 3339).
type ResetState struct {
	PendingReset         *PendingReset `dynamodbav:"pendingReset,omitempty"`
	RecoveryAttempts     int           `dynamodbav:"recoveryAttempts,omitempty"`
	RecoveryBlockedUntil string        `dynamodbav:"recoveryBlockedUntil,omitempty"`
}

// RecoveryBlocked: the recovery key paths are blocked at now.
func (r ResetState) RecoveryBlocked(now time.Time) bool {
	until, err := time.Parse(time.RFC3339, r.RecoveryBlockedUntil)
	return err == nil && now.Before(until)
}

// ResetStore keeps pending resets and the recovery key attempt counter on the profile.
type ResetStore interface {
	// StartPendingReset stores the pending reset on a set-up profile. ErrExists when one is
	// already pending, ErrNotFound when the vault is not set up, ErrClosed when the account is
	// being deleted (see fence.go).
	StartPendingReset(ctx context.Context, userID string, r PendingReset) error
	// ClearPendingReset removes the pending reset only if it is still the one with this
	// schedule name, so a cancel and the timer cannot both win; ErrNotFound otherwise.
	ClearPendingReset(ctx context.Context, userID, scheduleName string) error
	// AnnouncePendingReset clears Unannounced on the pending reset with this schedule name;
	// ErrNotFound when that reset is no longer pending (cancelled meanwhile).
	AnnouncePendingReset(ctx context.Context, userID, scheduleName string) error
	// AddRecoveryFailure counts one wrong recovery key. The MaxRecoveryAttempts-th in a row
	// sets the block until now + RecoveryBlock and starts the count again; blocked is true
	// only for the call that set it, so one email goes out.
	AddRecoveryFailure(ctx context.Context, userID string, now time.Time) (blocked bool, err error)
	// ResetRecoveryFailures clears the count and any block after a right recovery key.
	ResetRecoveryFailures(ctx context.Context, userID string) error
}

// ---- Memory ----

func (m *Memory) StartPendingReset(_ context.Context, userID string, r PendingReset) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.signInsFenced(userID, time.Now()) {
		return ErrClosed
	}
	p, ok := m.profiles[userID]
	if !ok || p.Slots.Master == "" {
		return ErrNotFound
	}
	if p.PendingReset != nil {
		return ErrExists
	}
	p.PendingReset = &r
	m.profiles[userID] = p
	return nil
}

func (m *Memory) ClearPendingReset(_ context.Context, userID, scheduleName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[userID]
	if !ok || p.PendingReset == nil || p.PendingReset.ScheduleName != scheduleName {
		return ErrNotFound
	}
	p.PendingReset = nil
	m.profiles[userID] = p
	return nil
}

func (m *Memory) AnnouncePendingReset(_ context.Context, userID, scheduleName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[userID]
	if !ok || p.PendingReset == nil || p.PendingReset.ScheduleName != scheduleName {
		return ErrNotFound
	}
	r := *p.PendingReset
	r.Unannounced = false
	p.PendingReset = &r
	m.profiles[userID] = p
	return nil
}

func (m *Memory) AddRecoveryFailure(_ context.Context, userID string, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[userID]
	if !ok {
		return false, ErrNotFound
	}
	p.RecoveryAttempts++
	blocked := p.RecoveryAttempts >= MaxRecoveryAttempts
	if blocked {
		p.RecoveryAttempts, p.RecoveryBlockedUntil = 0, now.UTC().Add(RecoveryBlock).Format(time.RFC3339)
	}
	m.profiles[userID] = p
	return blocked, nil
}

func (m *Memory) ResetRecoveryFailures(_ context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok := m.profiles[userID]; ok {
		p.RecoveryAttempts, p.RecoveryBlockedUntil = 0, ""
		m.profiles[userID] = p
	}
	return nil
}

// ---- DynamoDB ----

func (d *Dynamo) StartPendingReset(ctx context.Context, userID string, r PendingReset) error {
	av, err := attributevalue.Marshal(r)
	if err != nil {
		return err
	}
	// The fence check keeps a reset (and its timer) from starting once an account deletion has
	// read the profile (see fence.go).
	_, err = d.DB.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{TransactItems: []types.TransactWriteItem{
		d.signInFenceCheck(userID, time.Now()),
		{Update: &types.Update{
			TableName:                           &d.Table,
			Key:                                 key(userPK(userID), profileSK),
			UpdateExpression:                    aws.String("SET pendingReset = :r"),
			ConditionExpression:                 aws.String("attribute_exists(slots.master) AND attribute_not_exists(pendingReset)"),
			ExpressionAttributeValues:           map[string]types.AttributeValue{":r": av},
			ReturnValuesOnConditionCheckFailure: types.ReturnValuesOnConditionCheckFailureAllOld,
		}},
	}})
	var tce *types.TransactionCanceledException
	if errors.As(err, &tce) && len(tce.CancellationReasons) == 2 {
		if aws.ToString(tce.CancellationReasons[0].Code) == "ConditionalCheckFailed" {
			return ErrClosed
		}
		if aws.ToString(tce.CancellationReasons[1].Code) == "ConditionalCheckFailed" {
			if _, pending := tce.CancellationReasons[1].Item["pendingReset"]; pending {
				return ErrExists
			}
			return ErrNotFound
		}
	}
	return err
}

func (d *Dynamo) ClearPendingReset(ctx context.Context, userID, scheduleName string) error {
	return d.updateProfile(ctx, userID, "REMOVE pendingReset", "pendingReset.scheduleName = :name",
		map[string]types.AttributeValue{":name": &types.AttributeValueMemberS{Value: scheduleName}})
}

func (d *Dynamo) AnnouncePendingReset(ctx context.Context, userID, scheduleName string) error {
	return d.updateProfile(ctx, userID, "REMOVE pendingReset.unannounced", "pendingReset.scheduleName = :name",
		map[string]types.AttributeValue{":name": &types.AttributeValueMemberS{Value: scheduleName}})
}

// AddRecoveryFailure is one atomic ADD; the call that reaches the limit then sets the block
// with a condition on the count it saw, so two racing calls cannot both send the email.
func (d *Dynamo) AddRecoveryFailure(ctx context.Context, userID string, now time.Time) (bool, error) {
	out, err := d.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 &d.Table,
		Key:                       key(userPK(userID), profileSK),
		UpdateExpression:          aws.String("ADD recoveryAttempts :one"),
		ConditionExpression:       aws.String("attribute_exists(slots.master)"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":one": &types.AttributeValueMemberN{Value: "1"}},
		ReturnValues:              types.ReturnValueUpdatedNew,
	})
	if isConditionFailed(err) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, err
	}
	var seen struct {
		RecoveryAttempts int `dynamodbav:"recoveryAttempts"`
	}
	if err := attributevalue.UnmarshalMap(out.Attributes, &seen); err != nil {
		return false, err
	}
	if seen.RecoveryAttempts < MaxRecoveryAttempts {
		return false, nil
	}
	err = d.updateProfile(ctx, userID, "SET recoveryBlockedUntil = :until REMOVE recoveryAttempts",
		"recoveryAttempts = :seen", map[string]types.AttributeValue{
			":until": &types.AttributeValueMemberS{Value: now.UTC().Add(RecoveryBlock).Format(time.RFC3339)},
			":seen":  &types.AttributeValueMemberN{Value: strconv.Itoa(seen.RecoveryAttempts)},
		})
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

func (d *Dynamo) ResetRecoveryFailures(ctx context.Context, userID string) error {
	err := d.updateProfile(ctx, userID, "REMOVE recoveryAttempts, recoveryBlockedUntil", "attribute_exists(slots)", nil)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}
