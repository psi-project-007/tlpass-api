package store

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// MasterStore keeps the master slot in step with Cognito during a master password change
// (TLP-007, TPASS-145). The order is: SetPendingMaster, Cognito gets the new Auth Hash,
// MarkPendingInCognito, PromotePendingMaster. A failure at any step leaves a working login:
// before the mark, slots.master still matches Cognito; after it, a login with the new
// password can unwrap slots.masterPending and promote it.
type MasterStore interface {
	// SetPendingMaster stores the new master slot as slots.masterPending, replacing any
	// earlier one and its mark; ErrNotFound if the vault is not set up.
	SetPendingMaster(ctx context.Context, userID, slot string) error
	// MarkPendingInCognito records that Cognito now holds the pending slot's Auth Hash;
	// ErrNotFound when no slot is pending.
	MarkPendingInCognito(ctx context.Context, userID, at string) error
	// PromotePendingMaster moves a marked pending slot to slots.master; ErrNotFound when no
	// marked slot is pending.
	PromotePendingMaster(ctx context.Context, userID string) error
	// ClearPendingMaster removes the pending slot and its mark, if any.
	ClearPendingMaster(ctx context.Context, userID string) error
}

// ---- Memory ----

func (m *Memory) SetPendingMaster(_ context.Context, userID, slot string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[userID]
	if !ok || p.Slots.Master == "" {
		return ErrNotFound
	}
	p.Slots.MasterPending, p.MasterPendingSetAt = slot, ""
	m.profiles[userID] = p
	return nil
}

func (m *Memory) MarkPendingInCognito(_ context.Context, userID, at string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[userID]
	if !ok || p.Slots.MasterPending == "" {
		return ErrNotFound
	}
	p.MasterPendingSetAt = at
	m.profiles[userID] = p
	return nil
}

func (m *Memory) PromotePendingMaster(_ context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[userID]
	if !ok || p.Slots.MasterPending == "" || p.MasterPendingSetAt == "" {
		return ErrNotFound
	}
	p.Slots.Master, p.Slots.MasterPending, p.MasterPendingSetAt = p.Slots.MasterPending, "", ""
	m.profiles[userID] = p
	return nil
}

func (m *Memory) ClearPendingMaster(_ context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok := m.profiles[userID]; ok {
		p.Slots.MasterPending, p.MasterPendingSetAt = "", ""
		m.profiles[userID] = p
	}
	return nil
}

// ---- DynamoDB ----

func (d *Dynamo) updateProfile(ctx context.Context, userID, update, cond string, vals map[string]types.AttributeValue) error {
	in := &dynamodb.UpdateItemInput{
		TableName:        &d.Table,
		Key:              key(userPK(userID), profileSK),
		UpdateExpression: aws.String(update),
	}
	if cond != "" {
		in.ConditionExpression = aws.String(cond)
	}
	if len(vals) > 0 {
		in.ExpressionAttributeValues = vals
	}
	_, err := d.DB.UpdateItem(ctx, in)
	if isConditionFailed(err) {
		return ErrNotFound
	}
	return err
}

func (d *Dynamo) SetPendingMaster(ctx context.Context, userID, slot string) error {
	return d.updateProfile(ctx, userID, "SET slots.masterPending = :slot REMOVE masterPendingSetAt",
		"attribute_exists(slots.master)", map[string]types.AttributeValue{":slot": &types.AttributeValueMemberS{Value: slot}})
}

func (d *Dynamo) MarkPendingInCognito(ctx context.Context, userID, at string) error {
	return d.updateProfile(ctx, userID, "SET masterPendingSetAt = :at",
		"attribute_exists(slots.masterPending)", map[string]types.AttributeValue{":at": &types.AttributeValueMemberS{Value: at}})
}

func (d *Dynamo) PromotePendingMaster(ctx context.Context, userID string) error {
	return d.updateProfile(ctx, userID, "SET slots.master = slots.masterPending REMOVE slots.masterPending, masterPendingSetAt",
		"attribute_exists(slots.masterPending) AND attribute_exists(masterPendingSetAt)", nil)
}

func (d *Dynamo) ClearPendingMaster(ctx context.Context, userID string) error {
	err := d.updateProfile(ctx, userID, "REMOVE slots.masterPending, masterPendingSetAt", "attribute_exists(slots)", nil)
	if err == ErrNotFound {
		return nil
	}
	return err
}
