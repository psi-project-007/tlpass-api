package store

import (
	"context"
	"errors"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// MasterStore keeps the master slot in step with Cognito during a master password change
// (TLP-007, TPASS-145). The order is: SetPendingMaster, Cognito gets the new Auth Hash,
// PromotePendingMaster. The pending slot is visible from the start: if Cognito took the new
// Auth Hash and every later step failed, a login with the new password opens the pending slot
// and promotes it; if Cognito never took it, the new password cannot log in and slots.master
// still matches the old one. One change runs at a time per account, and each step after the
// first names its own slot, so an overlapping change cannot promote or clear another's slot.
type MasterStore interface {
	// SetPendingMaster stores the new master slot as slots.masterPending with
	// masterPendingSetAt = at and masterPendingAuth = auth (a hash of the Auth Hash the change
	// gives Cognito). ErrExists while a recovery completion holds a claim
	// (Recovery.CompletionClaimed), or while another change's pending slot was set after
	// staleBefore; an older one (a change that stopped half-way) is replaced. ErrNotFound if
	// the vault is not set up. ErrConflict when the profile's KDF or master slot is no longer
	// basis, the profile the caller checked the change against (a recovery completed between).
	// ErrClosed while the account is being emptied or deleted (see fence.go).
	SetPendingMaster(ctx context.Context, userID, slot, auth, at, staleBefore string, basis MasterBasis) error
	// PromotePendingMaster moves the pending slot to slots.master, only if it is still slot
	// (any pending slot when slot is ""); ErrNotFound otherwise.
	PromotePendingMaster(ctx context.Context, userID, slot string) error
	// ClearPendingMaster removes the pending slot if it is still slot ("" for any).
	ClearPendingMaster(ctx context.Context, userID, slot string) error
	// FinishMasterChange removes masterUnfinishedAuth if it is still auth: the change it
	// marks has ended the other sessions and sent its email. No error when it is gone.
	FinishMasterChange(ctx context.Context, userID, auth string) error
}

// MasterBasis is the profile a master password change was checked against: the new slot is
// wrapped for this KDF and replaces this master slot.
type MasterBasis struct {
	KDF    KDF
	Master string
}

func (b MasterBasis) matches(p Profile) bool { return p.KDF == b.KDF && p.Slots.Master == b.Master }

// ---- Memory ----

func (m *Memory) SetPendingMaster(_ context.Context, userID, slot, auth, at, staleBefore string, basis MasterBasis) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[userID]
	if !ok || p.Slots.Master == "" {
		return ErrNotFound
	}
	if !basis.matches(p) {
		return ErrConflict
	}
	if m.fenced(userID, clock(at)) {
		return ErrClosed
	}
	if p.Slots.MasterPending != "" && p.MasterPendingSetAt >= staleBefore {
		return ErrExists
	}
	if r, ok := m.recoveries().Load(userID); ok && r.(Recovery).CompletionClaimed(clock(at)) {
		return ErrExists
	}
	p.Slots.MasterPending, p.MasterPendingSetAt, p.MasterPendingAuth = slot, at, auth
	m.profiles[userID] = p
	return nil
}

func (m *Memory) PromotePendingMaster(_ context.Context, userID, slot string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[userID]
	if !ok || p.Slots.MasterPending == "" || (slot != "" && p.Slots.MasterPending != slot) {
		return ErrNotFound
	}
	p.MasterUnfinishedAuth = p.MasterPendingAuth
	p.Slots.Master, p.Slots.MasterPending, p.MasterPendingSetAt, p.MasterPendingAuth = p.Slots.MasterPending, "", "", ""
	m.profiles[userID] = p
	return nil
}

func (m *Memory) ClearPendingMaster(_ context.Context, userID, slot string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok := m.profiles[userID]; ok && (slot == "" || p.Slots.MasterPending == slot) {
		p.Slots.MasterPending, p.MasterPendingSetAt, p.MasterPendingAuth = "", "", ""
		m.profiles[userID] = p
	}
	return nil
}

func (m *Memory) FinishMasterChange(_ context.Context, userID, auth string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok := m.profiles[userID]; ok && p.MasterUnfinishedAuth == auth {
		p.MasterUnfinishedAuth = ""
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

func (d *Dynamo) SetPendingMaster(ctx context.Context, userID, slot, auth, at, staleBefore string, basis MasterBasis) error {
	str := func(v string) types.AttributeValue { return &types.AttributeValueMemberS{Value: v} }
	kdf, err := attributevalue.Marshal(basis.KDF)
	if err != nil {
		return err
	}
	_, err = d.DB.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{TransactItems: []types.TransactWriteItem{
		{Update: &types.Update{
			TableName:        &d.Table,
			Key:              key(userPK(userID), profileSK),
			UpdateExpression: aws.String("SET slots.masterPending = :slot, masterPendingSetAt = :at, masterPendingAuth = :auth"),
			ConditionExpression: aws.String("slots.master = :master AND kdf = :kdf AND " +
				"(attribute_not_exists(slots.masterPending) OR attribute_not_exists(masterPendingSetAt) OR masterPendingSetAt < :stale)"),
			ExpressionAttributeValues: map[string]types.AttributeValue{":slot": str(slot), ":auth": str(auth), ":at": str(at), ":stale": str(staleBefore),
				":master": str(basis.Master), ":kdf": kdf},
			ReturnValuesOnConditionCheckFailure: types.ReturnValuesOnConditionCheckFailureAllOld,
		}},
		// A recovery completion that claimed its token writes the slot and the Cognito password
		// itself; a change must not run beside it (Recovery.CompletionClaimed).
		{ConditionCheck: &types.ConditionCheck{
			TableName:                 &d.Table,
			Key:                       key(userPK(userID), recoverySK),
			ConditionExpression:       aws.String("attribute_not_exists(completingHash) OR tokenExpiresAt <= :now"),
			ExpressionAttributeValues: map[string]types.AttributeValue{":now": str(clock(at).Format(time.RFC3339))},
		}},
		// No change starts while the account is emptied (start-over) or deleted.
		d.fenceCheck(userID, clock(at)),
	}})
	var tce *types.TransactionCanceledException
	if errors.As(err, &tce) && len(tce.CancellationReasons) == 3 {
		if aws.ToString(tce.CancellationReasons[2].Code) == "ConditionalCheckFailed" {
			return ErrClosed
		}
		if aws.ToString(tce.CancellationReasons[1].Code) == "ConditionalCheckFailed" {
			return ErrExists
		}
		if aws.ToString(tce.CancellationReasons[0].Code) == "ConditionalCheckFailed" {
			var cur Profile
			if err := attributevalue.UnmarshalMap(tce.CancellationReasons[0].Item, &cur); err != nil {
				return err
			}
			switch {
			case cur.Slots.Master == "":
				return ErrNotFound
			case !basis.matches(cur):
				return ErrConflict
			}
			return ErrExists
		}
	}
	return err
}

// clock reads a change's start time (at, RFC 3339), so the claim check uses the caller's clock;
// a time it cannot read counts as now.
func clock(at string) time.Time {
	if t, err := time.Parse(time.RFC3339Nano, at); err == nil {
		return t.UTC()
	}
	return time.Now().UTC()
}

// pendingIs is the condition that the pending slot is still the given one ("" for any).
func pendingIs(slot string) (string, map[string]types.AttributeValue) {
	if slot == "" {
		return "attribute_exists(slots.masterPending)", nil
	}
	return "slots.masterPending = :slot", map[string]types.AttributeValue{":slot": &types.AttributeValueMemberS{Value: slot}}
}

func (d *Dynamo) PromotePendingMaster(ctx context.Context, userID, slot string) error {
	cond, vals := pendingIs(slot)
	if vals == nil {
		vals = map[string]types.AttributeValue{}
	}
	vals[":none"] = &types.AttributeValueMemberS{Value: ""}
	// The change's Auth Hash moves to masterUnfinishedAuth in the same write, so the finish
	// (other sessions, email) can be run again if this answer or the finish is lost.
	return d.updateProfile(ctx, userID, "SET slots.master = slots.masterPending, masterUnfinishedAuth = if_not_exists(masterPendingAuth, :none) "+
		"REMOVE slots.masterPending, masterPendingSetAt, masterPendingAuth", cond, vals)
}

func (d *Dynamo) FinishMasterChange(ctx context.Context, userID, auth string) error {
	err := d.updateProfile(ctx, userID, "REMOVE masterUnfinishedAuth", "masterUnfinishedAuth = :auth",
		map[string]types.AttributeValue{":auth": &types.AttributeValueMemberS{Value: auth}})
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

func (d *Dynamo) ClearPendingMaster(ctx context.Context, userID, slot string) error {
	cond, vals := pendingIs(slot)
	err := d.updateProfile(ctx, userID, "REMOVE slots.masterPending, masterPendingSetAt, masterPendingAuth", cond, vals)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}
