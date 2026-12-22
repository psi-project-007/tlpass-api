package store

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// Recovery is the state of one 'forgot master password' attempt (TLP-038), one RECOVERY record
// per user. Only hashes of the email code and of the recovery token are kept. A new start
// replaces the whole record, so an older token stops working.
type Recovery struct {
	// EmailHash is the prelogin key, so completing the recovery can store the new KDF there.
	EmailHash     string `dynamodbav:"emailHash"`
	CodeHash      string `dynamodbav:"codeHash,omitempty"`
	CodeExpiresAt string `dynamodbav:"codeExpiresAt,omitempty"`
	CodeAttempts  int    `dynamodbav:"codeAttempts"`
	SentAt        string `dynamodbav:"sentAt"`
	// TokenHash is set once the email code and the recovery key are proven.
	TokenHash      string `dynamodbav:"tokenHash,omitempty"`
	TokenExpiresAt string `dynamodbav:"tokenExpiresAt,omitempty"`
	MFAProven      bool   `dynamodbav:"mfaProven"`
	// StartOver marks a token for finishing a start-over (TLP-042): it sets only the new Auth Hash.
	StartOver bool `dynamodbav:"startOver,omitempty"`
	// StartOverReadyUntil is set when a start-over's wait is over and the account was emptied:
	// until then the email code alone gives a StartOver token (TLP-042).
	StartOverReadyUntil string `dynamodbav:"startOverReadyUntil,omitempty"`
	// EmptyingUntil is the lease of the request or timer that published the ready marker and
	// is emptying the account now. While it is live no email code finishes the start-over, so
	// no fresh vault can be set up for that emptying to delete.
	EmptyingUntil string `dynamodbav:"emptyingUntil,omitempty"`
	MFAAttempts   int    `dynamodbav:"mfaAttempts"`
	// CompletingHash is the hash of the first /recovery/complete payload. Once set, only that
	// payload can complete (or retry) the recovery, so two requests can never leave the
	// master slot and the Cognito password from different passwords.
	CompletingHash string `dynamodbav:"completingHash,omitempty"`
	// CompletingUntil is the lease of the /recovery/complete request that is writing now. Only
	// one request holds it, so no copy of the payload can use the token up (DeleteRecovery)
	// while another copy still has writes to make.
	CompletingUntil string `dynamodbav:"completingUntil,omitempty"`
	// MFAClaimUntil is the lease of the /recovery/mfa request that is proving MFA now.
	MFAClaimUntil string `dynamodbav:"mfaClaimUntil,omitempty"`
	// Version goes up with every write; a write must name the version it read.
	Version int `dynamodbav:"version"`
	// TTL lets DynamoDB remove an abandoned attempt (epoch seconds).
	TTL int64 `dynamodbav:"ttl"`
}

// RecoveredMaster is what completing a recovery stores: the Vault Key wrapped under the new
// master password and its KDF settings.
type RecoveredMaster struct {
	KDF        KDF
	MasterSlot string
	// StaleBefore: a master password change whose pending slot was set at or after this time
	// may still write Cognito or roll it back, so the recovery waits (ErrExists) rather than
	// remove that slot (the change's own changeStale rule).
	StaleBefore string
}

// CompletionClaimed: a recovery completion has claimed this record's token (CompletingHash)
// and the token is still valid, so the completion may still write the slot and the password.
// A master password change does not start meanwhile (SetPendingMaster).
func (r Recovery) CompletionClaimed(now time.Time) bool {
	if r.CompletingHash == "" {
		return false
	}
	exp, err := time.Parse(time.RFC3339, r.TokenExpiresAt)
	return err == nil && now.Before(exp)
}

// RecoveryStore keeps the RECOVERY record and writes the result of a recovery (TLP-038).
type RecoveryStore interface {
	// GetRecovery reads the user's recovery attempt; ErrNotFound when there is none.
	GetRecovery(ctx context.Context, userID string) (Recovery, error)
	// PutRecovery writes r only if the stored record is still at version prev (0: none
	// stored), and sets r.Version to prev+1. ErrConflict when another write came first.
	PutRecovery(ctx context.Context, userID string, prev int, r Recovery) error
	// DeleteRecovery deletes the record only if it is still at version prev, so a token is
	// used once; ErrConflict otherwise.
	DeleteRecovery(ctx context.Context, userID string, prev int) error
	// SetRecoveredMaster stores the new master slot and KDF on the set-up profile and on the
	// email's prelogin record, drops any half-done master password change, and removes
	// recoveryConfirmedAt so the vault asks for a new recovery key (TLP-040). ErrNotFound when
	// the vault is not set up.
	SetRecoveredMaster(ctx context.Context, userID, emailHash string, m RecoveredMaster) error
}

const recoverySK = "RECOVERY"

// ---- DynamoDB ----

func (d *Dynamo) GetRecovery(ctx context.Context, userID string) (Recovery, error) {
	var r Recovery
	err := d.get(ctx, userPK(userID), recoverySK, &r)
	return r, err
}

func (d *Dynamo) PutRecovery(ctx context.Context, userID string, prev int, r Recovery) error {
	r.Version = prev + 1
	item, err := attributevalue.MarshalMap(r)
	if err != nil {
		return err
	}
	in := &dynamodb.PutItemInput{TableName: &d.Table, Item: withKey(item, userPK(userID), recoverySK)}
	if prev == 0 {
		in.ConditionExpression = aws.String("attribute_not_exists(SK)")
	} else {
		in.ConditionExpression = aws.String("version = :v")
		in.ExpressionAttributeValues = map[string]types.AttributeValue{":v": &types.AttributeValueMemberN{Value: strconv.Itoa(prev)}}
	}
	_, err = d.DB.PutItem(ctx, in)
	if isConditionFailed(err) {
		return ErrConflict
	}
	return err
}

func (d *Dynamo) DeleteRecovery(ctx context.Context, userID string, prev int) error {
	_, err := d.DB.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName:                 &d.Table,
		Key:                       key(userPK(userID), recoverySK),
		ConditionExpression:       aws.String("version = :v"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":v": &types.AttributeValueMemberN{Value: strconv.Itoa(prev)}},
	})
	if isConditionFailed(err) {
		return ErrConflict
	}
	return err
}

func (d *Dynamo) SetRecoveredMaster(ctx context.Context, userID, emailHash string, m RecoveredMaster) error {
	vals, err := attributevalue.MarshalMap(map[string]any{":kdf": m.KDF, ":slot": m.MasterSlot, ":user": userID, ":stale": m.StaleBefore})
	if err != nil {
		return err
	}
	_, err = d.DB.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
		TransactItems: []types.TransactWriteItem{
			{Update: &types.Update{
				TableName: &d.Table,
				Key:       key(userPK(userID), profileSK),
				UpdateExpression: aws.String("SET kdf = :kdf, slots.master = :slot " +
					"REMOVE slots.masterPending, masterPendingSetAt, masterPendingAuth, masterUnfinishedAuth, recoveryConfirmedAt"),
				// A running master password change keeps its pending slot (see StaleBefore).
				ConditionExpression: aws.String("attribute_exists(slots) AND " +
					"(attribute_not_exists(masterPendingSetAt) OR masterPendingSetAt < :stale)"),
				ExpressionAttributeValues:           map[string]types.AttributeValue{":kdf": vals[":kdf"], ":slot": vals[":slot"], ":stale": vals[":stale"]},
				ReturnValuesOnConditionCheckFailure: types.ReturnValuesOnConditionCheckFailureAllOld,
			}},
			{Update: &types.Update{
				TableName:        &d.Table,
				Key:              key(emailPK(emailHash), preloginSK),
				UpdateExpression: aws.String("SET kdf = :kdf"),
				// The email's lookup must still be this account's.
				ConditionExpression:       aws.String("userId = :user"),
				ExpressionAttributeValues: map[string]types.AttributeValue{":kdf": vals[":kdf"], ":user": vals[":user"]},
			}},
		},
	})
	var tce *types.TransactionCanceledException
	if errors.As(err, &tce) && len(tce.CancellationReasons) == 2 && aws.ToString(tce.CancellationReasons[0].Code) == "ConditionalCheckFailed" {
		if _, ok := tce.CancellationReasons[0].Item["slots"]; ok {
			return ErrExists
		}
		return ErrNotFound
	}
	if isConditionFailed(err) {
		return ErrNotFound
	}
	return err
}

// ---- Memory ----

// memRecoveries holds Memory's RECOVERY records apart from its other maps.
var memRecoveries sync.Map // *Memory -> *sync.Map of userID -> Recovery

func (m *Memory) recoveries() *sync.Map {
	all, _ := memRecoveries.LoadOrStore(m, &sync.Map{})
	return all.(*sync.Map)
}

func (m *Memory) GetRecovery(_ context.Context, userID string) (Recovery, error) {
	r, ok := m.recoveries().Load(userID)
	if !ok {
		return Recovery{}, ErrNotFound
	}
	return r.(Recovery), nil
}

func (m *Memory) PutRecovery(_ context.Context, userID string, prev int, r Recovery) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.recoveries().Load(userID)
	if (prev == 0 && ok) || (prev != 0 && (!ok || cur.(Recovery).Version != prev)) {
		return ErrConflict
	}
	r.Version = prev + 1
	m.recoveries().Store(userID, r)
	return nil
}

func (m *Memory) DeleteRecovery(_ context.Context, userID string, prev int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.recoveries().Load(userID)
	if !ok || cur.(Recovery).Version != prev {
		return ErrConflict
	}
	m.recoveries().Delete(userID)
	return nil
}

func (m *Memory) SetRecoveredMaster(_ context.Context, userID, emailHash string, rm RecoveredMaster) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[userID]
	if !ok || p.Slots.Master == "" {
		return ErrNotFound
	}
	if _, ok := m.prelogins[emailHash]; !ok {
		return ErrNotFound
	}
	if p.MasterPendingSetAt != "" && p.MasterPendingSetAt >= rm.StaleBefore {
		return ErrExists
	}
	p.KDF, p.Slots.Master, p.Slots.MasterPending = rm.KDF, rm.MasterSlot, ""
	p.MasterPendingSetAt, p.RecoveryConfirmedAt = "", ""
	// A master password change the recovery replaced is neither pending nor unfinished.
	p.MasterPendingAuth, p.MasterUnfinishedAuth = "", ""
	m.profiles[userID] = p
	m.prelogins[emailHash] = rm.KDF
	return nil
}

// deleteMemRecovery is called by DeleteAccountData.
func (m *Memory) deleteMemRecovery(userID string) { m.recoveries().Delete(userID) }

// RecoveryTTL is when an attempt's record expires, a day after it was last written.
func RecoveryTTL(now time.Time) int64 { return now.Add(24 * time.Hour).Unix() }
