package store

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/aws/smithy-go"
)

// DynamoAPI is the part of the DynamoDB client the store uses.
type DynamoAPI interface {
	GetItem(context.Context, *dynamodb.GetItemInput, ...func(*dynamodb.Options)) (*dynamodb.GetItemOutput, error)
	PutItem(context.Context, *dynamodb.PutItemInput, ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error)
	UpdateItem(context.Context, *dynamodb.UpdateItemInput, ...func(*dynamodb.Options)) (*dynamodb.UpdateItemOutput, error)
	DeleteItem(context.Context, *dynamodb.DeleteItemInput, ...func(*dynamodb.Options)) (*dynamodb.DeleteItemOutput, error)
	Query(context.Context, *dynamodb.QueryInput, ...func(*dynamodb.Options)) (*dynamodb.QueryOutput, error)
	TransactWriteItems(context.Context, *dynamodb.TransactWriteItemsInput, ...func(*dynamodb.Options)) (*dynamodb.TransactWriteItemsOutput, error)
	BatchWriteItem(context.Context, *dynamodb.BatchWriteItemInput, ...func(*dynamodb.Options)) (*dynamodb.BatchWriteItemOutput, error)
}

// Dynamo is the Store backed by the single TLPass table.
type Dynamo struct {
	DB    DynamoAPI
	Table string
}

const (
	profileSK     = "PROFILE"
	preloginSK    = "PRELOGIN"
	itemPrefix    = "ITEM#"
	sessionPrefix = "SESSION#"
	// gonePrefix keys the record a permanent delete leaves for sync (TLP-033).
	gonePrefix = "GONE#"
)

// GoneTTL is how long the record of a permanent delete is kept. A session that has not
// polled for that long loads the full list on its next unlock anyway.
const GoneTTL = 30 * 24 * time.Hour

func userPK(userID string) string     { return "USER#" + userID }
func emailPK(emailHash string) string { return "EMAIL#" + emailHash }

func key(pk, sk string) map[string]types.AttributeValue {
	return map[string]types.AttributeValue{
		"PK": &types.AttributeValueMemberS{Value: pk},
		"SK": &types.AttributeValueMemberS{Value: sk},
	}
}

func withKey(av map[string]types.AttributeValue, pk, sk string) map[string]types.AttributeValue {
	for k, v := range key(pk, sk) {
		av[k] = v
	}
	return av
}

func isConditionFailed(err error) bool {
	var ccf *types.ConditionalCheckFailedException
	if errors.As(err, &ccf) {
		return true
	}
	var tce *types.TransactionCanceledException
	if errors.As(err, &tce) {
		for _, r := range tce.CancellationReasons {
			if aws.ToString(r.Code) == "ConditionalCheckFailed" {
				return true
			}
		}
	}
	return false
}

func (d *Dynamo) get(ctx context.Context, pk, sk string, out any) error {
	res, err := d.DB.GetItem(ctx, &dynamodb.GetItemInput{
		TableName: &d.Table, Key: key(pk, sk), ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return err
	}
	if res.Item == nil {
		return ErrNotFound
	}
	return attributevalue.UnmarshalMap(res.Item, out)
}

type preloginRecord struct {
	KDF KDF `dynamodbav:"kdf"`
}

// GetPrelogin returns ErrNotFound until POST /profile has stored the KDF settings.
func (d *Dynamo) GetPrelogin(ctx context.Context, emailHash string) (KDF, error) {
	var r preloginRecord
	if err := d.get(ctx, emailPK(emailHash), preloginSK, &r); err != nil {
		return KDF{}, err
	}
	if r.KDF.Type == "" {
		return KDF{}, ErrNotFound
	}
	return r.KDF, nil
}

func (d *Dynamo) GetProfile(ctx context.Context, userID string) (Profile, error) {
	var p Profile
	if err := d.get(ctx, userPK(userID), profileSK, &p); err != nil {
		return p, err
	}
	if p.Slots.Master == "" {
		return Profile{}, ErrNotFound
	}
	return p, nil
}

const unverified = "UNVERIFIED"

func (d *Dynamo) CreateSignup(ctx context.Context, userID, emailHash, createdAt string, v Verification) error {
	str := func(v string) types.AttributeValue { return &types.AttributeValueMemberS{Value: v} }
	rec, err := attributevalue.MarshalMap(signupRecord{Verification: v, EmailHash: emailHash, CreatedAt: createdAt})
	if err != nil {
		return err
	}
	rec["GSI1PK"], rec["GSI1SK"] = str(unverified), str(createdAt)
	_, err = d.DB.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
		TransactItems: []types.TransactWriteItem{
			{Put: &types.Put{
				TableName:           &d.Table,
				Item:                withKey(rec, userPK(userID), profileSK),
				ConditionExpression: aws.String("attribute_not_exists(PK)"),
			}},
			{Put: &types.Put{
				TableName: &d.Table,
				Item:      withKey(map[string]types.AttributeValue{"userId": str(userID)}, emailPK(emailHash), preloginSK),
			}},
			// A new account under this id is not held by the fence of a deleted one (see fence.go).
			{Delete: &types.Delete{TableName: &d.Table, Key: fenceKey(userID)}},
		},
	})
	if isConditionFailed(err) {
		return ErrExists
	}
	return err
}

func (d *Dynamo) CreateProfile(ctx context.Context, userID, emailHash string, p Profile) error {
	vals, err := attributevalue.MarshalMap(map[string]any{
		":kdf": p.KDF, ":slots": p.Slots, ":verifier": p.RecoveryVerifierHash, ":settings": p.Settings,
		":created": p.CreatedAt, ":user": userID,
	})
	if err != nil {
		return err
	}
	profileVals := map[string]types.AttributeValue{}
	for _, k := range []string{":kdf", ":slots", ":verifier", ":settings", ":created"} {
		profileVals[k] = vals[k]
	}
	// The sign-up record from the pre-signup trigger is updated in place. Its email state
	// (emailVerifiedAt, the code and the UNVERIFIED index) belongs to VerifyEmail (TLP-002).
	_, err = d.DB.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
		TransactItems: []types.TransactWriteItem{
			{Update: &types.Update{
				TableName: &d.Table,
				Key:       key(userPK(userID), profileSK),
				UpdateExpression: aws.String("SET kdf = :kdf, slots = :slots, recoveryVerifier = :verifier, " +
					"settings = :settings, createdAt = if_not_exists(createdAt, :created)"),
				// Only on a live sign-up record: never recreate an account the cleanup claimed
				// or deleted (TPASS-128).
				ConditionExpression: aws.String("attribute_exists(PK) AND attribute_not_exists(slots) AND " +
					"attribute_not_exists(cleanupAt)"),
				ExpressionAttributeValues: profileVals,
			}},
			{Update: &types.Update{
				TableName:        &d.Table,
				Key:              key(emailPK(emailHash), preloginSK),
				UpdateExpression: aws.String("SET kdf = :kdf"),
				// The email's lookup must still be this account's, not a newer sign-up's.
				ConditionExpression:       aws.String("userId = :user"),
				ExpressionAttributeValues: map[string]types.AttributeValue{":kdf": vals[":kdf"], ":user": vals[":user"]},
			}},
		},
	})
	if isConditionFailed(err) {
		var r struct {
			Slots map[string]any `dynamodbav:"slots"`
		}
		if gerr := d.get(ctx, userPK(userID), profileSK, &r); gerr == nil && r.Slots != nil {
			return ErrExists
		} else if gerr != nil && !errors.Is(gerr, ErrNotFound) {
			return gerr
		}
		return ErrNotFound
	}
	return err
}

func (d *Dynamo) ConfirmRecovery(ctx context.Context, userID, at string) error {
	_, err := d.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 &d.Table,
		Key:                       key(userPK(userID), profileSK),
		UpdateExpression:          aws.String("SET recoveryConfirmedAt = :at"),
		ConditionExpression:       aws.String("attribute_exists(PK)"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":at": &types.AttributeValueMemberS{Value: at}},
	})
	if isConditionFailed(err) {
		return ErrNotFound
	}
	return err
}

// ConfirmRecoveryKey is one conditional UpdateItem: the verifier hash must still be the one
// confirmed, so a late confirmation of replaced words cannot clear the gate (TLP-040).
func (d *Dynamo) ConfirmRecoveryKey(ctx context.Context, userID, verifierHash, at string) error {
	cond := "attribute_exists(slots) AND recoveryVerifier = :verifier"
	vals := map[string]types.AttributeValue{
		":at":       &types.AttributeValueMemberS{Value: at},
		":verifier": &types.AttributeValueMemberS{Value: verifierHash},
	}
	if verifierHash == "" {
		cond = "attribute_exists(slots) AND attribute_not_exists(recoveryReplaced)"
		delete(vals, ":verifier")
	}
	_, err := d.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                           &d.Table,
		Key:                                 key(userPK(userID), profileSK),
		UpdateExpression:                    aws.String("SET recoveryConfirmedAt = :at"),
		ConditionExpression:                 aws.String(cond),
		ExpressionAttributeValues:           vals,
		ReturnValuesOnConditionCheckFailure: types.ReturnValuesOnConditionCheckFailureAllOld,
	})
	var failed *types.ConditionalCheckFailedException
	if errors.As(err, &failed) {
		if _, ok := failed.Item["slots"]; ok {
			return ErrConflict
		}
		return ErrNotFound
	}
	return err
}

// ReplaceRecovery replaces the recovery slot and the verifier hash and removes
// recoveryConfirmedAt in one UpdateItem, so the old words stop working at once (TLP-040).
func (d *Dynamo) ReplaceRecovery(ctx context.Context, userID, slot, verifierHash string) error {
	_, err := d.DB.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
		TransactItems: []types.TransactWriteItem{
			{Update: &types.Update{
				TableName:                &d.Table,
				Key:                      key(userPK(userID), profileSK),
				UpdateExpression:         aws.String("SET slots.#r = :slot, recoveryVerifier = :verifier, recoveryReplaced = :true REMOVE recoveryConfirmedAt"),
				ConditionExpression:      aws.String("attribute_exists(slots)"),
				ExpressionAttributeNames: map[string]string{"#r": "recovery"},
				ExpressionAttributeValues: map[string]types.AttributeValue{
					":slot":     &types.AttributeValueMemberS{Value: slot},
					":verifier": &types.AttributeValueMemberS{Value: verifierHash},
					":true":     &types.AttributeValueMemberBOOL{Value: true},
				},
			}},
			// The old words' recovery attempt and its token end with them (TLP-038).
			{Delete: &types.Delete{
				TableName:           &d.Table,
				Key:                 key(userPK(userID), recoverySK),
				ConditionExpression: aws.String("attribute_not_exists(completingHash)"),
			}},
		},
	})
	var tce *types.TransactionCanceledException
	if errors.As(err, &tce) && len(tce.CancellationReasons) == 2 {
		switch {
		case aws.ToString(tce.CancellationReasons[0].Code) == "ConditionalCheckFailed":
			return ErrNotFound
		case aws.ToString(tce.CancellationReasons[1].Code) == "ConditionalCheckFailed":
			return ErrExists
		}
	}
	return err
}

// UpdateSettings sets the settings map, only on a profile whose vault is set up.
func (d *Dynamo) UpdateSettings(ctx context.Context, userID string, s Settings) error {
	av, err := attributevalue.Marshal(s)
	if err != nil {
		return err
	}
	_, err = d.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 &d.Table,
		Key:                       key(userPK(userID), profileSK),
		UpdateExpression:          aws.String("SET settings = :s"),
		ConditionExpression:       aws.String("attribute_exists(slots.master)"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":s": av},
	})
	if isConditionFailed(err) {
		return ErrNotFound
	}
	return err
}

// AddWrongUnlock is one atomic SET ... + 1 on lockout.wrongUnlock that also appends the attempt
// id, on condition the id is not there yet, so parallel calls each count and a resent report
// does not. A profile from before TLP-018 has no lockout map, and DynamoDB refuses a nested
// path under a missing map, so the first call creates the map and tries again.
func (d *Dynamo) AddWrongUnlock(ctx context.Context, userID, attempt string, since *string) (int, error) {
	n, err := d.addWrongUnlock(ctx, userID, attempt, since)
	if isValidation(err) {
		_, err = d.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
			TableName:           &d.Table,
			Key:                 key(userPK(userID), profileSK),
			UpdateExpression:    aws.String("SET lockout = :empty"),
			ConditionExpression: aws.String("attribute_exists(slots.master) AND attribute_not_exists(lockout)"),
			ExpressionAttributeValues: map[string]types.AttributeValue{
				":empty": &types.AttributeValueMemberM{Value: map[string]types.AttributeValue{}},
			},
		})
		if err != nil && !isConditionFailed(err) {
			return 0, err
		}
		n, err = d.addWrongUnlock(ctx, userID, attempt, since)
	}
	return n, err
}

func (d *Dynamo) addWrongUnlock(ctx context.Context, userID, attempt string, since *string) (int, error) {
	id := &types.AttributeValueMemberS{Value: attempt}
	cond := "attribute_exists(slots.master) AND NOT contains(lockout.wrongUnlockIds, :id)"
	vals := map[string]types.AttributeValue{
		":zero": &types.AttributeValueMemberN{Value: "0"},
		":one":  &types.AttributeValueMemberN{Value: "1"},
		":none": &types.AttributeValueMemberL{Value: []types.AttributeValue{}},
		":ids":  &types.AttributeValueMemberL{Value: []types.AttributeValue{id}},
		":id":   id,
	}
	switch {
	case since == nil:
	case *since == "":
		cond += " AND attribute_not_exists(lockout.lastReset)"
	default:
		cond += " AND lockout.lastReset = :since"
		vals[":since"] = &types.AttributeValueMemberS{Value: *since}
	}
	res, err := d.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName: &d.Table,
		Key:       key(userPK(userID), profileSK),
		UpdateExpression: aws.String("SET lockout.wrongUnlock = if_not_exists(lockout.wrongUnlock, :zero) + :one, " +
			"lockout.wrongUnlockIds = list_append(if_not_exists(lockout.wrongUnlockIds, :none), :ids)"),
		ConditionExpression:       aws.String(cond),
		ExpressionAttributeValues: vals,
		ReturnValues:              types.ReturnValueUpdatedNew,
	})
	if isConditionFailed(err) {
		// No vault, this attempt was counted already, or it names an older reset: answer with
		// the count as it is.
		var p Profile
		if gerr := d.get(ctx, userPK(userID), profileSK, &p); gerr != nil && !errors.Is(gerr, ErrNotFound) {
			return 0, gerr
		}
		switch {
		case p.Slots.Master == "":
			return 0, ErrNotFound
		case slices.Contains(p.Lockout.WrongUnlockIDs, attempt):
			return p.Lockout.WrongUnlock, nil
		case since != nil && *since != p.Lockout.LastReset:
			return p.Lockout.WrongUnlock, ErrStaleReset
		}
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	var out struct {
		Lockout Lockout `dynamodbav:"lockout"`
	}
	if err := attributevalue.UnmarshalMap(res.Attributes, &out); err != nil {
		return 0, err
	}
	return out.Lockout.WrongUnlock, nil
}

// UnlockResetTTL is how long an applied wrong-unlock reset id is remembered. The portal sends
// a reset again only from the page that made it, before that page's next wrong password.
const UnlockResetTTL = 24 * time.Hour

// unlockResetPrefix starts the sort key of the record of an applied reset. It has no sync
// index attributes and no ITEM# prefix, so entry lists and sync never see it.
const unlockResetPrefix = "UNLOCKRESET#"

// ResetWrongUnlock puts the reset's record, sets lockout.wrongUnlock to 0 and lockout.lastReset
// to the reset in one transaction; a record that is already there means this reset was
// applied before, and nothing changes. Other lockout counters stay. A profile without a
// lockout map (made before TLP-018, or with no wrong unlock yet) gets one, holding the reset,
// in the same transaction as the record, so a later failure that names it is counted. While
// the account is being deleted the deletion's fence stops both writes (ErrClosed), so no
// marker appears after the deletion listed the account's records (TLP-011).
func (d *Dynamo) ResetWrongUnlock(ctx context.Context, userID, reset string, at time.Time) error {
	ttl, err := attributevalue.Marshal(at.Add(UnlockResetTTL).Unix())
	if err != nil {
		return err
	}
	marker := &types.Put{
		TableName:           &d.Table,
		Item:                withKey(map[string]types.AttributeValue{"ttl": ttl}, userPK(userID), unlockResetPrefix+reset),
		ConditionExpression: aws.String("attribute_not_exists(PK)"),
	}
	// The map may appear between the tries (a wrong unlock creates it), hence the third.
	for _, create := range []bool{false, true, false} {
		err = d.resetWrongUnlock(ctx, marker, userID, reset, at, create)
		if !errors.Is(err, errNoLockout) {
			return err
		}
	}
	// No profile: remember the reset only.
	err = d.fencedWrite(ctx, d.signInFenceCheck(userID, at), marker)
	if errors.Is(err, ErrExists) {
		return nil
	}
	return err
}

// errNoLockout: the profile update of resetWrongUnlock found no lockout map (create false), or
// no profile or a map already there (create true).
var errNoLockout = errors.New("no lockout map")

func (d *Dynamo) resetWrongUnlock(ctx context.Context, marker *types.Put, userID, reset string, at time.Time, create bool) error {
	update := &types.Update{
		TableName:           &d.Table,
		Key:                 key(userPK(userID), profileSK),
		UpdateExpression:    aws.String("SET lockout.wrongUnlock = :zero, lockout.lastReset = :reset REMOVE lockout.wrongUnlockIds"),
		ConditionExpression: aws.String("attribute_exists(lockout)"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":zero": &types.AttributeValueMemberN{Value: "0"}, ":reset": &types.AttributeValueMemberS{Value: reset},
		},
	}
	if create {
		update.UpdateExpression = aws.String("SET lockout = :lockout")
		update.ConditionExpression = aws.String("attribute_exists(PK) AND attribute_not_exists(lockout)")
		update.ExpressionAttributeValues = map[string]types.AttributeValue{
			":lockout": &types.AttributeValueMemberM{Value: map[string]types.AttributeValue{
				"wrongUnlock": &types.AttributeValueMemberN{Value: "0"},
				"lastReset":   &types.AttributeValueMemberS{Value: reset},
			}},
		}
	}
	_, err := d.DB.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
		TransactItems: []types.TransactWriteItem{d.signInFenceCheck(userID, at), {Put: marker}, {Update: update}},
	})
	var tce *types.TransactionCanceledException
	if !errors.As(err, &tce) {
		return err
	}
	reasons := tce.CancellationReasons
	failed := func(i int) bool {
		return len(reasons) == 3 && aws.ToString(reasons[i].Code) == "ConditionalCheckFailed"
	}
	switch {
	case failed(0):
		return ErrClosed
	case failed(1):
		return nil // applied before
	case failed(2):
		return errNoLockout
	}
	return err
}

// ClearWrongUnlocksFrom is one conditional update: lockout.wrongUnlock >= seen, and the reset
// generation is still gen when gen is given.
func (d *Dynamo) ClearWrongUnlocksFrom(ctx context.Context, userID string, seen int, gen *string) error {
	cond, vals := generationCond("lockout.wrongUnlock >= :seen", gen)
	vals[":zero"] = &types.AttributeValueMemberN{Value: "0"}
	vals[":seen"] = &types.AttributeValueMemberN{Value: strconv.Itoa(seen)}
	_, err := d.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 &d.Table,
		Key:                       key(userPK(userID), profileSK),
		UpdateExpression:          aws.String("SET lockout.wrongUnlock = :zero REMOVE lockout.wrongUnlockIds"),
		ConditionExpression:       aws.String(cond),
		ExpressionAttributeValues: vals,
	})
	if isConditionFailed(err) {
		return nil
	}
	return err
}

// generationCond adds to cond that lockout.lastReset is gen ("" for none); a nil gen adds
// nothing.
func generationCond(cond string, gen *string) (string, map[string]types.AttributeValue) {
	vals := map[string]types.AttributeValue{}
	switch {
	case gen == nil:
	case *gen == "":
		cond += " AND attribute_not_exists(lockout.lastReset)"
	default:
		cond += " AND lockout.lastReset = :gen"
		vals[":gen"] = &types.AttributeValueMemberS{Value: *gen}
	}
	return cond, vals
}

// EndWrongUnlocks resets lockout.wrongUnlock and deletes the session in one transaction, so a
// failure leaves both as they were and a retry still ends the session. When the reset
// generation is no longer gen (a right password elsewhere reset the count, which may have
// grown again since), the session is deleted alone and the count stays.
func (d *Dynamo) EndWrongUnlocks(ctx context.Context, userID, sessionID string, gen *string) error {
	cond, vals := generationCond("attribute_exists(lockout)", gen)
	vals[":zero"] = &types.AttributeValueMemberN{Value: "0"}
	session := &types.Delete{
		TableName: &d.Table,
		Key:       key(userPK(userID), sessionPrefix+sessionID),
		// Only the request that finds the session ends it, so only one sends the notice.
		ConditionExpression: aws.String("attribute_exists(PK)"),
	}
	_, err := d.DB.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
		TransactItems: []types.TransactWriteItem{
			{Update: &types.Update{
				TableName:                 &d.Table,
				Key:                       key(userPK(userID), profileSK),
				UpdateExpression:          aws.String("SET lockout.wrongUnlock = :zero REMOVE lockout.wrongUnlockIds"),
				ConditionExpression:       aws.String(cond),
				ExpressionAttributeValues: vals,
			}},
			{Delete: session},
		},
	})
	var tce *types.TransactionCanceledException
	if errors.As(err, &tce) && gen != nil && len(tce.CancellationReasons) == 2 &&
		aws.ToString(tce.CancellationReasons[0].Code) == "ConditionalCheckFailed" &&
		aws.ToString(tce.CancellationReasons[1].Code) != "ConditionalCheckFailed" {
		_, err = d.DB.DeleteItem(ctx, &dynamodb.DeleteItemInput{
			TableName: session.TableName, Key: session.Key, ConditionExpression: session.ConditionExpression,
		})
	}
	if isConditionFailed(err) {
		return ErrNotFound
	}
	return err
}

// isValidation is DynamoDB's ValidationException, which a nested path under a missing map gets.
func isValidation(err error) bool {
	var api smithy.APIError
	return errors.As(err, &api) && api.ErrorCode() == "ValidationException"
}

func itemFrom(av map[string]types.AttributeValue) (Item, error) {
	var it Item
	if err := attributevalue.UnmarshalMap(av, &it); err != nil {
		return it, err
	}
	if sk, ok := av["SK"].(*types.AttributeValueMemberS); ok {
		it.ID = strings.TrimPrefix(sk.Value, itemPrefix)
	}
	return it, nil
}

func (d *Dynamo) ListItems(ctx context.Context, userID string) ([]Item, error) {
	out := []Item{}
	in := &dynamodb.QueryInput{
		TableName:              &d.Table,
		KeyConditionExpression: aws.String("PK = :pk AND begins_with(SK, :sk)"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":pk": &types.AttributeValueMemberS{Value: userPK(userID)},
			":sk": &types.AttributeValueMemberS{Value: itemPrefix},
		},
	}
	for {
		res, err := d.DB.Query(ctx, in)
		if err != nil {
			return nil, err
		}
		for _, av := range res.Items {
			it, err := itemFrom(av)
			if err != nil {
				return nil, err
			}
			out = append(out, it)
		}
		if len(res.LastEvaluatedKey) == 0 {
			return out, nil
		}
		in.ExclusiveStartKey = res.LastEvaluatedKey
	}
}

// ListItemsPage reads one Query page. The partition always comes from userID, never from
// the caller's token, so a token can only continue inside the caller's own items.
func (d *Dynamo) ListItemsPage(ctx context.Context, userID, after string, limit int) ([]Item, string, error) {
	in := &dynamodb.QueryInput{
		TableName:              &d.Table,
		KeyConditionExpression: aws.String("PK = :pk AND begins_with(SK, :sk)"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":pk": &types.AttributeValueMemberS{Value: userPK(userID)},
			":sk": &types.AttributeValueMemberS{Value: itemPrefix},
		},
		Limit: aws.Int32(int32(limit)),
	}
	if after != "" {
		in.ExclusiveStartKey = key(userPK(userID), itemPrefix+after)
	}
	res, err := d.DB.Query(ctx, in)
	if err != nil {
		return nil, "", err
	}
	out := []Item{}
	for _, av := range res.Items {
		it, err := itemFrom(av)
		if err != nil {
			return nil, "", err
		}
		out = append(out, it)
	}
	next := ""
	if sk, ok := res.LastEvaluatedKey["SK"].(*types.AttributeValueMemberS); ok && len(out) > 0 {
		next = strings.TrimPrefix(sk.Value, itemPrefix)
	}
	return out, next, nil
}

// ListItemsSince queries LSI1 (sort key updatedAt) in the user's partition for updatedAt
// strictly after since (sinceRangesFor), so a quiet poll reads no item at all (TPASS-212 AC3). Only ITEM# records
// and the GONE# records of permanent deletes are kept (as Gone items); other records of the
// user that carry an updatedAt are filtered out. limit caps the
// records read per page, which keeps a response under Lambda's 6 MB.
func (d *Dynamo) ListItemsSince(ctx context.Context, userID, since string, after *SincePos, limit int) ([]Item, *SincePos, error) {
	r, err := sinceRangesFor(since)
	if err != nil {
		return nil, nil, err
	}
	pk := userPK(userID)
	out := []Item{}
	// Which range to read, and where in it: a position up to r.hi is in the same-second range;
	// one with no SK starts the later range.
	inFirst := r.first && (after == nil || after.UpdatedAt <= r.hi)
	for {
		in := &dynamodb.QueryInput{
			TableName:        &d.Table,
			IndexName:        aws.String("LSI1"),
			FilterExpression: aws.String("begins_with(SK, :sk) OR begins_with(SK, :gone)"),
			ExpressionAttributeValues: map[string]types.AttributeValue{
				":pk":   &types.AttributeValueMemberS{Value: pk},
				":sk":   &types.AttributeValueMemberS{Value: itemPrefix},
				":gone": &types.AttributeValueMemberS{Value: gonePrefix},
			},
			ConsistentRead: aws.Bool(true),
			Limit:          aws.Int32(int32(limit - len(out))),
		}
		if inFirst {
			in.KeyConditionExpression = aws.String("PK = :pk AND updatedAt BETWEEN :lo AND :hi")
			in.ExpressionAttributeValues[":lo"] = &types.AttributeValueMemberS{Value: r.lo}
			in.ExpressionAttributeValues[":hi"] = &types.AttributeValueMemberS{Value: r.hi}
		} else {
			in.KeyConditionExpression = aws.String("PK = :pk AND updatedAt > :later")
			in.ExpressionAttributeValues[":later"] = &types.AttributeValueMemberS{Value: r.later}
		}
		if after != nil && after.SK != "" {
			// The partition comes from the caller, never from the token.
			in.ExclusiveStartKey = map[string]types.AttributeValue{
				"PK":        &types.AttributeValueMemberS{Value: pk},
				"SK":        &types.AttributeValueMemberS{Value: after.SK},
				"updatedAt": &types.AttributeValueMemberS{Value: after.UpdatedAt},
			}
		}
		res, err := d.DB.Query(ctx, in)
		if err != nil {
			return nil, nil, err
		}
		for _, av := range res.Items {
			if sk, _ := av["SK"].(*types.AttributeValueMemberS); sk != nil && strings.HasPrefix(sk.Value, gonePrefix) {
				u, _ := av["updatedAt"].(*types.AttributeValueMemberS)
				if u == nil {
					return nil, nil, errors.New("GONE record without updatedAt")
				}
				out = append(out, Item{ID: strings.TrimPrefix(sk.Value, gonePrefix), UpdatedAt: u.Value, Gone: true})
				continue
			}
			it, err := itemFrom(av)
			if err != nil {
				return nil, nil, err
			}
			out = append(out, it)
		}
		if len(res.LastEvaluatedKey) > 0 {
			sk, _ := res.LastEvaluatedKey["SK"].(*types.AttributeValueMemberS)
			u, _ := res.LastEvaluatedKey["updatedAt"].(*types.AttributeValueMemberS)
			if sk == nil || u == nil {
				return nil, nil, errors.New("LSI1 page key without SK or updatedAt")
			}
			return out, &SincePos{UpdatedAt: u.Value, SK: sk.Value}, nil
		}
		if !inFirst {
			return out, nil, nil
		}
		// The same-second range is done: go on to the later range.
		inFirst, after = false, nil
		if len(out) >= limit {
			return out, &SincePos{UpdatedAt: r.later}, nil
		}
	}
}

func (d *Dynamo) GetItem(ctx context.Context, userID, itemID string) (Item, error) {
	res, err := d.DB.GetItem(ctx, &dynamodb.GetItemInput{
		TableName: &d.Table, Key: key(userPK(userID), itemPrefix+itemID), ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return Item{}, err
	}
	if res.Item == nil {
		return Item{}, ErrNotFound
	}
	return itemFrom(res.Item)
}

// itemRecord adds the TTL attribute: an item in Trash expires at purgeAt (one TTL attribute per table).
func itemRecord(userID string, it Item) (map[string]types.AttributeValue, error) {
	av, err := attributevalue.MarshalMap(it)
	if err != nil {
		return nil, err
	}
	if it.PurgeAt != "" {
		t, err := time.Parse(time.RFC3339, it.PurgeAt)
		if err != nil {
			return nil, err
		}
		av["ttl"], _ = attributevalue.Marshal(t.Unix())
	}
	return withKey(av, userPK(userID), itemPrefix+it.ID), nil
}

func (d *Dynamo) CreateItem(ctx context.Context, userID string, it Item) error {
	av, err := itemRecord(userID, it)
	if err != nil {
		return err
	}
	// The put and the fence check commit together (see fence.go).
	_, err = d.DB.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{TransactItems: []types.TransactWriteItem{
		d.fenceCheck(userID, time.Now()),
		{Put: &types.Put{TableName: &d.Table, Item: av, ConditionExpression: aws.String("attribute_not_exists(PK)")}},
	}})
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

// batchAttempts bounds the retries of a throttled or conflicting import batch; batchBackoff is
// the wait before retry n (1, 2, ...), growing because DynamoDB throttles a busy table.
var (
	batchAttempts = 5
	batchBackoff  = func(n int) time.Duration { return time.Duration(50<<n) * time.Millisecond }
)

// CreateItems writes up to 25 new items in one TransactWriteItems call (TPASS-210), each Put
// with attribute_not_exists(PK) like CreateItem, so an id that is already stored is never
// overwritten, even by a delayed replay racing an edit. The call is all or nothing: ids whose
// condition failed are reported in existing and the rest are written again; a throttled or
// conflicting call is retried. On an error nothing from this call is stored, so saved is empty.
func (d *Dynamo) CreateItems(ctx context.Context, userID string, items []Item) (saved []Item, existing []string, err error) {
	pending := items
	for attempt := 0; len(pending) > 0; attempt++ {
		if attempt == batchAttempts {
			return nil, existing, errors.New("batch write: not written after retries")
		}
		if attempt > 0 {
			time.Sleep(batchBackoff(attempt))
		}
		writes := make([]types.TransactWriteItem, len(pending), len(pending)+1)
		for i, it := range pending {
			av, err := itemRecord(userID, it)
			if err != nil {
				return nil, nil, err
			}
			writes[i] = types.TransactWriteItem{Put: &types.Put{
				TableName: &d.Table, Item: av, ConditionExpression: aws.String("attribute_not_exists(PK)"),
			}}
		}
		// The fence check goes last, so item i keeps cancellation reason i (see fence.go).
		writes = append(writes, d.fenceCheck(userID, time.Now()))
		_, err := d.DB.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{TransactItems: writes})
		if err == nil {
			return pending, existing, nil
		}
		var tce *types.TransactionCanceledException
		if !errors.As(err, &tce) {
			var throttled *types.ProvisionedThroughputExceededException
			if errors.As(err, &throttled) {
				continue
			}
			return nil, existing, err
		}
		if n := len(pending); n < len(tce.CancellationReasons) && aws.ToString(tce.CancellationReasons[n].Code) == "ConditionalCheckFailed" {
			return nil, existing, ErrClosed
		}
		// Drop the ids that are already stored; anything else (a conflict or throttling) is retried.
		var next []Item
		for i, it := range pending {
			if i < len(tce.CancellationReasons) && aws.ToString(tce.CancellationReasons[i].Code) == "ConditionalCheckFailed" {
				existing = append(existing, it.ID)
			} else {
				next = append(next, it)
			}
		}
		if len(next) < len(pending) {
			attempt = -1 // only stored ids failed: write the rest at once
		}
		pending = next
	}
	return nil, existing, nil
}

func (d *Dynamo) UpdateItem(ctx context.Context, userID string, it Item) (Item, error) {
	av, err := itemRecord(userID, it)
	if err != nil {
		return Item{}, err
	}
	expected, _ := attributevalue.Marshal(it.Version - 1)
	_, err = d.DB.PutItem(ctx, &dynamodb.PutItemInput{
		TableName:                 &d.Table,
		Item:                      av,
		ConditionExpression:       aws.String("version = :v"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":v": expected},
	})
	if isConditionFailed(err) {
		cur, getErr := d.GetItem(ctx, userID, it.ID)
		if getErr != nil {
			return Item{}, getErr
		}
		return cur, ErrConflict
	}
	if err != nil {
		return Item{}, err
	}
	return it, nil
}

func (d *Dynamo) DeleteItem(ctx context.Context, userID, itemID, at string) error {
	stamp, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		return err
	}
	// The fence check keeps a permanent-delete record from landing after an account deletion or
	// a start-over listed the keys (see fence.go); the entry is being deleted anyway, so that
	// reads as not found.
	_, err = d.DB.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
		TransactItems: []types.TransactWriteItem{
			d.fenceCheck(userID, time.Now()),
			{Delete: &types.Delete{
				TableName:           &d.Table,
				Key:                 key(userPK(userID), itemPrefix+itemID),
				ConditionExpression: aws.String("attribute_exists(deletedAt)"),
			}},
			{Put: &types.Put{
				TableName: &d.Table,
				Item: withKey(map[string]types.AttributeValue{
					"updatedAt": &types.AttributeValueMemberS{Value: at},
					"ttl":       &types.AttributeValueMemberN{Value: strconv.FormatInt(stamp.Add(GoneTTL).Unix(), 10)},
				}, userPK(userID), gonePrefix+itemID),
			}},
		},
	})
	if isConditionFailed(err) {
		return ErrNotFound
	}
	return err
}

func (d *Dynamo) CreateSession(ctx context.Context, userID string, s Session) error {
	av, err := attributevalue.MarshalMap(s)
	if err != nil {
		return err
	}
	// No new sign-in is recorded while the account is being deleted (see fence.go).
	return d.fencedWrite(ctx, d.signInFenceCheck(userID, time.Now()), &types.Put{
		TableName:           &d.Table,
		Item:                withKey(av, userPK(userID), sessionPrefix+s.ID),
		ConditionExpression: aws.String("attribute_not_exists(PK)"),
	})
}

func (d *Dynamo) GetSession(ctx context.Context, userID, sessionID string) (Session, error) {
	var s Session
	if err := d.get(ctx, userPK(userID), sessionPrefix+sessionID, &s); err != nil {
		return Session{}, err
	}
	s.ID = sessionID
	return s, nil
}

// ListSessions queries the user's partition for SK begins_with SESSION#, so it can only
// return the caller's own sessions.
func (d *Dynamo) ListSessions(ctx context.Context, userID string) ([]Session, error) {
	out := []Session{}
	in := &dynamodb.QueryInput{
		TableName:              &d.Table,
		KeyConditionExpression: aws.String("PK = :pk AND begins_with(SK, :sk)"),
		// Strongly consistent, so a session ended a moment ago never shows up again.
		ConsistentRead: aws.Bool(true),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":pk": &types.AttributeValueMemberS{Value: userPK(userID)},
			":sk": &types.AttributeValueMemberS{Value: sessionPrefix},
		},
	}
	for {
		res, err := d.DB.Query(ctx, in)
		if err != nil {
			return nil, err
		}
		for _, av := range res.Items {
			var s Session
			if err := attributevalue.UnmarshalMap(av, &s); err != nil {
				return nil, err
			}
			if sk, ok := av["SK"].(*types.AttributeValueMemberS); ok {
				s.ID = strings.TrimPrefix(sk.Value, sessionPrefix)
			}
			out = append(out, s)
		}
		if len(res.LastEvaluatedKey) == 0 {
			return out, nil
		}
		in.ExclusiveStartKey = res.LastEvaluatedKey
	}
}

func (d *Dynamo) TouchSession(ctx context.Context, userID, sessionID, at string) error {
	_, err := d.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 &d.Table,
		Key:                       key(userPK(userID), sessionPrefix+sessionID),
		UpdateExpression:          aws.String("SET lastActiveAt = :at"),
		ConditionExpression:       aws.String("attribute_exists(PK)"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":at": &types.AttributeValueMemberS{Value: at}},
	})
	if isConditionFailed(err) {
		return ErrNotFound
	}
	return err
}

func (d *Dynamo) DeleteSession(ctx context.Context, userID, sessionID string) error {
	_, err := d.DB.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName: &d.Table,
		Key:       key(userPK(userID), sessionPrefix+sessionID),
	})
	return err
}
