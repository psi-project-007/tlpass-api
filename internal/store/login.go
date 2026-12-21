package store

import (
	"context"
	"errors"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// ErrLocked means a sign-in lock is running, so the attempt was not counted (TLP-005).
var ErrLocked = errors.New("login locked")

// LoginLockout is the sign-in lockout state, kept in the lockout map of the account's
// PROFILE record next to the wrong-unlock count (TLP-005). Times are RFC 3339 in UTC,
// to the second, so they compare as strings.
type LoginLockout struct {
	// Attempts counts sign-in attempts since Window began without a successful sign-in.
	Attempts int    `dynamodbav:"loginAttempts,omitempty"`
	Window   string `dynamodbav:"loginWindow,omitempty"`
	// LockedUntil is when the current lock ends; sign-in is refused before then.
	LockedUntil string `dynamodbav:"lockedUntil,omitempty"`
	// CaptchaRequired asks for a passed human check before the next sign-in.
	CaptchaRequired bool `dynamodbav:"captchaRequired,omitempty"`
}

// LoginStore keeps the sign-in lockout for the Cognito authentication triggers (TLP-005).
// Every method works on a sign-up record too, before the vault is set up.
type LoginStore interface {
	// GetLoginLockout reads the state with a strongly consistent read; ErrNotFound when the
	// account has no record.
	GetLoginLockout(ctx context.Context, userID string) (LoginLockout, error)
	// CountLogin counts one attempt at now: one more inside a window that began after
	// windowFrom, or a new window at now with a count of 1. It returns the count after the
	// attempt. ErrLocked, with nothing counted, while a lock runs past now.
	CountLogin(ctx context.Context, userID, now, windowFrom string) (int, error)
	// StartLoginLock locks sign-in until until, asks for a human check and clears the
	// count, only while the count is above limit and no lock runs past now. started is
	// false when another attempt started the lock first, so only one attempt sends the email.
	StartLoginLock(ctx context.Context, userID, now, until string, limit int) (started bool, err error)
	// PassLoginCheck clears the human-check flag after a passed check, only while the lock
	// it was asked for is still the latest one: lockedUntil is the end of that lock as read
	// before the check. cleared is false when a newer lock has set the flag again since.
	PassLoginCheck(ctx context.Context, userID, lockedUntil string) (cleared bool, err error)
	// ResetLogins clears the count after a successful sign-in, and a lock with its
	// human-check flag (the sign-in that started the lock succeeded).
	ResetLogins(ctx context.Context, userID string) error
}

// ---- Memory ----

func (m *Memory) hasAccount(userID string) bool {
	_, signup := m.verify[userID]
	_, profile := m.profiles[userID]
	return signup || profile
}

func (m *Memory) GetLoginLockout(_ context.Context, userID string) (LoginLockout, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.hasAccount(userID) {
		return LoginLockout{}, ErrNotFound
	}
	return m.logins[userID], nil
}

func (m *Memory) CountLogin(_ context.Context, userID, now, windowFrom string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.hasAccount(userID) {
		return 0, ErrNotFound
	}
	l := m.logins[userID]
	if l.LockedUntil > now {
		return 0, ErrLocked
	}
	if l.Window != "" && l.Window > windowFrom {
		l.Attempts++
	} else {
		l.Attempts, l.Window = 1, now
	}
	m.logins[userID] = l
	return l.Attempts, nil
}

func (m *Memory) StartLoginLock(_ context.Context, userID, now, until string, limit int) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.logins[userID]
	if !m.hasAccount(userID) || l.Attempts <= limit || l.LockedUntil > now {
		return false, nil
	}
	m.logins[userID] = LoginLockout{LockedUntil: until, CaptchaRequired: true}
	return true, nil
}

func (m *Memory) PassLoginCheck(_ context.Context, userID, lockedUntil string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.logins[userID]
	if !ok || !l.CaptchaRequired || l.LockedUntil != lockedUntil {
		return false, nil
	}
	l.CaptchaRequired = false
	m.logins[userID] = l
	return true, nil
}

func (m *Memory) ResetLogins(_ context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.logins[userID]; ok {
		m.logins[userID] = LoginLockout{}
	}
	return nil
}

// SetLoginLockedUntil moves the end of a running lock, for tests and cmd/local (the
// stand-in for backdating lockout.lockedUntil on the dev table).
func (m *Memory) SetLoginLockedUntil(userID, until string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.logins[userID]
	l.LockedUntil = until
	m.logins[userID] = l
}

// ---- DynamoDB ----

// notLocked holds while no lock runs past :now.
const notLocked = "(attribute_not_exists(lockout.lockedUntil) OR lockout.lockedUntil <= :now)"

func (d *Dynamo) GetLoginLockout(ctx context.Context, userID string) (LoginLockout, error) {
	res, err := d.DB.GetItem(ctx, &dynamodb.GetItemInput{
		TableName: &d.Table, Key: key(userPK(userID), profileSK), ConsistentRead: aws.Bool(true),
		ProjectionExpression: aws.String("PK, lockout"),
	})
	if err != nil {
		return LoginLockout{}, err
	}
	if res.Item == nil {
		return LoginLockout{}, ErrNotFound
	}
	var r struct {
		Lockout LoginLockout `dynamodbav:"lockout"`
	}
	err = attributevalue.UnmarshalMap(res.Item, &r)
	return r.Lockout, err
}

// ensureLockoutMap adds an empty lockout map to a record from before TLP-005 or TLP-018:
// DynamoDB refuses a nested path under a missing map.
func (d *Dynamo) ensureLockoutMap(ctx context.Context, userID string) error {
	_, err := d.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:           &d.Table,
		Key:                 key(userPK(userID), profileSK),
		UpdateExpression:    aws.String("SET lockout = :empty"),
		ConditionExpression: aws.String("attribute_exists(PK) AND attribute_not_exists(lockout)"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":empty": &types.AttributeValueMemberM{Value: map[string]types.AttributeValue{}},
		},
	})
	if isConditionFailed(err) {
		return nil
	}
	return err
}

func (d *Dynamo) CountLogin(ctx context.Context, userID, now, windowFrom string) (int, error) {
	str := func(v string) types.AttributeValue { return &types.AttributeValueMemberS{Value: v} }
	one := &types.AttributeValueMemberN{Value: "1"}
	tries := []*dynamodb.UpdateItemInput{
		{ // inside a running window
			UpdateExpression: aws.String("SET lockout.loginAttempts = lockout.loginAttempts + :one"),
			ConditionExpression: aws.String("attribute_exists(lockout.loginAttempts) AND lockout.loginWindow > :from AND " +
				notLocked),
			ExpressionAttributeValues: map[string]types.AttributeValue{":one": one, ":from": str(windowFrom), ":now": str(now)},
		},
		{ // no window yet, or it has passed: a new one begins with this attempt
			UpdateExpression: aws.String("SET lockout.loginAttempts = :one, lockout.loginWindow = :now"),
			ConditionExpression: aws.String("attribute_exists(PK) AND (attribute_not_exists(lockout.loginWindow) OR " +
				"lockout.loginWindow <= :from) AND " + notLocked),
			ExpressionAttributeValues: map[string]types.AttributeValue{":one": one, ":from": str(windowFrom), ":now": str(now)},
		},
	}
	// Two attempts racing over a new window: the loser of the second form finds the
	// window running on its next turn.
	for turn := 0; turn < 3; turn++ {
		for _, in := range tries {
			in.TableName, in.Key = &d.Table, key(userPK(userID), profileSK)
			in.ReturnValues = types.ReturnValueUpdatedNew
			res, err := d.DB.UpdateItem(ctx, in)
			if isValidation(err) {
				if err := d.ensureLockoutMap(ctx, userID); err != nil {
					return 0, err
				}
				res, err = d.DB.UpdateItem(ctx, in)
			}
			if isConditionFailed(err) {
				continue
			}
			if err != nil {
				return 0, err
			}
			var out struct {
				Lockout LoginLockout `dynamodbav:"lockout"`
			}
			if err := attributevalue.UnmarshalMap(res.Attributes, &out); err != nil {
				return 0, err
			}
			return out.Lockout.Attempts, nil
		}
		l, err := d.GetLoginLockout(ctx, userID)
		if err != nil {
			return 0, err
		}
		if l.LockedUntil > now {
			return 0, ErrLocked
		}
	}
	return 0, errors.New("login count: too many concurrent attempts")
}

func (d *Dynamo) StartLoginLock(ctx context.Context, userID, now, until string, limit int) (bool, error) {
	vals, err := attributevalue.MarshalMap(map[string]any{
		":until": until, ":now": now, ":yes": true, ":zero": 0, ":limit": limit,
	})
	if err != nil {
		return false, err
	}
	_, err = d.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName: &d.Table,
		Key:       key(userPK(userID), profileSK),
		UpdateExpression: aws.String("SET lockout.lockedUntil = :until, lockout.captchaRequired = :yes, " +
			"lockout.loginAttempts = :zero REMOVE lockout.loginWindow"),
		ConditionExpression:       aws.String("lockout.loginAttempts > :limit AND " + notLocked),
		ExpressionAttributeValues: vals,
	})
	if isConditionFailed(err) {
		return false, nil
	}
	return err == nil, err
}

// removeLockout removes nested lockout attributes; a record without the map is left as it is.
func (d *Dynamo) removeLockout(ctx context.Context, userID, expr string) error {
	_, err := d.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:           &d.Table,
		Key:                 key(userPK(userID), profileSK),
		UpdateExpression:    aws.String(expr),
		ConditionExpression: aws.String("attribute_exists(lockout)"),
	})
	if isConditionFailed(err) {
		return nil
	}
	return err
}

func (d *Dynamo) PassLoginCheck(ctx context.Context, userID, lockedUntil string) (bool, error) {
	_, err := d.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:           &d.Table,
		Key:                 key(userPK(userID), profileSK),
		UpdateExpression:    aws.String("REMOVE lockout.captchaRequired"),
		ConditionExpression: aws.String("lockout.captchaRequired = :yes AND lockout.lockedUntil = :seen"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":yes":  &types.AttributeValueMemberBOOL{Value: true},
			":seen": &types.AttributeValueMemberS{Value: lockedUntil},
		},
	})
	if isConditionFailed(err) {
		return false, nil
	}
	return err == nil, err
}

func (d *Dynamo) ResetLogins(ctx context.Context, userID string) error {
	return d.removeLockout(ctx, userID,
		"REMOVE lockout.loginAttempts, lockout.loginWindow, lockout.lockedUntil, lockout.captchaRequired")
}
