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
	// Failures holds the times of the wrong passwords inside the sliding window, oldest
	// first, since the last successful sign-in or lock; Attempts is their number.
	Failures []string `dynamodbav:"loginFailures,omitempty"`
	Attempts int      `dynamodbav:"loginAttempts,omitempty"`
	// Seq changes on every write of the count, so concurrent counts take turns.
	Seq int `dynamodbav:"loginSeq,omitempty"`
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
	// CountLogin counts one failure at now in a sliding window: failures at or before
	// windowFrom are dropped, so the result is the number of failures after windowFrom,
	// this one included. ErrLocked, with nothing counted, while a lock runs past now.
	CountLogin(ctx context.Context, userID, now, windowFrom string) (int, error)
	// StartLoginLock locks sign-in until until, asks for a human check and clears the
	// count, only while the count is above limit and no lock runs past now. started is
	// false when another attempt started the lock first, so only one attempt sends the email.
	StartLoginLock(ctx context.Context, userID, now, until string, limit int) (started bool, err error)
	// PassLoginCheck clears the human-check flag after a passed check, only while the lock
	// it was asked for is still the latest one: lockedUntil is the end of that lock as read
	// before the check. cleared is false when a newer lock has set the flag again since.
	PassLoginCheck(ctx context.Context, userID, lockedUntil string) (cleared bool, err error)
	// ResetLogins clears the count after a successful sign-in. The human-check flag stays.
	ResetLogins(ctx context.Context, userID string) error
}

// recentFailures keeps the failure times after windowFrom (RFC 3339, so they compare as
// strings), in a new slice.
func recentFailures(times []string, windowFrom string) []string {
	out := make([]string, 0, len(times)+1)
	for _, t := range times {
		if t > windowFrom {
			out = append(out, t)
		}
	}
	return out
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
	l.Failures = append(recentFailures(l.Failures, windowFrom), now)
	l.Attempts = len(l.Failures)
	l.Seq++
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
	m.logins[userID] = LoginLockout{LockedUntil: until, CaptchaRequired: true, Seq: l.Seq + 1}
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
	if l, ok := m.logins[userID]; ok {
		l.Attempts, l.Failures = 0, nil
		l.Seq++
		m.logins[userID] = l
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
	// Read, drop the failures that left the window, add this one and write back only if no
	// other write of the count came between (loginSeq). A lost race reads again.
	for turn := 0; turn < 5; turn++ {
		l, err := d.GetLoginLockout(ctx, userID)
		if err != nil {
			return 0, err
		}
		if l.LockedUntil > now {
			return 0, ErrLocked
		}
		failures := append(recentFailures(l.Failures, windowFrom), now)
		vals, err := attributevalue.MarshalMap(map[string]any{
			":failures": failures, ":n": len(failures), ":seq": l.Seq, ":next": l.Seq + 1, ":now": now,
		})
		if err != nil {
			return 0, err
		}
		seq := "lockout.loginSeq = :seq"
		if l.Seq == 0 {
			seq = "(attribute_not_exists(lockout.loginSeq) OR lockout.loginSeq = :seq)"
		}
		in := &dynamodb.UpdateItemInput{
			TableName: &d.Table,
			Key:       key(userPK(userID), profileSK),
			UpdateExpression: aws.String("SET lockout.loginFailures = :failures, lockout.loginAttempts = :n, " +
				"lockout.loginSeq = :next"),
			ConditionExpression:       aws.String("attribute_exists(PK) AND " + seq + " AND " + notLocked),
			ExpressionAttributeValues: vals,
		}
		_, err = d.DB.UpdateItem(ctx, in)
		if isValidation(err) {
			if err := d.ensureLockoutMap(ctx, userID); err != nil {
				return 0, err
			}
			_, err = d.DB.UpdateItem(ctx, in)
		}
		if isConditionFailed(err) {
			continue
		}
		if err != nil {
			return 0, err
		}
		return len(failures), nil
	}
	return 0, errors.New("login count: too many concurrent attempts")
}

func (d *Dynamo) StartLoginLock(ctx context.Context, userID, now, until string, limit int) (bool, error) {
	vals, err := attributevalue.MarshalMap(map[string]any{
		":until": until, ":now": now, ":yes": true, ":zero": 0, ":one": 1, ":limit": limit,
	})
	if err != nil {
		return false, err
	}
	_, err = d.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName: &d.Table,
		Key:       key(userPK(userID), profileSK),
		UpdateExpression: aws.String("SET lockout.lockedUntil = :until, lockout.captchaRequired = :yes, " +
			"lockout.loginAttempts = :zero, lockout.loginSeq = if_not_exists(lockout.loginSeq, :zero) + :one " +
			"REMOVE lockout.loginFailures"),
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
	_, err := d.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName: &d.Table,
		Key:       key(userPK(userID), profileSK),
		UpdateExpression: aws.String("SET lockout.loginSeq = if_not_exists(lockout.loginSeq, :zero) + :one " +
			"REMOVE lockout.loginAttempts, lockout.loginFailures"),
		ConditionExpression: aws.String("attribute_exists(lockout)"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":zero": &types.AttributeValueMemberN{Value: "0"},
			":one":  &types.AttributeValueMemberN{Value: "1"},
		},
	})
	if isConditionFailed(err) {
		return nil
	}
	return err
}
