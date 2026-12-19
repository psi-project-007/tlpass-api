package store

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// Verification is the email code state on a sign-up record (TLP-002). Only the code's
// SHA-256 hash is stored, never the code.
type Verification struct {
	CodeHash  string `dynamodbav:"verifyCodeHash,omitempty"`
	ExpiresAt string `dynamodbav:"verifyExpiresAt,omitempty"`
	Attempts  int    `dynamodbav:"verifyAttempts"`
	SentAt    string `dynamodbav:"verifySentAt,omitempty"`
	// SentDay and SentCount count the codes sent on one UTC day, for the resend limit.
	SentDay   string `dynamodbav:"verifySentDay,omitempty"`
	SentCount int    `dynamodbav:"verifySentCount"`
}

// Unverified is a sign-up still waiting for its email to be verified (GSI1PK = UNVERIFIED).
type Unverified struct {
	UserID    string
	EmailHash string
	CreatedAt string
}

// ErrVerified means the email is already verified, so there is no code to change.
var ErrVerified = errors.New("email already verified")

// VerifyStore is what email verification needs (TLP-002, TPASS-24). Dynamo and Memory implement it.
type VerifyStore interface {
	// FindUser returns the user id the sign-up stored for an email hash; ErrNotFound otherwise.
	FindUser(ctx context.Context, emailHash string) (string, error)
	// GetVerification returns the code state and, once verified, emailVerifiedAt.
	GetVerification(ctx context.Context, userID string) (Verification, string, error)
	// SetVerification replaces the code state prev with next. It fails with ErrConflict when
	// the stored code is no longer prev's (another resend got there first), so only one
	// caller reserves each resend; ErrVerified once the email is verified, ErrNotFound
	// without a sign-up record.
	SetVerification(ctx context.Context, userID string, prev, next Verification) error
	// FailAttempt adds one wrong try to the code whose hash is codeHash. It changes nothing
	// when that code has been replaced or the email verified meanwhile (ErrConflict).
	FailAttempt(ctx context.Context, userID, codeHash string) error
	// VerifyEmail sets emailVerifiedAt, drops the code and takes the record out of the
	// UNVERIFIED index, but only while the stored code is still codeHash with fewer than
	// maxAttempts wrong tries: a resend revokes a check of the old code still in flight.
	// ErrVerified if it was already verified; ErrConflict when the code was replaced or used
	// up, or once the cleanup has claimed the account.
	VerifyEmail(ctx context.Context, userID, codeHash string, maxAttempts int, at string) error
	// ClaimCleanup marks a still unverified account as being deleted, so verification can no
	// longer succeed for it; ErrVerified if it was verified first. Repeating a claim is fine.
	ClaimCleanup(ctx context.Context, userID, at string) error
	// ListUnverified returns sign-ups created before `before` that are still unverified.
	ListUnverified(ctx context.Context, before string) ([]Unverified, error)
	// DeleteAccount removes every record of a user and the prelogin record of the email.
	DeleteAccount(ctx context.Context, userID, emailHash string) error
	// PutTestCode stores a code sent to a reserved .test address as a TESTMAIL#<address>
	// item (SK = send time, ttl = a day later) instead of sending it (TPASS-125 AC3).
	// GetTestCode returns the newest one still within its day: TTL deletion can lag. The
	// address is normalized (trimmed, lower case).
	PutTestCode(ctx context.Context, address, code string, at time.Time) error
	GetTestCode(ctx context.Context, address string, now time.Time) (string, error)
	// PutTestNote keeps the subject of a notification email (not a code) sent to a reserved
	// .test address, as a TESTNOTE#<address> item for a day (TLP-018 AC4). GetTestNotes
	// returns the subjects still within their day, oldest first.
	PutTestNote(ctx context.Context, address, subject string, at time.Time) error
	GetTestNotes(ctx context.Context, address string, now time.Time) ([]string, error)
}

// ---- Memory ----

type memVerify struct {
	v          Verification
	verifiedAt string
	cleanupAt  string
	createdAt  string
	emailHash  string
}

func (m *Memory) FindUser(_ context.Context, emailHash string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, r := range m.verify {
		if r.emailHash == emailHash {
			return id, nil
		}
	}
	return "", ErrNotFound
}

func (m *Memory) GetVerification(_ context.Context, userID string) (Verification, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.verify[userID]
	if !ok {
		return Verification{}, "", ErrNotFound
	}
	return r.v, r.verifiedAt, nil
}

func (m *Memory) SetVerification(_ context.Context, userID string, prev, next Verification) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.verify[userID]
	if !ok {
		return ErrNotFound
	}
	if r.verifiedAt != "" {
		return ErrVerified
	}
	if r.v.CodeHash != prev.CodeHash || r.v.SentAt != prev.SentAt {
		return ErrConflict
	}
	r.v = next
	m.verify[userID] = r
	return nil
}

func (m *Memory) FailAttempt(_ context.Context, userID, codeHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.verify[userID]
	if !ok || r.verifiedAt != "" || r.v.CodeHash != codeHash {
		return ErrConflict
	}
	r.v.Attempts++
	m.verify[userID] = r
	return nil
}

func (m *Memory) ClaimCleanup(_ context.Context, userID, at string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.verify[userID]
	if !ok {
		return ErrNotFound
	}
	if r.verifiedAt != "" {
		return ErrVerified
	}
	if r.cleanupAt == "" {
		r.cleanupAt = at
	}
	m.verify[userID] = r
	return nil
}

func (m *Memory) VerifyEmail(_ context.Context, userID, codeHash string, maxAttempts int, at string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.verify[userID]
	if !ok {
		return ErrNotFound
	}
	if r.verifiedAt != "" {
		return ErrVerified
	}
	if r.cleanupAt != "" || r.v.CodeHash != codeHash || r.v.Attempts >= maxAttempts {
		return ErrConflict
	}
	r.verifiedAt, r.v = at, Verification{}
	m.verify[userID] = r
	if p, ok := m.profiles[userID]; ok {
		p.EmailVerifiedAt = at
		m.profiles[userID] = p
	}
	return nil
}

func (m *Memory) ListUnverified(_ context.Context, before string) ([]Unverified, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Unverified{}
	for id, r := range m.verify {
		if r.verifiedAt == "" && r.createdAt < before {
			out = append(out, Unverified{UserID: id, EmailHash: r.emailHash, CreatedAt: r.createdAt})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out, nil
}

func (m *Memory) DeleteAccount(_ context.Context, userID, emailHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.verify, userID)
	delete(m.signups, userID)
	delete(m.profiles, userID)
	delete(m.items, userID)
	delete(m.logins, userID)
	delete(m.gone, userID)
	// The email's records go only while no other account owns the email: a replacement
	// sign-up keeps its own.
	owned := true
	for _, r := range m.verify {
		if r.emailHash == emailHash {
			owned = false
		}
	}
	if owned {
		delete(m.prelogins, emailHash)
	}
	for k := range m.sessions {
		if strings.HasPrefix(k, userID+"/") {
			delete(m.sessions, k)
		}
	}
	return nil
}

// TestMailTTL is how long a TESTMAIL item lives (TPASS-125 step 3).
const TestMailTTL = 24 * time.Hour

func normalizeAddress(a string) string { return strings.ToLower(strings.TrimSpace(a)) }

func (m *Memory) PutTestCode(_ context.Context, address, code string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.testCodes[normalizeAddress(address)] = testCode{code: code, expires: at.Add(TestMailTTL)}
	return nil
}

func (m *Memory) GetTestCode(_ context.Context, address string, now time.Time) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.testCodes[normalizeAddress(address)]
	if !ok || !now.Before(c.expires) {
		return "", ErrNotFound
	}
	return c.code, nil
}

func (m *Memory) PutTestNote(_ context.Context, address, subject string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := normalizeAddress(address)
	m.testNotes[k] = append(m.testNotes[k], testNote{subject: subject, expires: at.Add(TestMailTTL)})
	return nil
}

func (m *Memory) GetTestNotes(_ context.Context, address string, now time.Time) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []string{}
	for _, n := range m.testNotes[normalizeAddress(address)] {
		if now.Before(n.expires) {
			out = append(out, n.subject)
		}
	}
	return out, nil
}

type testNote struct {
	subject string
	expires time.Time
}

type testCode struct {
	code    string
	expires time.Time
}

// ---- Dynamo ----

const (
	gsi1 = "GSI1"
)

type signupRecord struct {
	Verification
	EmailHash       string `dynamodbav:"emailHash"`
	CreatedAt       string `dynamodbav:"createdAt"`
	EmailVerifiedAt string `dynamodbav:"emailVerifiedAt,omitempty"`
	CleanupAt       string `dynamodbav:"cleanupAt,omitempty"`
}

func (d *Dynamo) FindUser(ctx context.Context, emailHash string) (string, error) {
	var r struct {
		UserID string `dynamodbav:"userId"`
	}
	if err := d.get(ctx, emailPK(emailHash), preloginSK, &r); err != nil {
		return "", err
	}
	if r.UserID == "" {
		return "", ErrNotFound
	}
	return r.UserID, nil
}

func (d *Dynamo) GetVerification(ctx context.Context, userID string) (Verification, string, error) {
	var r signupRecord
	if err := d.get(ctx, userPK(userID), profileSK, &r); err != nil {
		return Verification{}, "", err
	}
	return r.Verification, r.EmailVerifiedAt, nil
}

func (d *Dynamo) SetVerification(ctx context.Context, userID string, prev, v Verification) error {
	m := map[string]any{
		":h": v.CodeHash, ":e": v.ExpiresAt, ":a": v.Attempts, ":s": v.SentAt, ":d": v.SentDay, ":c": v.SentCount,
	}
	// The write goes through only while the stored code is still prev's.
	cond := "attribute_exists(PK) AND attribute_not_exists(emailVerifiedAt)"
	for _, c := range []struct{ attr, name, val string }{
		{"verifyCodeHash", ":ph", prev.CodeHash}, {"verifySentAt", ":ps", prev.SentAt},
	} {
		if c.val == "" {
			cond += " AND attribute_not_exists(" + c.attr + ")"
		} else {
			cond += " AND " + c.attr + " = " + c.name
			m[c.name] = c.val
		}
	}
	vals, err := attributevalue.MarshalMap(m)
	if err != nil {
		return err
	}
	_, err = d.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName: &d.Table,
		Key:       key(userPK(userID), profileSK),
		UpdateExpression: aws.String("SET verifyCodeHash = :h, verifyExpiresAt = :e, verifyAttempts = :a, " +
			"verifySentAt = :s, verifySentDay = :d, verifySentCount = :c"),
		ConditionExpression:       aws.String(cond),
		ExpressionAttributeValues: vals,
	})
	if isConditionFailed(err) {
		return d.whyNot(ctx, userID)
	}
	return err
}

// whyNot tells a failed conditional update on the sign-up record apart: no record, or verified.
func (d *Dynamo) whyNot(ctx context.Context, userID string) error {
	_, at, err := d.GetVerification(ctx, userID)
	if err != nil {
		return err
	}
	if at != "" {
		return ErrVerified
	}
	return ErrConflict
}

// FailAttempt adds one to verifyAttempts only while the stored code is still the one that
// was checked, so a concurrent resend is never undone.
func (d *Dynamo) FailAttempt(ctx context.Context, userID, codeHash string) error {
	_, err := d.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:           &d.Table,
		Key:                 key(userPK(userID), profileSK),
		UpdateExpression:    aws.String("ADD verifyAttempts :one"),
		ConditionExpression: aws.String("verifyCodeHash = :h AND attribute_not_exists(emailVerifiedAt)"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":one": &types.AttributeValueMemberN{Value: "1"},
			":h":   &types.AttributeValueMemberS{Value: codeHash},
		},
	})
	if isConditionFailed(err) {
		return ErrConflict
	}
	return err
}

func (d *Dynamo) ClaimCleanup(ctx context.Context, userID, at string) error {
	_, err := d.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 &d.Table,
		Key:                       key(userPK(userID), profileSK),
		UpdateExpression:          aws.String("SET cleanupAt = if_not_exists(cleanupAt, :at)"),
		ConditionExpression:       aws.String("attribute_exists(PK) AND attribute_not_exists(emailVerifiedAt)"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":at": &types.AttributeValueMemberS{Value: at}},
	})
	if isConditionFailed(err) {
		_, verifiedAt, gerr := d.GetVerification(ctx, userID)
		if gerr != nil {
			return gerr
		}
		if verifiedAt != "" {
			return ErrVerified
		}
		return ErrNotFound
	}
	return err
}

func (d *Dynamo) VerifyEmail(ctx context.Context, userID, codeHash string, maxAttempts int, at string) error {
	_, err := d.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName: &d.Table,
		Key:       key(userPK(userID), profileSK),
		UpdateExpression: aws.String("SET emailVerifiedAt = :at REMOVE GSI1PK, GSI1SK, verifyCodeHash, " +
			"verifyExpiresAt, verifyAttempts, verifySentAt, verifySentDay, verifySentCount"),
		ConditionExpression: aws.String("attribute_exists(PK) AND attribute_not_exists(emailVerifiedAt) AND " +
			"attribute_not_exists(cleanupAt) AND verifyCodeHash = :h AND " +
			"(attribute_not_exists(verifyAttempts) OR verifyAttempts < :max)"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":at":  &types.AttributeValueMemberS{Value: at},
			":h":   &types.AttributeValueMemberS{Value: codeHash},
			":max": &types.AttributeValueMemberN{Value: strconv.Itoa(maxAttempts)},
		},
	})
	if isConditionFailed(err) {
		return d.whyNot(ctx, userID)
	}
	return err
}

func (d *Dynamo) ListUnverified(ctx context.Context, before string) ([]Unverified, error) {
	out := []Unverified{}
	in := &dynamodb.QueryInput{
		TableName:              &d.Table,
		IndexName:              aws.String(gsi1),
		KeyConditionExpression: aws.String("GSI1PK = :pk AND GSI1SK < :before"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":pk":     &types.AttributeValueMemberS{Value: unverified},
			":before": &types.AttributeValueMemberS{Value: before},
		},
	}
	for {
		res, err := d.DB.Query(ctx, in)
		if err != nil {
			return nil, err
		}
		for _, av := range res.Items {
			var r struct {
				PK        string `dynamodbav:"PK"`
				EmailHash string `dynamodbav:"emailHash"`
				CreatedAt string `dynamodbav:"createdAt"`
			}
			if err := attributevalue.UnmarshalMap(av, &r); err != nil {
				return nil, err
			}
			out = append(out, Unverified{UserID: strings.TrimPrefix(r.PK, "USER#"), EmailHash: r.EmailHash, CreatedAt: r.CreatedAt})
		}
		if len(res.LastEvaluatedKey) == 0 {
			return out, nil
		}
		in.ExclusiveStartKey = res.LastEvaluatedKey
	}
}

// DeleteAccount deletes every record under the user's partition, then the prelogin and
// test inbox records of the email. An unverified account holds only its profile and sessions.
func (d *Dynamo) DeleteAccount(ctx context.Context, userID, emailHash string) error {
	in := &dynamodb.QueryInput{
		TableName:              &d.Table,
		KeyConditionExpression: aws.String("PK = :pk"),
		ProjectionExpression:   aws.String("PK, SK"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":pk": &types.AttributeValueMemberS{Value: userPK(userID)},
		},
	}
	keys := []map[string]types.AttributeValue{}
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
	if emailHash != "" {
		if err := d.deleteEmailRecords(ctx, userID, emailHash); err != nil {
			return err
		}
	}
	// The profile goes last: it holds the UNVERIFIED index entry, so a run that fails part
	// way finds the account again the next day and finishes the job.
	sort.SliceStable(keys, func(i, j int) bool { return !isProfileKey(keys[i]) && isProfileKey(keys[j]) })
	for _, k := range keys {
		if _, err := d.DB.DeleteItem(ctx, &dynamodb.DeleteItemInput{TableName: &d.Table, Key: k}); err != nil {
			return err
		}
	}
	return nil
}

// deleteEmailRecords removes an email's prelogin record, but only while it still points at
// userID (or is already gone, after a partial run). If the email has signed up again
// meanwhile, the record belongs to the new account and stays. TESTMAIL items are left to
// their one-day ttl, long gone by the time an account is 15 days stale.
func (d *Dynamo) deleteEmailRecords(ctx context.Context, userID, emailHash string) error {
	_, err := d.DB.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName:                 &d.Table,
		Key:                       key(emailPK(emailHash), preloginSK),
		ConditionExpression:       aws.String("attribute_not_exists(PK) OR userId = :u"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":u": &types.AttributeValueMemberS{Value: userID}},
	})
	if isConditionFailed(err) {
		return nil
	}
	return err
}

func isProfileKey(k map[string]types.AttributeValue) bool {
	sk, ok := k["SK"].(*types.AttributeValueMemberS)
	return ok && sk.Value == profileSK
}

func testMailPK(address string) string { return "TESTMAIL#" + normalizeAddress(address) }

func testNotePK(address string) string { return "TESTNOTE#" + normalizeAddress(address) }

func (d *Dynamo) PutTestNote(ctx context.Context, address, subject string, at time.Time) error {
	_, err := d.DB.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: &d.Table,
		Item: withKey(map[string]types.AttributeValue{
			"subject": &types.AttributeValueMemberS{Value: subject},
			"ttl":     &types.AttributeValueMemberN{Value: strconv.FormatInt(at.Add(TestMailTTL).Unix(), 10)},
		}, testNotePK(address), at.UTC().Format(time.RFC3339Nano)),
	})
	return err
}

// testNotePage limits each GetTestNotes page; tests set it to make several pages.
var testNotePage int32

// GetTestNotes reads only the unexpired range of the address's notes (sort keys from
// now - TestMailTTL, a second early so a fraction cannot fall outside) and follows every page,
// so a busy test address still returns its newest notices.
func (d *Dynamo) GetTestNotes(ctx context.Context, address string, now time.Time) ([]string, error) {
	since := now.UTC().Add(-TestMailTTL - time.Second).Format(time.RFC3339)
	in := &dynamodb.QueryInput{
		TableName:              &d.Table,
		KeyConditionExpression: aws.String("PK = :pk AND SK >= :since"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":pk":    &types.AttributeValueMemberS{Value: testNotePK(address)},
			":since": &types.AttributeValueMemberS{Value: since},
		},
		ConsistentRead: aws.Bool(true),
	}
	if testNotePage > 0 {
		in.Limit = aws.Int32(testNotePage)
	}
	out := []string{}
	for {
		res, err := d.DB.Query(ctx, in)
		if err != nil {
			return nil, err
		}
		for _, av := range res.Items {
			var r struct {
				Subject string `dynamodbav:"subject"`
				TTL     int64  `dynamodbav:"ttl"`
			}
			if err := attributevalue.UnmarshalMap(av, &r); err != nil {
				return nil, err
			}
			if r.TTL > now.Unix() {
				out = append(out, r.Subject)
			}
		}
		if len(res.LastEvaluatedKey) == 0 {
			return out, nil
		}
		in.ExclusiveStartKey = res.LastEvaluatedKey
	}
}

func (d *Dynamo) PutTestCode(ctx context.Context, address, code string, at time.Time) error {
	_, err := d.DB.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: &d.Table,
		Item: withKey(map[string]types.AttributeValue{
			"code": &types.AttributeValueMemberS{Value: code},
			"ttl":  &types.AttributeValueMemberN{Value: strconv.FormatInt(at.Add(TestMailTTL).Unix(), 10)},
		}, testMailPK(address), at.UTC().Format(time.RFC3339Nano)),
	})
	return err
}

func (d *Dynamo) GetTestCode(ctx context.Context, address string, now time.Time) (string, error) {
	res, err := d.DB.Query(ctx, &dynamodb.QueryInput{
		TableName:                 &d.Table,
		KeyConditionExpression:    aws.String("PK = :pk"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":pk": &types.AttributeValueMemberS{Value: testMailPK(address)}},
		ScanIndexForward:          aws.Bool(false), // newest first
		Limit:                     aws.Int32(1),
		ConsistentRead:            aws.Bool(true),
	})
	if err != nil {
		return "", err
	}
	if len(res.Items) == 0 {
		return "", ErrNotFound
	}
	var r struct {
		Code string `dynamodbav:"code"`
		TTL  int64  `dynamodbav:"ttl"`
	}
	if err := attributevalue.UnmarshalMap(res.Items[0], &r); err != nil {
		return "", err
	}
	if r.TTL <= now.Unix() {
		return "", ErrNotFound
	}
	return r.Code, nil
}
