package store

import (
	"context"
	"time"

	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// SigninRecord is what the sign-in proxy keeps for one sign-in on its way through Cognito
// (TLP-005, DEC-037): the account it is for, so the pre-authentication trigger can tell a
// sign-in that came through the proxy, and the proxy can count a wrong password against the
// right account and email the lock notice. Each record is taken once.
type SigninRecord struct {
	EmailHash string `dynamodbav:"emailHash"`
	Email     string `dynamodbav:"email,omitempty"`
	User      string `dynamodbav:"user,omitempty"`
}

// SigninStore keeps the sign-in proxy's short-lived records.
type SigninStore interface {
	// PutSignin stores r under id until until.
	PutSignin(ctx context.Context, id string, r SigninRecord, until time.Time) error
	// TakeSignin deletes the record under id and returns it; ErrNotFound when there is none
	// or it has expired at now.
	TakeSignin(ctx context.Context, id string, now time.Time) (SigninRecord, error)
	// GetSignin returns the record under id and keeps it; ErrNotFound as for TakeSignin.
	GetSignin(ctx context.Context, id string, now time.Time) (SigninRecord, error)
}

const signinSK = "SIGNIN"

func signinPK(id string) string { return "SIGNIN#" + id }

type signinEntry struct {
	r     SigninRecord
	until time.Time
}

// ---- Memory ----

func (m *Memory) PutSignin(_ context.Context, id string, r SigninRecord, until time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.signins[id] = signinEntry{r, until}
	return nil
}

func (m *Memory) TakeSignin(_ context.Context, id string, now time.Time) (SigninRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.signins[id]
	delete(m.signins, id)
	if !ok || !now.Before(e.until) {
		return SigninRecord{}, ErrNotFound
	}
	return e.r, nil
}

func (m *Memory) GetSignin(_ context.Context, id string, now time.Time) (SigninRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.signins[id]
	if !ok || !now.Before(e.until) {
		return SigninRecord{}, ErrNotFound
	}
	return e.r, nil
}

// ---- DynamoDB ----

type signinItem struct {
	SigninRecord
	Until string `dynamodbav:"until"`
	TTL   int64  `dynamodbav:"ttl"`
}

func (d *Dynamo) PutSignin(ctx context.Context, id string, r SigninRecord, until time.Time) error {
	av, err := attributevalue.MarshalMap(signinItem{r, until.UTC().Format(time.RFC3339), until.Add(time.Hour).Unix()})
	if err != nil {
		return err
	}
	_, err = d.DB.PutItem(ctx, &dynamodb.PutItemInput{TableName: &d.Table, Item: withKey(av, signinPK(id), signinSK)})
	return err
}

func (d *Dynamo) TakeSignin(ctx context.Context, id string, now time.Time) (SigninRecord, error) {
	res, err := d.DB.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName: &d.Table, Key: key(signinPK(id), signinSK), ReturnValues: types.ReturnValueAllOld,
	})
	if err != nil {
		return SigninRecord{}, err
	}
	if len(res.Attributes) == 0 {
		return SigninRecord{}, ErrNotFound
	}
	var it signinItem
	if err := attributevalue.UnmarshalMap(res.Attributes, &it); err != nil {
		return SigninRecord{}, err
	}
	if it.Until <= now.UTC().Format(time.RFC3339) {
		return SigninRecord{}, ErrNotFound
	}
	return it.SigninRecord, nil
}

func (d *Dynamo) GetSignin(ctx context.Context, id string, now time.Time) (SigninRecord, error) {
	res, err := d.DB.GetItem(ctx, &dynamodb.GetItemInput{TableName: &d.Table, Key: key(signinPK(id), signinSK)})
	if err != nil {
		return SigninRecord{}, err
	}
	if res.Item == nil {
		return SigninRecord{}, ErrNotFound
	}
	var it signinItem
	if err := attributevalue.UnmarshalMap(res.Item, &it); err != nil {
		return SigninRecord{}, err
	}
	if it.Until <= now.UTC().Format(time.RFC3339) {
		return SigninRecord{}, ErrNotFound
	}
	return it.SigninRecord, nil
}
