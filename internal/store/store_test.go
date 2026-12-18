package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// stores returns the in-memory store and, when TLPASS_DYNAMO_ENDPOINT points at a
// local DynamoDB (for example moto_server or DynamoDB Local), the Dynamo store on a fresh table.
func stores(t *testing.T) map[string]Store {
	out := map[string]Store{"memory": NewMemory()}
	endpoint := os.Getenv("TLPASS_DYNAMO_ENDPOINT")
	if endpoint == "" {
		return out
	}
	db := dynamodb.New(dynamodb.Options{
		Region:       "eu-central-1",
		BaseEndpoint: aws.String(endpoint),
		Credentials:  credentials.NewStaticCredentialsProvider("local", "local", ""),
	})
	table := fmt.Sprintf("tlpass-test-%d", time.Now().UnixNano())
	s := func(n string) types.AttributeDefinition {
		return types.AttributeDefinition{AttributeName: aws.String(n), AttributeType: types.ScalarAttributeTypeS}
	}
	_, err := db.CreateTable(context.Background(), &dynamodb.CreateTableInput{
		TableName:            aws.String(table),
		AttributeDefinitions: []types.AttributeDefinition{s("PK"), s("SK"), s("GSI1PK"), s("GSI1SK"), s("updatedAt")},
		KeySchema: []types.KeySchemaElement{
			{AttributeName: aws.String("PK"), KeyType: types.KeyTypeHash},
			{AttributeName: aws.String("SK"), KeyType: types.KeyTypeRange},
		},
		LocalSecondaryIndexes: []types.LocalSecondaryIndex{{
			IndexName: aws.String("LSI1"),
			KeySchema: []types.KeySchemaElement{
				{AttributeName: aws.String("PK"), KeyType: types.KeyTypeHash},
				{AttributeName: aws.String("updatedAt"), KeyType: types.KeyTypeRange},
			},
			Projection: &types.Projection{ProjectionType: types.ProjectionTypeAll},
		}},
		GlobalSecondaryIndexes: []types.GlobalSecondaryIndex{{
			IndexName: aws.String("GSI1"),
			KeySchema: []types.KeySchemaElement{
				{AttributeName: aws.String("GSI1PK"), KeyType: types.KeyTypeHash},
				{AttributeName: aws.String("GSI1SK"), KeyType: types.KeyTypeRange},
			},
			Projection: &types.Projection{ProjectionType: types.ProjectionTypeAll},
		}},
		BillingMode: types.BillingModePayPerRequest,
	})
	if err != nil {
		t.Fatal(err)
	}
	out["dynamo"] = &Dynamo{DB: db, Table: table}
	return out
}

func TestStoreContract(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if _, err := s.GetProfile(ctx, "u1"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("missing profile: %v", err)
			}
			if err := s.CreateSignup(ctx, "u1", "e1", "2026-12-09T11:59:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateSignup(ctx, "u1", "e1", "2026-12-09T11:59:00Z", Verification{}); !errors.Is(err, ErrExists) {
				t.Fatalf("second sign-up: %v", err)
			}
			if _, err := s.GetProfile(ctx, "u1"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("profile before setup: %v", err)
			}
			if _, err := s.GetPrelogin(ctx, "e1"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("prelogin before setup: %v", err)
			}
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: "m", Recovery: "r"}, RecoveryVerifierHash: "h",
				Settings: DefaultSettings, CreatedAt: "2026-12-09T12:00:00Z"}
			if err := s.CreateProfile(ctx, "u1", "e1", p); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateProfile(ctx, "u1", "e1", p); !errors.Is(err, ErrExists) {
				t.Fatalf("second profile: %v", err)
			}
			if kdf, err := s.GetPrelogin(ctx, "e1"); err != nil || kdf != DefaultKDF {
				t.Fatalf("prelogin %v %v", kdf, err)
			}
			if _, err := s.GetPrelogin(ctx, "e2"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("unknown prelogin: %v", err)
			}
			if err := s.ConfirmRecovery(ctx, "u1", "2026-12-09T12:01:00Z"); err != nil {
				t.Fatal(err)
			}
			if err := s.ConfirmRecovery(ctx, "nobody", "x"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("confirm missing: %v", err)
			}
			got, err := s.GetProfile(ctx, "u1")
			if err != nil || got.RecoveryConfirmedAt == "" || got.Slots != p.Slots || got.Settings != DefaultSettings {
				t.Fatalf("profile %+v %v", got, err)
			}
			// TPASS-166: settings replace the stored map and leave the rest of the profile alone.
			want := Settings{AutoLockMinutes: 15, LockOnSleep: false}
			if err := s.UpdateSettings(ctx, "u1", want); err != nil {
				t.Fatal(err)
			}
			if got, err := s.GetProfile(ctx, "u1"); err != nil || got.Settings != want || got.Slots != p.Slots || got.RecoveryConfirmedAt == "" {
				t.Fatalf("after settings %+v %v", got, err)
			}
			if err := s.UpdateSettings(ctx, "nobody", want); !errors.Is(err, ErrNotFound) {
				t.Fatalf("settings missing: %v", err)
			}
			if err := s.CreateSignup(ctx, "u2", "e2", "2026-12-09T11:59:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			if err := s.UpdateSettings(ctx, "u2", want); !errors.Is(err, ErrNotFound) {
				t.Fatalf("settings before setup: %v", err)
			}

			it := Item{ID: "i1", Data: "d1", Priority: "high", LastChangedAt: "2026-12-09T10:00:00Z", Version: 1, UpdatedAt: "t1"}
			if err := s.CreateItem(ctx, "u1", it); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateItem(ctx, "u1", it); !errors.Is(err, ErrExists) {
				t.Fatalf("duplicate item: %v", err)
			}
			it.Version, it.Data = 2, "d2"
			if _, err := s.UpdateItem(ctx, "u1", it); err != nil {
				t.Fatal(err)
			}
			stale := it
			stale.Data = "stale"
			cur, err := s.UpdateItem(ctx, "u1", stale)
			if !errors.Is(err, ErrConflict) || cur.Data != "d2" || cur.ID != "i1" {
				t.Fatalf("conflict: %+v %v", cur, err)
			}
			if _, err := s.UpdateItem(ctx, "u1", Item{ID: "nope", Version: 2, UpdatedAt: "2026-12-09T12:00:00Z"}); !errors.Is(err, ErrNotFound) {
				t.Fatalf("update missing: %v", err)
			}
			if err := s.DeleteItem(ctx, "u1", "i1", "2026-12-18T10:00:00.000000Z"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("delete outside trash: %v", err)
			}
			it.Version, it.DeletedAt, it.PurgeAt = 3, "2026-12-09T12:00:00Z", "2027-01-08T12:00:00Z"
			if _, err := s.UpdateItem(ctx, "u1", it); err != nil {
				t.Fatal(err)
			}
			items, err := s.ListItems(ctx, "u1")
			if err != nil || len(items) != 1 || items[0].ID != "i1" || items[0].DeletedAt == "" {
				t.Fatalf("list %+v %v", items, err)
			}
			if other, _ := s.ListItems(ctx, "u2"); len(other) != 0 {
				t.Fatalf("u2 sees %d items", len(other))
			}
			if err := s.DeleteItem(ctx, "u1", "i1", "2026-12-18T10:00:00.000000Z"); err != nil {
				t.Fatal(err)
			}
			if _, err := s.GetItem(ctx, "u1", "i1"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("after delete: %v", err)
			}
		})
	}
}

func TestSessionContract(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if _, err := s.GetSession(ctx, "u1", "j1"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("missing: %v", err)
			}
			if err := s.TouchSession(ctx, "u1", "j1", "2026-12-09T12:01:00Z"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("touch missing: %v", err)
			}
			rec := Session{ID: "j1", Device: "Mac", Browser: "Chrome", Location: "Unknown",
				CreatedAt: "2026-12-09T12:00:00Z", LastActiveAt: "2026-12-09T12:00:00Z",
				ExpiresAt: "2026-12-16T12:00:00Z", TTL: 1797422400}
			if err := s.CreateSession(ctx, "u1", rec); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateSession(ctx, "u1", rec); !errors.Is(err, ErrExists) {
				t.Fatalf("second create: %v", err)
			}
			if err := s.TouchSession(ctx, "u1", "j1", "2026-12-09T12:05:00Z"); err != nil {
				t.Fatal(err)
			}
			got, err := s.GetSession(ctx, "u1", "j1")
			if err != nil {
				t.Fatal(err)
			}
			rec.LastActiveAt = "2026-12-09T12:05:00Z"
			if got != rec {
				t.Errorf("got %+v, want %+v", got, rec)
			}
			if _, err := s.GetSession(ctx, "u2", "j1"); !errors.Is(err, ErrNotFound) {
				t.Errorf("other user: %v", err)
			}
			// Sessions share the user's partition but are not items.
			if items, err := s.ListItems(ctx, "u1"); err != nil || len(items) != 0 {
				t.Errorf("items %v %v", items, err)
			}
			// ListSessions returns only this user's session records, with their ids (TLP-009).
			other := rec
			other.ID, other.Device = "j2", "iPhone"
			if err := s.CreateSession(ctx, "u1", other); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateSession(ctx, "u2", Session{ID: "j3", ExpiresAt: rec.ExpiresAt}); err != nil {
				t.Fatal(err)
			}
			list, err := s.ListSessions(ctx, "u1")
			if err != nil || len(list) != 2 || list[0] != rec || list[1] != other {
				t.Errorf("list: %+v %v", list, err)
			}
			if err := s.DeleteSession(ctx, "u1", "j2"); err != nil {
				t.Fatal(err)
			}
			if list, _ := s.ListSessions(ctx, "u3"); len(list) != 0 {
				t.Errorf("u3 sees %+v", list)
			}
			// Deleting ends the session; deleting it again is not an error.
			for i := 0; i < 2; i++ {
				if err := s.DeleteSession(ctx, "u1", "j1"); err != nil {
					t.Fatalf("delete %d: %v", i, err)
				}
			}
			if _, err := s.GetSession(ctx, "u1", "j1"); !errors.Is(err, ErrNotFound) {
				t.Errorf("after delete: %v", err)
			}
		})
	}
}

var (
	inboxNow    = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	inboxExpiry = inboxNow.Add(24 * time.Hour)
)

// The email verification state (TLP-002) behaves the same in both stores.
func TestVerificationContract(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			v := Verification{CodeHash: "h1", ExpiresAt: "2026-12-18T10:00:00Z", SentAt: "2026-12-17T10:00:00Z", SentDay: "2026-12-17", SentCount: 1}
			if err := s.CreateSignup(ctx, "v1", "ve1", "2026-12-01T10:00:00Z", v); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateSignup(ctx, "v2", "ve2", "2026-12-10T10:00:00Z", Verification{CodeHash: "h2"}); err != nil {
				t.Fatal(err)
			}
			if id, err := s.FindUser(ctx, "ve1"); err != nil || id != "v1" {
				t.Fatalf("find %q %v", id, err)
			}
			if _, err := s.FindUser(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("find unknown: %v", err)
			}
			got, at, err := s.GetVerification(ctx, "v1")
			if err != nil || got != v || at != "" {
				t.Fatalf("get %+v %q %v", got, at, err)
			}
			prev := v
			v.Attempts = 2
			if err := s.SetVerification(ctx, "v1", prev, v); err != nil {
				t.Fatal(err)
			}
			// A resend that read an older code state reserves nothing.
			stalePrev := Verification{CodeHash: "old-hash", SentAt: "2026-12-17T09:00:00Z"}
			if err := s.SetVerification(ctx, "v1", stalePrev, Verification{CodeHash: "h9"}); !errors.Is(err, ErrConflict) {
				t.Fatalf("set over a newer code: %v", err)
			}
			if got, _, _ := s.GetVerification(ctx, "v1"); got.Attempts != 2 {
				t.Fatalf("attempts %d", got.Attempts)
			}
			// A wrong try counts only against the code it was made for.
			if err := s.FailAttempt(ctx, "v1", "old-hash"); !errors.Is(err, ErrConflict) {
				t.Fatalf("attempt on a replaced code: %v", err)
			}
			if err := s.FailAttempt(ctx, "v1", "h1"); err != nil {
				t.Fatal(err)
			}
			if got, _, _ := s.GetVerification(ctx, "v1"); got.Attempts != 3 || got.CodeHash != "h1" {
				t.Fatalf("after a wrong try %+v", got)
			}
			stale, err := s.ListUnverified(ctx, "2026-12-05T00:00:00Z")
			if err != nil || len(stale) != 1 || stale[0].UserID != "v1" || stale[0].EmailHash != "ve1" {
				t.Fatalf("stale %+v %v", stale, err)
			}
			// Vault setup leaves the email unverified; VerifyEmail verifies it once.
			if err := s.CreateProfile(ctx, "v1", "ve1", Profile{KDF: DefaultKDF, Slots: Slots{Master: "m", Recovery: "r"},
				EmailVerifiedAt: "ignored", CreatedAt: "2026-12-01T10:00:00Z"}); err != nil {
				t.Fatal(err)
			}
			if p, _ := s.GetProfile(ctx, "v1"); p.EmailVerifiedAt != "" {
				t.Fatalf("setup verified the email: %q", p.EmailVerifiedAt)
			}
			// Verification is bound to the code checked and its remaining tries.
			if err := s.VerifyEmail(ctx, "v1", "old-hash", 5, "2026-12-17T10:59:00Z"); !errors.Is(err, ErrConflict) {
				t.Fatalf("verify with a replaced code: %v", err)
			}
			if err := s.VerifyEmail(ctx, "v1", "h1", 3, "2026-12-17T10:59:00Z"); !errors.Is(err, ErrConflict) {
				t.Fatalf("verify with no tries left: %v", err)
			}
			if err := s.VerifyEmail(ctx, "v1", "h1", 5, "2026-12-17T11:00:00Z"); err != nil {
				t.Fatal(err)
			}
			if err := s.VerifyEmail(ctx, "v1", "h1", 5, "2026-12-17T11:00:01Z"); !errors.Is(err, ErrVerified) {
				t.Fatalf("second verify: %v", err)
			}
			if err := s.SetVerification(ctx, "v1", v, v); !errors.Is(err, ErrVerified) {
				t.Fatalf("set after verify: %v", err)
			}
			if p, _ := s.GetProfile(ctx, "v1"); p.EmailVerifiedAt != "2026-12-17T11:00:00Z" {
				t.Fatalf("profile %q", p.EmailVerifiedAt)
			}
			if got, at, _ := s.GetVerification(ctx, "v1"); got.CodeHash != "" || at == "" {
				t.Fatalf("code kept after verify: %+v", got)
			}
			if stale, _ := s.ListUnverified(ctx, "2026-12-31T00:00:00Z"); len(stale) != 1 || stale[0].UserID != "v2" {
				t.Fatalf("unverified after verify %+v", stale)
			}
			if err := s.PutTestCode(ctx, "Ve2@example.test ", "123456", inboxNow); err != nil {
				t.Fatal(err)
			}
			if c, err := s.GetTestCode(ctx, "ve2@example.test", inboxNow); err != nil || c != "123456" {
				t.Fatalf("test code %q %v", c, err)
			}
			// A later code wins over an earlier one.
			if err := s.PutTestCode(ctx, "ve2@example.test", "222222", inboxNow.Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			if c, err := s.GetTestCode(ctx, "ve2@example.test", inboxNow.Add(time.Minute)); err != nil || c != "222222" {
				t.Fatalf("newest test code %q %v", c, err)
			}
			if _, err := s.GetTestCode(ctx, "ve2@example.test", inboxExpiry.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
				t.Fatalf("test code after it expired: %v", err)
			}
			// The cleanup's claim wins over a later verification, and loses to an earlier one.
			if err := s.ClaimCleanup(ctx, "v1", "2026-12-17T12:00:00Z"); !errors.Is(err, ErrVerified) {
				t.Fatalf("claim on a verified account: %v", err)
			}
			if err := s.ClaimCleanup(ctx, "v2", "2026-12-17T12:00:00Z"); err != nil {
				t.Fatal(err)
			}
			if err := s.ClaimCleanup(ctx, "v2", "2026-12-17T12:00:01Z"); err != nil {
				t.Fatalf("second claim: %v", err)
			}
			if err := s.VerifyEmail(ctx, "v2", "h2", 5, "2026-12-17T12:00:02Z"); !errors.Is(err, ErrConflict) {
				t.Fatalf("verify after claim: %v", err)
			}
			if err := s.CreateSession(ctx, "v2", Session{ID: "s1", CreatedAt: "x"}); err != nil {
				t.Fatal(err)
			}
			if err := s.DeleteAccount(ctx, "v2", "ve2"); err != nil {
				t.Fatal(err)
			}
			for _, check := range []error{
				func() error { _, _, e := s.GetVerification(ctx, "v2"); return e }(),
				func() error { _, e := s.FindUser(ctx, "ve2"); return e }(),
				func() error { _, e := s.GetSession(ctx, "v2", "s1"); return e }(),
			} {
				if !errors.Is(check, ErrNotFound) {
					t.Fatalf("left after delete: %v", check)
				}
			}
			if err := s.CreateSignup(ctx, "v2b", "ve2", "2026-12-17T10:00:00Z", Verification{}); err != nil {
				t.Fatalf("sign up again: %v", err)
			}
			// An email that signs up again before the cleanup finishes keeps the new account's
			// prelogin and test-inbox records.
			if err := s.CreateSignup(ctx, "v3", "ve3", "2026-12-01T10:00:00Z", Verification{CodeHash: "h3"}); err != nil {
				t.Fatal(err)
			}
			if err := s.ClaimCleanup(ctx, "v3", "2026-12-17T12:00:00Z"); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateSignup(ctx, "v3b", "ve3", "2026-12-17T12:00:01Z", Verification{CodeHash: "h3b"}); err != nil {
				t.Fatalf("replacement sign-up: %v", err)
			}
			if err := s.PutTestCode(ctx, "ve3@example.test", "654321", inboxNow); err != nil {
				t.Fatal(err)
			}
			// The claimed account cannot set up a vault, and does not take the email back.
			if err := s.CreateProfile(ctx, "v3", "ve3", Profile{KDF: DefaultKDF, Slots: Slots{Master: "m"}, CreatedAt: "x"}); !errors.Is(err, ErrNotFound) {
				t.Fatalf("setup after claim: %v", err)
			}
			if _, err := s.GetProfile(ctx, "v3"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("profile after a refused setup: %v", err)
			}
			if err := s.DeleteAccount(ctx, "v3", "ve3"); err != nil {
				t.Fatal(err)
			}
			if id, err := s.FindUser(ctx, "ve3"); err != nil || id != "v3b" {
				t.Fatalf("replacement lost its prelogin: %q %v", id, err)
			}
			if c, err := s.GetTestCode(ctx, "ve3@example.test", inboxNow); err != nil || c != "654321" {
				t.Fatalf("replacement lost its test code: %q %v", c, err)
			}
		})
	}
}

// failingDB answers Query with fixed keys and fails the DeleteItem calls after the first n.
type failingDB struct {
	DynamoAPI
	keys    []map[string]types.AttributeValue
	deleted []string
	okCalls int
}

func (f *failingDB) Query(context.Context, *dynamodb.QueryInput, ...func(*dynamodb.Options)) (*dynamodb.QueryOutput, error) {
	return &dynamodb.QueryOutput{Items: f.keys}, nil
}

func (f *failingDB) DeleteItem(_ context.Context, in *dynamodb.DeleteItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.DeleteItemOutput, error) {
	if len(f.deleted) >= f.okCalls {
		return nil, errors.New("throttled")
	}
	f.deleted = append(f.deleted, in.Key["SK"].(*types.AttributeValueMemberS).Value)
	return &dynamodb.DeleteItemOutput{}, nil
}

// The profile, which keeps the account in the UNVERIFIED index, is deleted last, so a
// cleanup that fails part way finds the account again on the next run.
func TestDeleteAccountDeletesTheProfileLast(t *testing.T) {
	ctx := context.Background()
	keys := []map[string]types.AttributeValue{key(userPK("u"), profileSK), key(userPK("u"), sessionPrefix+"s1")}
	db := &failingDB{keys: keys, okCalls: 1}
	if err := (&Dynamo{DB: db, Table: "t"}).DeleteAccount(ctx, "u", "e"); err == nil {
		t.Fatal("expected the failure")
	}
	if len(db.deleted) != 1 || db.deleted[0] == profileSK {
		t.Fatalf("deleted %v", db.deleted)
	}
	db = &failingDB{keys: keys, okCalls: 10}
	if err := (&Dynamo{DB: db, Table: "t"}).DeleteAccount(ctx, "u", "e"); err != nil {
		t.Fatal(err)
	}
	if db.deleted[len(db.deleted)-1] != profileSK || len(db.deleted) != 3 {
		t.Fatalf("order %v", db.deleted)
	}
}
