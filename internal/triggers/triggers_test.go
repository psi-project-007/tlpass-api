package triggers

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/store"
)

func handler() (*Handler, *store.Memory) {
	mem := store.NewMemory()
	return &Handler{Store: mem, Now: func() time.Time { return time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC) }}, mem
}

const signUp = `{"triggerSource":"PreSignUp_SignUp","userName":"0b5c3a52-1d7e-4c55-9a1f-1f6d2a3b4c5d",` +
	`"request":{"userAttributes":{"email":"A@Example.test "}},"response":{}}`

func TestPreSignUpConfirmsWithoutVerifying(t *testing.T) {
	h, _ := handler()
	out, err := h.Handle(context.Background(), json.RawMessage(signUp))
	if err != nil {
		t.Fatal(err)
	}
	var ev struct {
		Response struct {
			AutoConfirmUser bool `json:"autoConfirmUser"`
			AutoVerifyEmail bool `json:"autoVerifyEmail"`
		} `json:"response"`
	}
	if err := json.Unmarshal(out, &ev); err != nil {
		t.Fatal(err)
	}
	if !ev.Response.AutoConfirmUser || ev.Response.AutoVerifyEmail {
		t.Errorf("response %s", out)
	}
}

func TestPreSignUpWritesTheSignupRecord(t *testing.T) {
	h, mem := handler()
	if _, err := h.Handle(context.Background(), json.RawMessage(signUp)); err != nil {
		t.Fatal(err)
	}
	hash, ok := mem.Signup("0b5c3a52-1d7e-4c55-9a1f-1f6d2a3b4c5d")
	if !ok || hash != store.EmailHash("a@example.test") {
		t.Errorf("sign-up record %q %v", hash, ok)
	}
	// A second sign-up for the same user id fails, so Cognito refuses it.
	if _, err := h.Handle(context.Background(), json.RawMessage(signUp)); err == nil {
		t.Error("expected an error for a second sign-up record")
	}
}

func TestAdminCreateUserIsRefused(t *testing.T) {
	h, _ := handler()
	if _, err := h.Handle(context.Background(), json.RawMessage(`{"triggerSource":"PreSignUp_AdminCreateUser"}`)); err == nil {
		t.Error("expected an error")
	}
}

func TestAuthenticationTriggersPassThrough(t *testing.T) {
	h, _ := handler()
	in := `{"triggerSource":"PreAuthentication_Authentication","response":{}}`
	out, err := h.Handle(context.Background(), json.RawMessage(in))
	if err != nil || string(out) != in {
		t.Errorf("out %s err %v", out, err)
	}
}

type recordMail struct{ to []string }

func (r *recordMail) Send(_ context.Context, to, _, _ string) error {
	r.to = append(r.to, to)
	return nil
}

type recordUsers struct{ deleted []string }

func (r *recordUsers) DeleteUser(_ context.Context, name string) error {
	r.deleted = append(r.deleted, name)
	return nil
}

// TLP-002 AC1: sign-up stores the code's hash with a 24-hour expiry and sends the code.
func TestPreSignUpSendsACode(t *testing.T) {
	h, mem := handler()
	m := &recordMail{}
	h.Mail = m
	ev := `{"triggerSource":"PreSignUp_SignUp","userName":"u-real","request":{"userAttributes":{"email":"Real@Example.com"}},"response":{}}`
	if _, err := h.Handle(context.Background(), json.RawMessage(ev)); err != nil {
		t.Fatal(err)
	}
	v, at, err := mem.GetVerification(context.Background(), "u-real")
	if err != nil || at != "" || len(v.CodeHash) != 64 || v.ExpiresAt != "2026-12-10T12:00:00Z" || v.SentCount != 1 {
		t.Fatalf("verification %+v %q %v", v, at, err)
	}
	if len(m.to) != 1 || m.to[0] != "Real@Example.com" {
		t.Fatalf("sent to %v", m.to)
	}
	// A .test address gets the code in the test inbox (dev only), not by email.
	h.TestInbox = true
	if _, err := h.Handle(context.Background(), json.RawMessage(signUp)); err != nil {
		t.Fatal(err)
	}
	if len(m.to) != 1 {
		t.Fatalf("emailed a .test address: %v", m.to)
	}
	if _, err := mem.GetTestCode(context.Background(), store.EmailHash("a@example.test"), h.Now()); err != nil {
		t.Fatal(err)
	}
}

// TLP-002 AC5: the daily run deletes accounts unverified after 15 days, Cognito user and
// records, and the same email can sign up again. Newer and verified accounts stay.
func TestCleanupDeletesStaleUnverifiedAccounts(t *testing.T) {
	ctx := context.Background()
	h, mem := handler()
	users := &recordUsers{}
	h.Users = users
	day := func(d int) string { return time.Date(2026, 12, d, 11, 0, 0, 0, time.UTC).Format(time.RFC3339) }
	for _, s := range []struct{ id, email, created string }{
		{"stale", "stale@example.test", day(1)}, // 16 days before Dec 17
		{"fresh", "fresh@example.test", day(10)},
		{"done", "done@example.test", day(1)},
	} {
		if err := mem.CreateSignup(ctx, s.id, store.EmailHash(s.email), s.created, store.Verification{CodeHash: "h"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := mem.VerifyEmail(ctx, "done", "h", 5, day(2)); err != nil {
		t.Fatal(err)
	}
	h.Now = func() time.Time { return time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC) }
	out, err := h.Handle(ctx, json.RawMessage(`{"source":"aws.events","detail-type":"Scheduled Event","detail":{}}`))
	if err != nil || string(out) != `{"deleted":1}` {
		t.Fatalf("cleanup: %s %v", out, err)
	}
	if len(users.deleted) != 1 || users.deleted[0] != "stale" {
		t.Fatalf("cognito deletes %v", users.deleted)
	}
	if _, _, err := mem.GetVerification(ctx, "stale"); err == nil {
		t.Fatal("stale records kept")
	}
	for _, id := range []string{"fresh", "done"} {
		if _, _, err := mem.GetVerification(ctx, id); err != nil {
			t.Fatalf("%s deleted: %v", id, err)
		}
	}
	// The same email signs up again under a new Cognito user.
	again := `{"triggerSource":"PreSignUp_SignUp","userName":"stale-2","request":{"userAttributes":{"email":"stale@example.test"}},"response":{}}`
	if _, err := h.Handle(ctx, json.RawMessage(again)); err != nil {
		t.Fatal(err)
	}
	if id, err := mem.FindUser(ctx, store.EmailHash("stale@example.test")); err != nil || id != "stale-2" {
		t.Fatalf("new sign-up %q %v", id, err)
	}
}

func TestCleanupNeedsTheUserPool(t *testing.T) {
	h, _ := handler()
	if _, err := h.Handle(context.Background(), json.RawMessage(`{"source":"aws.events","detail-type":"Scheduled Event"}`)); err == nil {
		t.Fatal("cleanup ran without a user pool")
	}
}

// staleIndex returns accounts from a stale GSI1 read, including ones verified since.
type staleIndex struct {
	*store.Memory
	extra []store.Unverified
}

func (s staleIndex) ListUnverified(ctx context.Context, before string) ([]store.Unverified, error) {
	out, err := s.Memory.ListUnverified(ctx, before)
	return append(out, s.extra...), err
}

// An account verified after the index read is never deleted, and one claimed by the
// cleanup can no longer be verified.
func TestCleanupSkipsAccountsVerifiedMeanwhile(t *testing.T) {
	ctx := context.Background()
	h, mem := handler()
	users := &recordUsers{}
	h.Users = users
	old := time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC).Format(time.RFC3339)
	if err := mem.CreateSignup(ctx, "late", store.EmailHash("late@example.test"), old, store.Verification{CodeHash: "h"}); err != nil {
		t.Fatal(err)
	}
	if err := mem.VerifyEmail(ctx, "late", "h", 5, old); err != nil {
		t.Fatal(err)
	}
	h.Store = staleIndex{Memory: mem, extra: []store.Unverified{{UserID: "late", EmailHash: store.EmailHash("late@example.test"), CreatedAt: old}}}
	h.Now = func() time.Time { return time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC) }
	if n, err := h.Cleanup(ctx); err != nil || n != 0 || len(users.deleted) != 0 {
		t.Fatalf("deleted %d %v %v", n, users.deleted, err)
	}
	if _, _, err := mem.GetVerification(ctx, "late"); err != nil {
		t.Fatal("verified account deleted")
	}
}
