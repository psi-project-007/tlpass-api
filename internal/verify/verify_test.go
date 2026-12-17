package verify

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/store"
)

type sent struct{ to, text string }

type fakeMail struct{ out []sent }

func (f *fakeMail) Send(_ context.Context, to, _, text string) error {
	f.out = append(f.out, sent{to, text})
	return nil
}

const user = "u-1"

// setup signs up email with a known code and returns the service, its clock and the code.
func setup(t *testing.T, email string) (*Service, *time.Time, string) {
	t.Helper()
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	s := &Service{Store: store.NewMemory(), Mail: &fakeMail{}, Now: func() time.Time { return now }}
	code, v, ok, err := s.Issue(store.Verification{})
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := s.Store.CreateSignup(context.Background(), user, store.EmailHash(email), now.Format(time.RFC3339), v); err != nil {
		t.Fatal(err)
	}
	return s, &now, code
}

func verified(t *testing.T, s *Service) bool {
	t.Helper()
	_, at, err := s.Store.GetVerification(context.Background(), user)
	if err != nil {
		t.Fatal(err)
	}
	return at != ""
}

func wrong(code string) string {
	if code == "000000" {
		return "000001"
	}
	return "000000"
}

func TestNewCodeIsSixDigits(t *testing.T) {
	for i := 0; i < 200; i++ {
		c, err := NewCode()
		if err != nil || len(c) != 6 || c[0] < '0' || c[0] > '9' {
			t.Fatalf("code %q %v", c, err)
		}
	}
}

func TestStoresOnlyTheHash(t *testing.T) {
	s, _, code := setup(t, "a@example.com")
	v, _, _ := s.Store.GetVerification(context.Background(), user)
	if v.CodeHash != Hash(code) || v.CodeHash == code {
		t.Fatalf("stored %q for code %q", v.CodeHash, code)
	}
}

// AC2: a correct code within 24 hours verifies; at 24 hours it is refused.
func TestCorrectCodeVerifiesWithin24Hours(t *testing.T) {
	ctx := context.Background()
	s, now, code := setup(t, "a@example.com")
	*now = now.Add(CodeTTL - time.Second)
	if err := s.Check(ctx, " A@Example.com", code); err != nil {
		t.Fatal(err)
	}
	if !verified(t, s) {
		t.Fatal("not verified")
	}
	// The used code does not work again.
	if err := s.Check(ctx, "a@example.com", code); !errors.Is(err, ErrInvalid) {
		t.Fatalf("reuse: %v", err)
	}

	s, now, code = setup(t, "b@example.com")
	*now = now.Add(CodeTTL)
	if err := s.Check(ctx, "b@example.com", code); !errors.Is(err, ErrExpired) || verified(t, s) {
		t.Fatalf("expired code: %v", err)
	}
}

// AC3: after a resend, the old code stops working and the new one works.
func TestResendReplacesTheCode(t *testing.T) {
	ctx := context.Background()
	s, now, old := setup(t, "a@example.com")
	*now = now.Add(ResendGap)
	if err := s.Resend(ctx, "a@example.com"); err != nil {
		t.Fatal(err)
	}
	mail := s.Mail.(*fakeMail)
	if len(mail.out) != 1 || mail.out[0].to != "a@example.com" {
		t.Fatalf("sent %v", mail.out)
	}
	v, _, _ := s.Store.GetVerification(ctx, user)
	if v.CodeHash == Hash(old) {
		t.Skip("the random new code equals the old one (1 in a million)")
	}
	if err := s.Check(ctx, "a@example.com", old); !errors.Is(err, ErrInvalid) {
		t.Fatalf("old code: %v", err)
	}
	newCode := mail.out[0].text[len("Your TLPass verification code is ") : len("Your TLPass verification code is ")+6]
	if err := s.Check(ctx, "a@example.com", newCode); err != nil {
		t.Fatalf("new code: %v", err)
	}
}

// After 5 wrong codes, even the right code is locked out until a new one is sent (TPASS-127 AC3).
func TestFiveWrongCodesInvalidateTheCode(t *testing.T) {
	ctx := context.Background()
	s, now, code := setup(t, "a@example.com")
	for i := 0; i < MaxAttempts; i++ {
		if err := s.Check(ctx, "a@example.com", wrong(code)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("wrong %d: %v", i, err)
		}
	}
	if err := s.Check(ctx, "a@example.com", code); !errors.Is(err, ErrLocked) || verified(t, s) {
		t.Fatalf("6th try with the right code: %v", err)
	}
	*now = now.Add(ResendGap)
	if err := s.Resend(ctx, "a@example.com"); err != nil {
		t.Fatal(err)
	}
	v, _, _ := s.Store.GetVerification(ctx, user)
	if v.Attempts != 0 {
		t.Fatalf("attempts after resend: %d", v.Attempts)
	}
	newCode := s.Mail.(*fakeMail).out[0].text[len("Your TLPass verification code is "):][:6]
	if err := s.Check(ctx, "a@example.com", newCode); err != nil {
		t.Fatalf("new code after a lock: %v", err)
	}
}

func TestResendLimits(t *testing.T) {
	ctx := context.Background()
	s, now, _ := setup(t, "a@example.com")
	mail := s.Mail.(*fakeMail)
	// Within a minute of the sign-up code: nothing is sent.
	_ = s.Resend(ctx, "a@example.com")
	if len(mail.out) != 0 {
		t.Fatalf("sent within a minute: %d", len(mail.out))
	}
	// The sign-up code counts as one of the 5 a day.
	for i := 0; i < SendsPerDay+2; i++ {
		*now = now.Add(2 * time.Minute)
		_ = s.Resend(ctx, "a@example.com")
	}
	if len(mail.out) != SendsPerDay-1 {
		t.Fatalf("sent %d codes in a day, want %d", len(mail.out), SendsPerDay-1)
	}
	*now = now.Add(24 * time.Hour)
	_ = s.Resend(ctx, "a@example.com")
	if len(mail.out) != SendsPerDay {
		t.Fatal("no code the next day")
	}
}

func TestUnknownAndVerifiedEmailsSendNothing(t *testing.T) {
	ctx := context.Background()
	s, now, code := setup(t, "a@example.com")
	*now = now.Add(ResendGap)
	if err := s.Resend(ctx, "nobody@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := s.Check(ctx, "nobody@example.com", code); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := s.Check(ctx, "a@example.com", code); err != nil {
		t.Fatal(err)
	}
	if err := s.Resend(ctx, "a@example.com"); err != nil {
		t.Fatal(err)
	}
	if n := len(s.Mail.(*fakeMail).out); n != 0 {
		t.Fatalf("sent %d", n)
	}
}

// A reserved .test address gets its code in the test inbox and never by email.
func TestTestAddressesUseTheTestInbox(t *testing.T) {
	ctx := context.Background()
	s, now, _ := setup(t, "a@example.com")
	// Off (production): the code is dropped, neither stored nor emailed.
	if err := s.Deliver(ctx, "e2e-1@example.test", "123456"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.GetTestCode(ctx, store.EmailHash("e2e-1@example.test"), *now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stored with the test inbox off: %v", err)
	}
	if n := len(s.Mail.(*fakeMail).out); n != 0 {
		t.Fatalf("emailed a .test address: %d", n)
	}
	// On (dev): stored for a day.
	s.TestInbox = true
	if err := s.Deliver(ctx, "e2e-1@example.test", "123456"); err != nil {
		t.Fatal(err)
	}
	if c, err := s.Store.GetTestCode(ctx, store.EmailHash("E2E-1@example.test"), *now); err != nil || c != "123456" {
		t.Fatalf("test inbox %q %v", c, err)
	}
	if _, err := s.Store.GetTestCode(ctx, store.EmailHash("e2e-1@example.test"), now.Add(TestInboxTTL)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("readable after a day: %v", err)
	}
	if err := s.Deliver(ctx, "a@example.com", "654321"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.GetTestCode(ctx, store.EmailHash("a@example.com"), *now); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("a real address went to the test inbox")
	}
	if n := len(s.Mail.(*fakeMail).out); n != 1 {
		t.Fatalf("emails sent %d", n)
	}
}

// interleave runs `between` once, right after the first GetVerification, to stand in for
// a concurrent request that lands between this request's read and its write.
type interleave struct {
	*store.Memory
	between func()
}

func (i *interleave) GetVerification(ctx context.Context, userID string) (store.Verification, string, error) {
	v, at, err := i.Memory.GetVerification(ctx, userID)
	if f := i.between; f != nil {
		i.between = nil
		f()
	}
	return v, at, err
}

// A resend that lands while the old code is being checked revokes that use of it.
func TestResendRevokesACheckInFlight(t *testing.T) {
	ctx := context.Background()
	s, now, old := setup(t, "a@example.com")
	*now = now.Add(ResendGap)
	mem := s.Store.(*store.Memory)
	other := &Service{Store: mem, Mail: s.Mail, Now: s.Now}
	s.Store = &interleave{Memory: mem, between: func() {
		if err := other.Resend(ctx, "a@example.com"); err != nil {
			t.Fatal(err)
		}
	}}
	if err := s.Check(ctx, "a@example.com", old); !errors.Is(err, ErrInvalid) {
		t.Fatalf("old code after a concurrent resend: %v", err)
	}
	if verified(t, s) {
		t.Fatal("verified with a replaced code")
	}
}

// Two resends that read the same state send one code between them.
func TestConcurrentResendsSendOnce(t *testing.T) {
	ctx := context.Background()
	s, now, _ := setup(t, "a@example.com")
	*now = now.Add(ResendGap)
	mem := s.Store.(*store.Memory)
	other := &Service{Store: mem, Mail: s.Mail, Now: s.Now}
	s.Store = &interleave{Memory: mem, between: func() {
		if err := other.Resend(ctx, "a@example.com"); err != nil {
			t.Fatal(err)
		}
	}}
	if err := s.Resend(ctx, "a@example.com"); err != nil {
		t.Fatal(err)
	}
	if out := s.Mail.(*fakeMail).out; len(out) != 1 {
		t.Fatalf("sent %d codes, want 1", len(out))
	}
	if v, _, _ := mem.GetVerification(ctx, user); v.SentCount != 2 {
		t.Fatalf("sent count %d", v.SentCount)
	}
}

// failingRead fails the verification read the way a throttled DynamoDB call does.
type failingRead struct{ *store.Memory }

func (failingRead) GetVerification(context.Context, string) (store.Verification, string, error) {
	return store.Verification{}, "", errors.New("throttled")
}

// A failed read is a server error, never a wrong code.
func TestCheckPassesOnAFailedRead(t *testing.T) {
	s, _, code := setup(t, "a@example.com")
	s.Store = failingRead{s.Store.(*store.Memory)}
	if err := s.Check(context.Background(), "a@example.com", code); err == nil || errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want the read error", err)
	}
}
