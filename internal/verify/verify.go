// Package verify issues and checks the 6-digit email codes of TLP-002 (TPASS-24).
// Only a code's SHA-256 hash is stored; checks compare hashes in constant time.
package verify

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/store"
)

const (
	CodeTTL      = 24 * time.Hour      // a code works for 24 hours (AC2)
	TestInboxTTL = 24 * time.Hour      // a test-inbox record expires after a day (TPASS-125)
	MaxAttempts  = 5                   // after 5 wrong codes the code stops working (AC6)
	ResendGap    = time.Minute         // at most one code a minute
	SendsPerDay  = 5                   // and 5 a day, counting the sign-up code
	StaleAfter   = 15 * 24 * time.Hour // unverified accounts are deleted after 15 days (AC5)
	codeDigits   = 6
	timeLayout   = time.RFC3339
	testDomain   = ".test"
	codeSubject  = "Your TLPass verification code"
)

// Sender sends one plain-text email.
type Sender interface {
	Send(ctx context.Context, to, subject, text string) error
}

// ErrInvalid is the answer for a wrong code, and for an unknown, verified or code-less
// email, so those cannot be told apart (TPASS-127).
var ErrInvalid = errors.New("invalid code")

// ErrExpired and ErrLocked tell the person to ask for a new code: the stored code is past
// its 24 hours, or has had MaxAttempts wrong tries (TPASS-127 AC2, AC3). Only an email
// with a pending code can get them.
var (
	ErrExpired = errors.New("code expired")
	ErrLocked  = errors.New("code locked")
)

// Service issues and checks codes against the store.
type Service struct {
	Store store.Store
	Mail  Sender
	Now   func() time.Time
	// TestInbox keeps .test codes readable through GET /test-inbox. Dev and local only.
	TestInbox bool
}

// NewCode returns a random 6-digit code.
func NewCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%0*d", codeDigits, n.Int64()), nil
}

// Hash is the stored form of a code.
func Hash(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// IsTestAddress reports whether an email is on the reserved .test domain (RFC 2606),
// which can never receive mail. Codes for these go to the test inbox instead.
func IsTestAddress(email string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(email)), testDomain)
}

// Issue makes a new code for a sign-up, counted against the resend limits in prev, and
// returns the code and the state to store. ok is false when a limit blocks a new code.
func (s *Service) Issue(prev store.Verification) (code string, next store.Verification, ok bool, err error) {
	now := s.Now().UTC()
	day := now.Format("2006-01-02")
	count := prev.SentCount
	if prev.SentDay != day {
		count = 0
	}
	if count >= SendsPerDay {
		return "", prev, false, nil
	}
	if last, err := time.Parse(timeLayout, prev.SentAt); err == nil && now.Sub(last) < ResendGap {
		return "", prev, false, nil
	}
	code, err = NewCode()
	if err != nil {
		return "", prev, false, err
	}
	return code, store.Verification{
		CodeHash:  Hash(code),
		ExpiresAt: now.Add(CodeTTL).Format(timeLayout),
		SentAt:    now.Format(timeLayout),
		SentDay:   day,
		SentCount: count + 1,
	}, true, nil
}

// Deliver sends the code. A reserved .test address never gets email: where TestInbox is
// on (dev, local) its code goes to the test inbox for a day, and elsewhere it is dropped.
func (s *Service) Deliver(ctx context.Context, email, code string) error {
	if IsTestAddress(email) {
		if !s.TestInbox {
			return nil
		}
		return s.Store.PutTestCode(ctx, store.EmailHash(email), code, s.Now().Add(TestInboxTTL))
	}
	text := "Your TLPass verification code is " + code + ".\n\n" +
		"It works for 24 hours. If you did not create a TLPass account, you can ignore this email.\n"
	return s.Mail.Send(ctx, email, codeSubject, text)
}

// Resend replaces the code of an unverified sign-up and sends the new one. It returns
// nil without sending when the email is unknown, already verified or over a limit, so
// the caller answers the same way every time.
func (s *Service) Resend(ctx context.Context, email string) error {
	user, err := s.Store.FindUser(ctx, store.EmailHash(email))
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	prev, verifiedAt, err := s.Store.GetVerification(ctx, user)
	if errors.Is(err, store.ErrNotFound) || verifiedAt != "" {
		return nil
	}
	if err != nil {
		return err
	}
	code, next, ok, err := s.Issue(prev)
	if err != nil || !ok {
		return err
	}
	// The new code replaces the old one, so the old one stops working (AC3). Only the
	// request whose write still finds prev in place sends; a concurrent one sends nothing,
	// so the gap and the daily limit hold under parallel resends.
	if err := s.Store.SetVerification(ctx, user, prev, next); errors.Is(err, store.ErrVerified) ||
		errors.Is(err, store.ErrConflict) {
		return nil
	} else if err != nil {
		return err
	}
	return s.Deliver(ctx, email, code)
}

// dummy is compared against when there is no stored code, so an unknown email takes as
// long as a wrong code.
var dummy = Hash("no code")

// Check verifies the email when code matches the stored one. It fails with ErrLocked or
// ErrExpired when the stored code can no longer be used, and ErrInvalid otherwise.
func (s *Service) Check(ctx context.Context, email, code string) error {
	given := Hash(code)
	user, err := s.Store.FindUser(ctx, store.EmailHash(email))
	if errors.Is(err, store.ErrNotFound) {
		subtle.ConstantTimeCompare([]byte(given), []byte(dummy))
		return ErrInvalid
	}
	if err != nil {
		return err
	}
	v, verifiedAt, err := s.Store.GetVerification(ctx, user)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err // a failed read is a server error, not a wrong code
	}
	if err != nil || verifiedAt != "" || v.CodeHash == "" {
		subtle.ConstantTimeCompare([]byte(given), []byte(dummy))
		return ErrInvalid
	}
	now := s.Now().UTC()
	expires, perr := time.Parse(timeLayout, v.ExpiresAt)
	match := subtle.ConstantTimeCompare([]byte(given), []byte(v.CodeHash)) == 1
	switch {
	case v.Attempts >= MaxAttempts:
		return ErrLocked
	case perr != nil, !now.Before(expires):
		return ErrExpired
	case !match:
		// Counted against this code only: a resend that landed meanwhile stays as it is.
		if err := s.Store.FailAttempt(ctx, user, v.CodeHash); err != nil && !errors.Is(err, store.ErrConflict) {
			return err
		}
		return ErrInvalid
	}
	// Bound to the code just checked: a resend that replaced it meanwhile revokes this use.
	err = s.Store.VerifyEmail(ctx, user, v.CodeHash, MaxAttempts, now.Format(timeLayout))
	if errors.Is(err, store.ErrVerified) || errors.Is(err, store.ErrConflict) {
		return ErrInvalid // verified already, code replaced, or being deleted as stale
	}
	return err
}
