// Package triggers handles the Cognito pre-signup, pre-authentication and
// post-authentication triggers. One Lambda serves all three (DEC-025).
package triggers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/aws/aws-lambda-go/events"
	"github.com/psi-project-007/tlpass-api/internal/mail"
	"github.com/psi-project-007/tlpass-api/internal/store"
	"github.com/psi-project-007/tlpass-api/internal/verify"
)

// Handler answers the triggers. Store receives the sign-up records.
type Handler struct {
	Store store.Store
	Now   func() time.Time
	// Mail sends the sign-up code (TLP-002). Nil sends nothing.
	Mail verify.Sender
	// Users deletes Cognito users for the daily cleanup of unverified accounts.
	Users UserDeleter
	// TestInbox keeps .test codes in the test inbox (dev and local only); elsewhere they are dropped.
	TestInbox bool
	// HumanCheck verifies the Turnstile token asked for after a sign-in lock (TLP-005).
	// Nil refuses every sign-in that needs a check.
	HumanCheck HumanCheck
}

// UserDeleter removes a Cognito user by user name (the sub).
type UserDeleter interface {
	DeleteUser(ctx context.Context, userName string) error
}

func (h *Handler) verifier() *verify.Service {
	m := h.Mail
	if m == nil {
		m = mail.Discard{}
	}
	return &verify.Service{Store: h.Store, Mail: m, Now: h.Now, TestInbox: h.TestInbox}
}

// Handle answers every trigger with the event it received, changed only where the trigger needs it.
// The authentication triggers keep the sign-in lockout (TLP-005).
// Nothing here logs the email address (TPASS-122).
func (h *Handler) Handle(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var head struct {
		TriggerSource string `json:"triggerSource"`
		Source        string `json:"source"`
		DetailType    string `json:"detail-type"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return nil, err
	}
	// The daily EventBridge schedule runs the cleanup of unverified accounts (TPASS-128).
	if head.Source == "aws.events" && head.DetailType == "Scheduled Event" {
		n, err := h.Cleanup(ctx)
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]int{"deleted": n})
	}

	switch head.TriggerSource {
	case "PreSignUp_SignUp":
		return h.preSignUp(ctx, raw)
	case "PreAuthentication_Authentication":
		return h.preAuthentication(ctx, raw)
	case "PostAuthentication_Authentication":
		return h.postAuthentication(ctx, raw)
	case "PreSignUp_AdminCreateUser", "PreSignUp_ExternalProvider":
		return nil, fmt.Errorf("sign-up source %s is not allowed", head.TriggerSource)
	default:
		return raw, nil
	}
}

// preSignUp confirms the user so Cognito sends no email, writes the unverified profile and
// the prelogin record (TLP-001) with the hash of a new 6-digit code, and sends the code
// (TLP-002). A failed send does not stop the sign-up: the user can ask for a new code.
func (h *Handler) preSignUp(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var ev events.CognitoEventUserPoolsPreSignup
	if err := json.Unmarshal(raw, &ev); err != nil {
		return nil, err
	}
	email := ev.Request.UserAttributes["email"]
	if email == "" || ev.UserName == "" {
		return nil, errors.New("sign-up without an email or user name")
	}
	now := h.Now().UTC().Format(time.RFC3339)
	svc := h.verifier()
	code, v, _, err := svc.Issue(store.Verification{})
	if err != nil {
		return nil, err
	}
	if err := h.Store.CreateSignup(ctx, ev.UserName, store.EmailHash(email), now, v); err != nil {
		return nil, fmt.Errorf("sign-up record: %w", err)
	}
	if err := svc.Deliver(ctx, email, code); err != nil {
		slog.Error("sign-up code not sent", "err", err)
	}
	ev.Response.AutoConfirmUser = true
	ev.Response.AutoVerifyEmail = false
	return json.Marshal(ev)
}

// Cleanup deletes accounts still unverified 15 days after sign-up (TLP-002 AC5): the Cognito
// user first, then the records, so the same email can sign up again. It returns how many
// it deleted. A failure on one account is logged and the rest still run.
func (h *Handler) Cleanup(ctx context.Context) (int, error) {
	if h.Users == nil {
		// Deleting the records without the Cognito user would block the email for good.
		return 0, errors.New("cleanup needs USER_POOL_ID")
	}
	before := h.Now().UTC().Add(-verify.StaleAfter).Format(time.RFC3339)
	stale, err := h.Store.ListUnverified(ctx, before)
	if err != nil {
		return 0, err
	}
	deleted := 0
	now := h.Now().UTC().Format(time.RFC3339)
	for _, u := range stale {
		// Claim first: an account verified since the (eventually consistent) index read is
		// skipped, and once claimed it can no longer be verified, so nothing live is deleted.
		if err := h.Store.ClaimCleanup(ctx, u.UserID, now); err != nil {
			if !errors.Is(err, store.ErrVerified) && !errors.Is(err, store.ErrNotFound) {
				slog.Error("cleanup: claim failed", "err", err)
			}
			continue
		}
		if err := h.Users.DeleteUser(ctx, u.UserID); err != nil {
			slog.Error("cleanup: cognito user not deleted", "err", err)
			continue
		}
		if err := h.Store.DeleteAccount(ctx, u.UserID, u.EmailHash); err != nil {
			slog.Error("cleanup: records not deleted", "err", err)
			continue
		}
		deleted++
	}
	slog.Info("cleanup done", "stale", len(stale), "deleted", deleted)
	return deleted, nil
}
