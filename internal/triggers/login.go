package triggers

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/store"
	"github.com/psi-project-007/tlpass-api/internal/verify"
)

// Sign-in lockout (TLP-005, DEC-037): the sign-in proxy (internal/api, POST /cognito) counts
// wrong passwords and starts the lock (internal/lockout). The pre-authentication trigger only
// refuses while a lock runs and asks for a passed human check after one; the
// post-authentication trigger clears the count after a successful sign-in.

// HumanCheckRequired is the one error the pre-authentication trigger refuses with, during a
// lock and when a human check is missing or fails, so the reply never tells them apart.
// Cognito answers "PreAuthentication failed with error human_check_required."; the portal
// shows the Turnstile widget when it sees it.
const HumanCheckRequired = "human_check_required"

// TurnstileField is the ClientMetadata key that carries the Turnstile token. Cognito passes
// ClientMetadata to the pre-authentication trigger as validationData.
const TurnstileField = "turnstile"

// HumanCheck verifies a Turnstile token.
type HumanCheck interface {
	Verify(ctx context.Context, token string) (bool, error)
}

type authEvent struct {
	UserName string `json:"userName"`
	Request  struct {
		UserAttributes map[string]string `json:"userAttributes"`
		ValidationData map[string]string `json:"validationData"`
		UserNotFound   bool              `json:"userNotFound"`
	} `json:"request"`
}

func refuse() error { return errors.New(HumanCheckRequired) }

// preAuthentication refuses while a lock runs and asks for a passed human check after one.
// It counts nothing: it runs before Cognito checks the password, so it cannot tell a wrong
// one (the sign-in proxy counts those).
func (h *Handler) preAuthentication(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var ev authEvent
	if err := json.Unmarshal(raw, &ev); err != nil {
		return nil, err
	}
	if ev.Request.UserNotFound || ev.UserName == "" {
		return raw, nil // Cognito refuses an unknown user on its own
	}
	user := ev.UserName
	now := h.Now().UTC()
	at := now.Format(time.RFC3339)
	l, err := h.Store.GetLoginLockout(ctx, user)
	if errors.Is(err, store.ErrNotFound) {
		return raw, nil // no account record (removed by the cleanup); nothing to count
	}
	if err != nil {
		return nil, err
	}
	if l.LockedUntil > at {
		return nil, refuse()
	}
	if l.CaptchaRequired {
		if !h.humanCheckPassed(ctx, ev.Request.ValidationData[TurnstileField]) {
			return nil, refuse()
		}
		// The check answers the lock read above. If a newer lock has asked again while the
		// token was being verified, this attempt needs a check for that lock.
		cleared, err := h.Store.PassLoginCheck(ctx, user, l.LockedUntil)
		if err != nil {
			return nil, err
		}
		if !cleared {
			return nil, refuse()
		}
	}
	return raw, nil
}

func (h *Handler) humanCheckPassed(ctx context.Context, token string) bool {
	if token == "" || h.HumanCheck == nil {
		return false
	}
	ok, err := h.HumanCheck.Verify(ctx, token)
	if err != nil {
		slog.Error("human check failed", "err", err)
		return false
	}
	return ok
}

// postAuthentication clears the count after a successful sign-in (TLP-005 AC5). A failed
// write is logged and the sign-in still finishes.
func (h *Handler) postAuthentication(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var ev authEvent
	if err := json.Unmarshal(raw, &ev); err != nil {
		return nil, err
	}
	if ev.UserName != "" {
		if err := h.Store.ResetLogins(ctx, ev.UserName); err != nil {
			slog.Error("login count not reset", "err", err)
		}
	}
	return raw, nil
}

// notify sends a notice email. Notices to reserved .test addresses go to the test inbox
// when it is on (dev and local) and are dropped elsewhere.
func (h *Handler) notify(ctx context.Context, email, subject, text string) error {
	if email == "" {
		return nil
	}
	if verify.IsTestAddress(email) {
		if !h.TestInbox {
			return nil
		}
		return h.Store.PutTestNote(ctx, email, subject, h.Now())
	}
	if h.Mail == nil {
		return nil
	}
	return h.Mail.Send(ctx, email, subject, text)
}
