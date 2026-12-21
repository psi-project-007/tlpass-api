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

// Sign-in lockout (TLP-005): the LoginLimit-th attempt without a successful sign-in inside
// LoginWindow starts a lock of LoginLock, asks for a human check and sends one email. The
// pre-authentication trigger runs before Cognito checks the password and is never told how
// an attempt ended, so it counts attempts: a successful sign-in clears the count, so what is
// left counts failures. The attempt that starts the lock still goes on to the password check;
// if it succeeds, the post-authentication trigger ends the lock (DEC: lock early, undo on
// success), and only its lock email has gone out.
const (
	LoginLimit  = 5
	LoginWindow = 15 * time.Minute
	LoginLock   = 15 * time.Minute
)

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

// The lock email (TLP-005 AC2). It names no address and no device.
const (
	lockSubject = "Your TLPass account is locked for 15 minutes"
	lockText    = "There were 5 attempts in a row to log in to your TLPass account, the first 4 without success, " +
		"so logins are paused for 15 minutes. If the 5th was you and it worked, you can ignore this email: " +
		"the pause ended when you logged in. Otherwise, after 15 minutes a short human check comes before " +
		"the next attempt.\n\n" +
		"If this was not you, nothing in your vault was opened: it stays encrypted with your master password."
)

type authEvent struct {
	UserName string `json:"userName"`
	Request  struct {
		UserAttributes map[string]string `json:"userAttributes"`
		ValidationData map[string]string `json:"validationData"`
		UserNotFound   bool              `json:"userNotFound"`
	} `json:"request"`
}

func refuse() error { return errors.New(HumanCheckRequired) }

// preAuthentication refuses while a lock runs, asks for a passed human check after a lock,
// counts the attempt and starts a lock when the count reaches LoginLimit. That attempt goes
// on to the password check; every later one is refused until the lock ends.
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
	n, err := h.Store.CountLogin(ctx, user, at, now.Add(-LoginWindow).Format(time.RFC3339))
	if errors.Is(err, store.ErrLocked) {
		return nil, refuse()
	}
	if err != nil {
		return nil, err
	}
	if n < LoginLimit {
		return raw, nil
	}
	started, err := h.Store.StartLoginLock(ctx, user, at, now.Add(LoginLock).Format(time.RFC3339), LoginLimit-1)
	if err != nil {
		return nil, err
	}
	if started {
		// Only the attempt that started the lock sends the email; a failed send still locks.
		if err := h.notify(ctx, ev.Request.UserAttributes["email"], lockSubject, lockText); err != nil {
			slog.Error("lock email not sent", "err", err)
		}
		return raw, nil // the 5th attempt itself is checked; a success ends the lock
	}
	return nil, refuse()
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

// postAuthentication clears the count after a successful sign-in (TLP-005 AC5), and ends a
// lock with its human check: the only attempt let through once a lock has started is the
// one that started it, and it has just passed the password check. A failed write is logged
// and the sign-in still finishes.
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
