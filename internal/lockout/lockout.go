// Package lockout is the sign-in lockout (TLP-005, DEC-037): the 5th wrong password inside
// 15 minutes without a successful sign-in locks sign-in for 15 minutes, asks for a human
// check before the next attempt and sends one email. Only real wrong passwords count: the
// sign-in proxy sees Cognito's answer to each password and reports the wrong ones here; the
// post-authentication trigger clears the count after a successful sign-in.
package lockout

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/store"
)

const (
	Limit  = 5
	Window = 15 * time.Minute
	Lock   = 15 * time.Minute
)

// The lock email (TLP-005 AC2). It names no address and no device.
const (
	Subject = "Your TLPass account is locked for 15 minutes"
	Text    = "There were 5 attempts to log in to your TLPass account without success, so logins are " +
		"paused for 15 minutes. After that, a short human check comes before the next attempt.\n\n" +
		"If this was not you, nothing in your vault was opened: it stays encrypted with your master password."
)

// Notify sends a notice email.
type Notify func(ctx context.Context, email, subject, text string) error

// Failed counts one wrong password for user at now. The Limit-th inside Window starts the
// lock and sends the email to email, once even when wrong passwords race. A wrong password
// while a lock runs, or for an account without a record, changes nothing. locked reports
// whether this one started the lock; a failed email is logged and the lock stays.
func Failed(ctx context.Context, s store.LoginStore, now time.Time, user, email string, notify Notify) (locked bool, err error) {
	at := now.UTC().Format(time.RFC3339)
	n, err := s.CountLogin(ctx, user, at, now.Add(-Window).UTC().Format(time.RFC3339))
	if errors.Is(err, store.ErrLocked) || errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil || n < Limit {
		return false, err
	}
	started, err := s.StartLoginLock(ctx, user, at, now.Add(Lock).UTC().Format(time.RFC3339), Limit-1)
	if err != nil || !started {
		return false, err
	}
	if notify != nil && email != "" {
		if err := notify(ctx, email, Subject, Text); err != nil {
			slog.Error("lock email not sent", "err", err)
		}
	}
	return true, nil
}
