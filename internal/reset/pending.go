// Package reset runs the resets that wait before they complete (TLP-008, TPASS-149): a
// pending reset is stored on the profile and a one-time EventBridge Scheduler timer fires the
// API Lambda when the wait is over. Cancelling removes the record first, so a timer that fires
// late finds nothing to complete. Used by TLP-008 (mfa) and later by TLP-039 and TLP-042.
package reset

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/store"
)

// TypeMFA removes the TOTP device (TLP-008).
const TypeMFA = "mfa"

// TypeRecovery is a recovery without the authenticator (TLP-039): when its wait is over the
// TOTP device is removed and the recovery becomes ready for ReadyFor.
const TypeRecovery = "recovery"

// TypeStartOver empties an account whose master password and recovery key are both lost
// (TLP-042), when its wait is over.
const TypeStartOver = "startOver"

// ReadyFor is how long a ready recovery can be finished (TLP-039: 7 days).
const ReadyFor = 7 * 24 * time.Hour

// DefaultWait is the wait in production; dev sets RESET_WAIT (for example 2m) for the e2e tests.
const DefaultWait = 72 * time.Hour

// Timers creates and deletes one-time timers. In AWS it is EventBridge Scheduler (Scheduler).
type Timers interface {
	// Create sets a timer that delivers input to the API Lambda at the given time.
	Create(ctx context.Context, name string, at time.Time, input []byte) error
	// Delete removes a timer; one that no longer exists is not an error.
	Delete(ctx context.Context, name string) error
}

// Fired is what a timer delivers to the API Lambda.
type Fired struct {
	UserID       string `json:"userId"`
	Type         string `json:"type"`
	ScheduleName string `json:"scheduleName"`
}

// Event is the Lambda payload of a timer: {"tlpassReset": {...}}. An API Gateway request
// never has that key.
type Event struct {
	Reset *Fired `json:"tlpassReset"`
}

// Pending starts, cancels and claims pending resets.
type Pending struct {
	Store  store.Store
	Timers Timers
	Now    func() time.Time
	// Wait is how long a reset waits; 0 means DefaultWait.
	Wait time.Duration
}

func (p *Pending) wait() time.Duration {
	if p.Wait > 0 {
		return p.Wait
	}
	return DefaultWait
}

// ErrPending means a reset is already waiting for this account.
var ErrPending = store.ErrExists

// Start stores a pending reset of this type and sets its timer. It returns the record and the
// cancel token for the email link; only the token's SHA-256 is stored. A reset already
// pending gives ErrPending, an account being deleted store.ErrClosed. When the timer cannot be
// set, the record is removed again.
func (p *Pending) Start(ctx context.Context, userID, typ string) (store.PendingReset, string, error) {
	r, token, err := p.Prepare(userID, typ)
	if err != nil {
		return store.PendingReset{}, "", err
	}
	return r, token, p.Begin(ctx, userID, r)
}

// Prepare makes a reset of this type and its cancel token without storing anything, so the
// cancel email can be sent before the reset begins (a reset nobody was told about must not
// run).
func (p *Pending) Prepare(userID, typ string) (store.PendingReset, string, error) {
	secret := make([]byte, 32)
	nonce := make([]byte, 4)
	if _, err := rand.Read(secret); err != nil {
		return store.PendingReset{}, "", err
	}
	if _, err := rand.Read(nonce); err != nil {
		return store.PendingReset{}, "", err
	}
	token := base64.RawURLEncoding.EncodeToString(secret)
	now := p.Now().UTC().Truncate(time.Second)
	at := now.Add(p.wait())
	return store.PendingReset{
		Type: typ,
		// Named after the type and the user; the nonce keeps a later reset from answering to
		// an older timer.
		ScheduleName:    typ + "-" + userID + "-" + hex.EncodeToString(nonce),
		StartedAt:       now.Format(time.RFC3339),
		CompletesAt:     at.Format(time.RFC3339),
		CancelTokenHash: hashToken(token),
	}, token, nil
}

// Begin stores a prepared reset and sets its timer. A reset already pending gives
// ErrPending. When the timer cannot be set, the record is removed again.
func (p *Pending) Begin(ctx context.Context, userID string, r store.PendingReset) error {
	at, err := time.Parse(time.RFC3339, r.CompletesAt)
	if err != nil {
		return err
	}
	if err := p.Store.StartPendingReset(ctx, userID, r); err != nil {
		return err
	}
	input, _ := json.Marshal(Event{Reset: &Fired{UserID: userID, Type: r.Type, ScheduleName: r.ScheduleName}})
	if err := p.Timers.Create(ctx, r.ScheduleName, at, input); err != nil {
		if clearErr := p.Store.ClearPendingReset(ctx, userID, r.ScheduleName); clearErr != nil {
			slog.ErrorContext(ctx, "pending reset without a timer", "error", clearErr)
		}
		return err
	}
	// An account deletion that read the profile before this reset was stored cancels a timer
	// that may not exist yet. Its fence went up before that read, so a check after the timer is
	// set catches it, and the timer goes again (TLP-011).
	if closing, err := p.Store.AccountClosing(ctx, userID); err != nil || closing {
		if delErr := p.Timers.Delete(ctx, r.ScheduleName); delErr != nil {
			slog.ErrorContext(ctx, "reset timer left for a closed account", "error", delErr)
		}
		// The pending record goes too, as when the timer could not be set: the deletion may
		// already have listed it, and a later retry must not answer reset_pending.
		if clearErr := p.Store.ClearPendingReset(ctx, userID, r.ScheduleName); clearErr != nil {
			slog.ErrorContext(ctx, "pending reset left for a closed account", "error", clearErr)
		}
		if err == nil {
			err = store.ErrClosed
		}
		return err
	}
	return nil
}

// RetryAfter is how long a reset whose completion failed waits before its timer fires again.
const RetryAfter = 15 * time.Minute

// Retry sets one more timer for a claimed reset whose completion failed and puts the reset
// back with that timer's name, so completion is tried again even after the Lambda's own
// retries of the event run out, and a cancel in between deletes the retry timer too. The
// timer has its own name (the reset's timer may still exist while it runs) but carries the
// reset's schedule name. If the timer cannot be set, the reset is still put back (the
// Lambda's retry can complete it) and the timer's error returned.
func (p *Pending) Retry(ctx context.Context, f Fired, r store.PendingReset) error {
	at := p.Now().UTC().Truncate(time.Second).Add(RetryAfter)
	input, _ := json.Marshal(Event{Reset: &f})
	name := f.ScheduleName + "-r" + strconv.FormatInt(at.Unix(), 36)
	var timerErr error
	// At most one retry timer at a time: an earlier one (an event delivered again, or the retry
	// timer itself failing) is deleted first. If it cannot be deleted it stays the reset's
	// retry timer and no new one is made.
	if r.RetryTimer != "" && r.RetryTimer != name {
		if err := p.Timers.Delete(ctx, r.RetryTimer); err != nil {
			timerErr = fmt.Errorf("earlier retry timer not deleted: %w", err)
		}
	}
	if timerErr == nil {
		if timerErr = p.Timers.Create(ctx, name, at, input); timerErr == nil {
			r.RetryTimer = name
		} else {
			r.RetryTimer = ""
		}
	}
	if err := p.Restore(ctx, f.UserID, r); err != nil {
		if r.RetryTimer == name {
			// Nothing to retry: the timer would find no pending reset anyway.
			if delErr := p.Timers.Delete(ctx, name); delErr != nil {
				slog.ErrorContext(ctx, "retry timer left without a reset", "error", delErr)
			}
		}
		return fmt.Errorf("claimed reset not restored: %w", err)
	}
	return timerErr
}

// TokenMatches compares the SHA-256 of a cancel token with the stored hash in constant time.
func TokenMatches(r *store.PendingReset, token string) bool {
	return r != nil && token != "" && subtle.ConstantTimeCompare([]byte(hashToken(token)), []byte(r.CancelTokenHash)) == 1
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Cancel removes the reset's timers (its own and any retry timer), then the pending reset
// (TPASS-150 AC3). The timers go
// first: if deleting it fails, the error is returned and the reset stays pending, so the same
// cancel can be sent again. ErrNotFound when that reset is no longer pending (completed or
// cancelled); a timer already gone is not an error. store.ErrFiring when the timer has fired
// and its steps are running: too late to cancel.
func (p *Pending) Cancel(ctx context.Context, userID string, r store.PendingReset) error {
	if r.Firing {
		return store.ErrFiring
	}
	for _, name := range []string{r.ScheduleName, r.RetryTimer} {
		if name == "" {
			continue
		}
		if err := p.Timers.Delete(ctx, name); err != nil {
			return fmt.Errorf("reset timer not deleted: %w", err)
		}
	}
	return p.Store.CancelPendingReset(ctx, userID, r.ScheduleName)
}

// Claim takes a fired reset for completion: true only if the profile still holds the pending
// reset with this schedule name, which is removed in the same step (a recovery reset is marked
// firing instead), so a cancel that came first wins and a timer that fires twice completes once.
// A reset still Unannounced is removed and not claimed.
func (p *Pending) Claim(ctx context.Context, f Fired) (store.PendingReset, bool, error) {
	prof, err := p.profile(ctx, f.UserID)
	if err != nil || prof.PendingReset == nil || prof.PendingReset.ScheduleName != f.ScheduleName || prof.PendingReset.Type != f.Type ||
		prof.PendingReset.Ready {
		// A ready reset already completed its wait: a redelivered timer event does nothing.
		return store.PendingReset{}, false, err
	}
	r := *prof.PendingReset
	if f.Type == TypeRecovery {
		// A recovery reset stays on the profile, marked firing, until its ready step stores it as
		// ready; a completion or a cancel meanwhile removes it, and the ready step then stops
		// (TLP-039). A redelivered event on a firing reset runs the idempotent steps again.
		err = p.Store.FirePendingReset(ctx, f.UserID, f.ScheduleName)
		r.Firing = true
	} else {
		err = p.Store.ClearPendingReset(ctx, f.UserID, f.ScheduleName)
	}
	if errors.Is(err, store.ErrNotFound) {
		return store.PendingReset{}, false, nil
	}
	if err == nil && r.Unannounced {
		// Its cancel email was never confirmed sent: the reset is dropped, not completed.
		slog.ErrorContext(ctx, "unannounced reset dropped", "type", r.Type)
		return store.PendingReset{}, false, nil
	}
	return r, err == nil, err
}

// Restore puts back a claimed reset whose completion failed, so the Lambda's retry of the
// same event can complete it.
func (p *Pending) Restore(ctx context.Context, userID string, r store.PendingReset) error {
	return p.Store.StartPendingReset(ctx, userID, r)
}

func (p *Pending) profile(ctx context.Context, userID string) (store.Profile, error) {
	prof, err := p.Store.GetProfile(ctx, userID)
	if errors.Is(err, store.ErrNotFound) {
		return prof, nil
	}
	return prof, err
}
