// Package session records sign-ins and checks, on every authenticated request, that the
// caller's session still exists (TLP-004, TLP-009). Deleting the record ends the session.
package session

import (
	"context"
	"errors"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/store"
)

// Lifetime matches the refresh token: 7 days (TLP-013).
const Lifetime = 7 * 24 * time.Hour

// touchEvery limits lastActiveAt writes to one a minute per session.
const touchEvery = time.Minute

// ErrEnded means the session record is gone or past its expiry; the caller gets 401.
var ErrEnded = errors.New("session ended")

// Check reads the one session item for this sign-in and refreshes lastActiveAt at most
// once a minute. sessionID is the token's origin_jti claim, which stays the same across
// token refreshes of one sign-in.
func Check(ctx context.Context, s store.Store, now time.Time, userID, sessionID string) error {
	if userID == "" || sessionID == "" {
		return ErrEnded
	}
	rec, err := s.GetSession(ctx, userID, sessionID)
	if errors.Is(err, store.ErrNotFound) {
		return ErrEnded
	}
	if err != nil {
		return err
	}
	// DynamoDB TTL deletes expired items late, so the expiry is checked here too.
	if exp, err := time.Parse(time.RFC3339, rec.ExpiresAt); err != nil || !now.Before(exp) {
		return ErrEnded
	}
	last, err := time.Parse(time.RFC3339, rec.LastActiveAt)
	if err != nil || now.Sub(last) >= touchEvery {
		err := s.TouchSession(ctx, userID, sessionID, now.UTC().Format(time.RFC3339))
		if errors.Is(err, store.ErrNotFound) {
			return ErrEnded
		}
		return err
	}
	return nil
}

// New builds the record for a sign-in that starts now.
func New(sessionID, userAgent, location string, now time.Time) store.Session {
	device, browser := ParseUserAgent(userAgent)
	at := now.UTC().Format(time.RFC3339)
	exp := now.Add(Lifetime).UTC()
	if location == "" {
		location = "Unknown"
	}
	return store.Session{
		ID: sessionID, Device: device, Browser: browser, Location: location,
		CreatedAt: at, LastActiveAt: at, ExpiresAt: exp.Format(time.RFC3339), TTL: exp.Unix(),
	}
}
