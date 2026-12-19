package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/reset"
	"github.com/psi-project-007/tlpass-api/internal/store"
	"github.com/psi-project-007/tlpass-api/internal/verify"
)

const (
	startOverSubject        = "Your TLPass account was reset"
	startOverWaitSubject    = "A reset of your TLPass account that deletes every entry was requested"
	startOverReadySubject   = "Your TLPass account was reset: set it up again"
	startOverReadyFor       = 7 * 24 * time.Hour
	startOverDeletedNotice  = "Every entry in your TLPass account was deleted for good, and its master password, recovery key and authenticator were removed. "
	startOverNotMeNotice    = "If this was not you, someone can read your email: secure your email account and contact support at once."
	startOverRequestedTitle = "Someone asked to reset your TLPass account. A reset deletes every saved entry for good. "
)

// startOverReady: the account was emptied after a start-over's wait, and can be set up again
// with the email code alone until StartOverReadyUntil (TLP-042).
func startOverReady(r store.Recovery, now time.Time) bool {
	until, err := time.Parse(time.RFC3339, r.StartOverReadyUntil)
	return err == nil && now.Before(until)
}

// recoveryStartOver is POST /recovery/start-over {email, code, mfaCode?} (TLP-042, TPASS-233):
// the master password and the recovery key are both lost. After the emailed code:
//
//   - with mfaCode (proven like TLP-038: a temporary password and the TOTP challenge), the
//     account is emptied at once: 200 {reset: "done", recoveryToken};
//   - without it, a startOver reset waits (72 hours; dev RESET_WAIT) with an emailed cancel
//     link and the banner on signed-in sessions: 202 {completesAt}; 409 reset_pending;
//   - once that wait is over and the account was emptied, the code alone gives the token.
//
// The token finishes the start-over at POST /recovery/complete {recoveryToken, authHash}, which
// sets only the new Auth Hash. Then the usual login sets up a new authenticator and a fresh
// vault (POST /profile), new keys and a new recovery key.
func (h *Handler) recoveryStartOver(ctx context.Context, req request) response {
	var body struct {
		Email   string `json:"email"`
		Code    string `json:"code"`
		MFACode string `json:"mfaCode,omitempty"`
	}
	if !decode(req, &body) || !validEmail(body.Email) || !codeFormat.MatchString(body.Code) ||
		(body.MFACode != "" && !codeFormat.MatchString(body.MFACode)) {
		return errorResponse(http.StatusBadRequest, "invalid_request")
	}
	if h.Resets == nil || h.MFA == nil || h.Recovery == nil {
		return errorResponse(http.StatusNotImplemented, "not_available")
	}
	email := strings.TrimSpace(body.Email)
	user, r, res := h.checkRecoveryCode(ctx, email, body.Code)
	if res != nil {
		return *res
	}
	now := h.Now().UTC()
	if startOverReady(r, now) {
		return h.startOverToken(ctx, user, r)
	}
	p, err := h.Store.GetProfile(ctx, user)
	if errors.Is(err, store.ErrNotFound) {
		return errorResponse(http.StatusBadRequest, "invalid_code")
	}
	if err != nil {
		return internal(err)
	}

	if body.MFACode == "" {
		pending, token, err := h.Resets.Start(ctx, user, reset.TypeStartOver)
		if errors.Is(err, reset.ErrPending) {
			return jsonResponse(http.StatusConflict, map[string]string{"error": "reset_pending", "completesAt": p.PendingReset.CompletesAt})
		}
		if err != nil {
			return internal(err)
		}
		used := r
		used.CodeHash = ""
		if err := h.Store.PutRecovery(ctx, user, r.Version, used); err != nil && !errors.Is(err, store.ErrConflict) {
			slog.ErrorContext(ctx, "start-over code not used up", "error", err)
		}
		link := h.PortalURL + "/reset/cancel#" + user + "." + token
		h.tellLink(ctx, email, startOverWaitSubject, startOverRequestedTitle+"It happens at "+pending.CompletesAt+
			" (UTC). If this was not you, cancel it now: "+link, link)
		return jsonResponse(http.StatusAccepted, map[string]string{"completesAt": pending.CompletesAt})
	}

	if r.MFAAttempts >= maxRecoveryTries {
		return errorResponse(http.StatusTooManyRequests, "mfa_locked")
	}
	ok, err := h.Recovery.ProveMFA(ctx, user, body.MFACode)
	if errors.Is(err, ErrNoMFADevice) {
		return errorResponse(http.StatusConflict, "no_mfa_device")
	}
	if err != nil {
		return internal(err)
	}
	if !ok {
		next := r
		next.MFAAttempts++
		if err := h.Store.PutRecovery(ctx, user, r.Version, next); err != nil && !errors.Is(err, store.ErrConflict) {
			return internal(err)
		}
		if next.MFAAttempts >= maxRecoveryTries {
			return errorResponse(http.StatusTooManyRequests, "mfa_locked")
		}
		return errorResponse(http.StatusBadRequest, "invalid_mfa_code")
	}
	if p.PendingReset != nil {
		if err := h.Resets.Cancel(ctx, user, *p.PendingReset); err != nil && !errors.Is(err, store.ErrNotFound) {
			return internal(err)
		}
	}
	if err := h.runStartOver(ctx, user); err != nil {
		return internal(err)
	}
	h.tell(ctx, email, startOverSubject, startOverDeletedNotice+"Log in with your new master password to set the account up again. "+startOverNotMeNotice)
	return h.startOverToken(ctx, user, r)
}

// startOverToken replaces the attempt with a token that finishes the start-over.
func (h *Handler) startOverToken(ctx context.Context, user string, r store.Recovery) response {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return internal(err)
	}
	token := base64.RawURLEncoding.EncodeToString(secret)
	now := h.Now().UTC()
	next := store.Recovery{
		EmailHash: r.EmailHash, SentAt: r.SentAt, TokenHash: verify.Hash(token),
		TokenExpiresAt: now.Add(recoveryTokenTTL).Format(time.RFC3339), TTL: store.RecoveryTTL(now),
		MFAProven: true, StartOver: true, StartOverReadyUntil: r.StartOverReadyUntil,
	}
	if err := h.Store.PutRecovery(ctx, user, r.Version, next); errors.Is(err, store.ErrConflict) {
		return errorResponse(http.StatusBadRequest, "invalid_code")
	} else if err != nil {
		return internal(err)
	}
	return jsonResponse(http.StatusOK, map[string]string{"reset": "done", "recoveryToken": user + "." + token})
}

// runStartOver empties the account (TPASS-233 AC3): TOTP off and every session ended first,
// then every entry deleted and the profile's keys removed, so a failure before the last step
// leaves the vault as it was and the whole run can go again.
func (h *Handler) runStartOver(ctx context.Context, user string) error {
	if err := h.MFA.DisableMFA(ctx, user); err != nil {
		return err
	}
	var err error
	for try := 0; try < 3; try++ {
		if err = h.deleteOtherSessions(ctx, user, ""); err == nil {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("sessions not ended for a start-over: %w", err)
	}
	return h.Store.StartOver(ctx, user)
}

// readyStartOver runs a claimed startOver reset when its timer fires: the account is emptied,
// the RECOVERY record says the email code alone can finish it for 7 days, and the email says so.
func (h *Handler) readyStartOver(ctx context.Context, user string) error {
	if err := h.runStartOver(ctx, user); err != nil {
		return err
	}
	now := h.Now().UTC()
	until := now.Add(startOverReadyFor)
	for try := 0; ; try++ {
		r, err := h.Store.GetRecovery(ctx, user)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		next := store.Recovery{EmailHash: r.EmailHash, SentAt: r.SentAt, StartOverReadyUntil: until.Format(time.RFC3339), TTL: until.Unix()}
		err = h.Store.PutRecovery(ctx, user, r.Version, next)
		if err == nil {
			break
		}
		if !errors.Is(err, store.ErrConflict) || try == 2 {
			return err
		}
	}
	email, err := h.MFA.Email(ctx, user)
	if err != nil || email == "" {
		slog.ErrorContext(ctx, "start-over email has no address", "error", err)
		return nil
	}
	link := h.PortalURL + "/recover"
	h.tellLink(ctx, email, startOverReadySubject, startOverDeletedNotice+"Within 7 days, set the account up again here with an email code: "+
		link+" "+startOverNotMeNotice, link)
	return nil
}

// completeStartOver sets the new master password's Auth Hash on the emptied account (TLP-042)
// and uses up the token. The new vault comes from the usual first login (POST /profile).
func (h *Handler) completeStartOver(ctx context.Context, user string, r store.Recovery, authHash string) response {
	if p, err := h.Store.GetProfile(ctx, user); err == nil && p.Slots.Master != "" {
		// A vault was set up again since: the token no longer applies.
		return errorResponse(http.StatusForbidden, "invalid_token")
	}
	if err := h.Passwords.SetPassword(ctx, user, authHash); err != nil {
		return internal(err)
	}
	if err := h.Store.DeleteRecovery(ctx, user, r.Version); err != nil && !errors.Is(err, store.ErrConflict) {
		return internal(err)
	}
	return response{StatusCode: http.StatusNoContent, Headers: headers}
}
