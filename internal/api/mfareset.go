package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/psi-project-007/tlpass-api/internal/reset"
	"github.com/psi-project-007/tlpass-api/internal/store"
	"github.com/psi-project-007/tlpass-api/internal/verify"
)

// MFAAdmin is what a lost MFA device needs from Cognito (TLP-008): in AWS cognito.MFA, in
// cmd/local a stand-in for the offline login.
type MFAAdmin interface {
	// CheckPassword is true only when the Auth Hash is the user's Cognito password.
	CheckPassword(ctx context.Context, userID, authHash string) (bool, error)
	// DisableMFA turns off the user's TOTP device.
	DisableMFA(ctx context.Context, userID string) error
	// Email is the user's address, for the email when a timed reset completes.
	Email(ctx context.Context, userID string) (string, error)
}

const (
	mfaResetSubject     = "Your TLPass two-step login was reset"
	mfaRequestedSubject = "A reset of your TLPass two-step login was requested"
	recoveryBlockedSubj = "Recovery key paths of your TLPass account are blocked for an hour"
)

// mfaResetBody: verifier is the recovery key verifier for the instant path; without it the
// request starts the timed reset.
type mfaResetBody struct {
	Email    string `json:"email"`
	AuthHash string `json:"authHash"`
	Verifier string `json:"verifier,omitempty"`
}

// mfaReset is POST /mfa/reset, a public route (TLP-008, TPASS-148, TPASS-150). The password
// is proven with Cognito first; an unknown email, a wrong password or a wrong recovery key
// all give the same 403 reset_refused and change nothing but the recovery key counter.
//
//   - With a verifier that matches the stored hash (SHA-256, compared in constant time), the
//     TOTP device is turned off at once, every session ends, any pending MFA reset is
//     cancelled and an email says so: 200 {"reset":"done"}. The next sign-in asks for a new
//     device. MaxRecoveryAttempts wrong keys in a row block this path for an hour (429
//     recovery_blocked) and send an email.
//   - Without one, a timed reset starts: 202 {"reset":"pending","completesAt"}. The email
//     carries the one-click cancel link; logged-in sessions see it in GET /profile. 409
//     reset_pending while one is already waiting.
func (h *Handler) mfaReset(ctx context.Context, req request) response {
	var body mfaResetBody
	if !decode(req, &body) {
		return errorResponse(http.StatusBadRequest, "invalid_reset_request")
	}
	email := strings.TrimSpace(body.Email)
	if !strings.Contains(email, "@") || len(email) > 254 || !authHash.MatchString(body.AuthHash) ||
		(body.Verifier != "" && !verifier.MatchString(body.Verifier)) {
		return errorResponse(http.StatusBadRequest, "invalid_reset_request")
	}
	if h.MFA == nil || h.Resets == nil {
		return errorResponse(http.StatusNotImplemented, "not_available")
	}
	refused := errorResponse(http.StatusForbidden, "reset_refused")
	user, err := h.Store.FindUser(ctx, EmailHash(email))
	if errors.Is(err, store.ErrNotFound) {
		return refused
	}
	if err != nil {
		return internal(err)
	}
	ok, err := h.MFA.CheckPassword(ctx, user, body.AuthHash)
	if err != nil {
		return internal(err)
	}
	if !ok {
		return refused
	}
	p, err := h.Store.GetProfile(ctx, user)
	if errors.Is(err, store.ErrNotFound) {
		return refused
	}
	if err != nil {
		return internal(err)
	}
	if body.Verifier == "" {
		return h.startMFAReset(ctx, user, email, p.PendingReset)
	}

	if p.RecoveryBlocked(h.Now()) {
		return errorResponse(http.StatusTooManyRequests, "recovery_blocked")
	}
	sum := sha256.Sum256([]byte(body.Verifier))
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(p.RecoveryVerifierHash)) != 1 {
		blocked, err := h.Store.AddRecoveryFailure(ctx, user, h.Now())
		if err != nil {
			return internal(err)
		}
		if blocked {
			h.tell(ctx, email, recoveryBlockedSubj, "Someone typed a wrong recovery key for your TLPass account 5 times. "+
				"The recovery key cannot be used for the next hour. If this was not you, change your master password.")
		}
		return refused
	}
	if err := h.Store.ResetRecoveryFailures(ctx, user); err != nil {
		return internal(err)
	}
	if p.PendingReset != nil && p.PendingReset.Type == reset.TypeMFA {
		if err := h.Resets.Cancel(ctx, user, *p.PendingReset); err != nil && !errors.Is(err, store.ErrNotFound) {
			return internal(err)
		}
	}
	if err := h.finishMFAReset(ctx, user, email); err != nil {
		return internal(err)
	}
	return jsonResponse(http.StatusOK, map[string]string{"reset": "done"})
}

// startMFAReset starts the timed reset and emails the cancel link. The reset is stored (and
// its timer set) first, marked unannounced, so the link works the moment it arrives; once the
// email is sent the mark is cleared. A signed-out owner can stop the reset only with that
// link, so when the email cannot be sent the reset is cancelled and the request fails (503
// notice_failed) and can be sent again; a reset whose mark stays (the cancel failed too) is
// dropped by its timer, never completed.
func (h *Handler) startMFAReset(ctx context.Context, user, email string, pending *store.PendingReset) response {
	if pending != nil {
		return jsonResponse(http.StatusConflict, map[string]string{"error": "reset_pending", "completesAt": pending.CompletesAt})
	}
	r, token, err := h.Resets.Prepare(user, reset.TypeMFA)
	if err != nil {
		return internal(err)
	}
	r.Unannounced = true
	err = h.Resets.Begin(ctx, user, r)
	if errors.Is(err, reset.ErrPending) {
		// Another request started one since the profile was read.
		if p, err := h.Store.GetProfile(ctx, user); err == nil && p.PendingReset != nil {
			return jsonResponse(http.StatusConflict, map[string]string{"error": "reset_pending", "completesAt": p.PendingReset.CompletesAt})
		}
		return errorResponse(http.StatusConflict, "reset_pending")
	}
	if errors.Is(err, store.ErrClosed) {
		return errorResponse(http.StatusGone, "account_closed")
	}
	if err != nil {
		return internal(err)
	}
	link := h.PortalURL + "/reset/cancel#" + user + "." + token
	text := "Someone asked to reset two-step login on your TLPass account. It completes at " + r.CompletesAt +
		" (UTC). If this was not you, cancel it now: " + link
	if err := h.notifyLink(ctx, email, mfaRequestedSubject, text, link); err != nil {
		slog.ErrorContext(ctx, "reset email not sent, reset cancelled", "error", err)
		if cerr := h.Resets.Cancel(ctx, user, r); cerr != nil && !errors.Is(cerr, store.ErrNotFound) {
			slog.ErrorContext(ctx, "unannounced reset not cancelled; its timer drops it", "error", cerr)
		}
		return errorResponse(http.StatusServiceUnavailable, "notice_failed")
	}
	err = h.Store.AnnouncePendingReset(ctx, user, r.ScheduleName)
	if errors.Is(err, store.ErrNotFound) {
		// The owner already followed the link and cancelled it.
		return jsonResponse(http.StatusAccepted, map[string]string{"reset": "pending", "completesAt": r.CompletesAt})
	}
	if err != nil {
		if cerr := h.Resets.Cancel(ctx, user, r); cerr != nil && !errors.Is(cerr, store.ErrNotFound) {
			slog.ErrorContext(ctx, "unannounced reset not cancelled; its timer drops it", "error", cerr)
		}
		return internal(fmt.Errorf("reset not marked announced: %w", err))
	}
	return jsonResponse(http.StatusAccepted, map[string]string{"reset": "pending", "completesAt": r.CompletesAt})
}

// finishMFAReset tells the user, then turns off the TOTP device and ends every session. The
// email goes first, so a reset never happens without it: when it cannot be sent nothing
// changes and the error is returned (the request fails and can be sent again; a timed reset
// is put back and tried again). Every step can run again; a failure to end the sessions
// (after retries) is returned the same way. Old sessions must not outlive a reset that a
// thief may have caused.
func (h *Handler) finishMFAReset(ctx context.Context, user, email string) error {
	text := "Two-step login on your TLPass account is being reset now. " +
		"Codes from your old authenticator stop working; the next login sets up a new one. " +
		"If this was not you, contact support at once."
	if err := h.notify(ctx, email, mfaResetSubject, text); err != nil {
		return fmt.Errorf("reset email not sent: %w", err)
	}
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
		return fmt.Errorf("sessions not ended after an MFA reset: %w", err)
	}
	return nil
}

// tell sends a notice and only logs a failure: the change it reports has already happened.
func (h *Handler) tell(ctx context.Context, email, subject, text string) {
	if err := h.notify(ctx, email, subject, text); err != nil {
		slog.ErrorContext(ctx, "notice not sent", "subject", subject, "error", err)
	}
}

// notifyLink is notify for an email with a link: the test inbox keeps the link after the
// subject, so the e2e tests can follow it (TPASS-152).
func (h *Handler) notifyLink(ctx context.Context, email, subject, text, link string) error {
	if verify.IsTestAddress(email) {
		if !h.TestInbox {
			return nil
		}
		return h.Store.PutTestNote(ctx, email, subject+" "+link, h.Now())
	}
	return h.notify(ctx, email, subject, text)
}

// cancelResetByLink is POST /reset/cancel, a public route: {"token": "<user id>.<secret>"}
// from the email link. It works once, and only while that reset is pending: 404 invalid_link
// otherwise.
func (h *Handler) cancelResetByLink(ctx context.Context, req request) response {
	var body struct {
		Token string `json:"token"`
	}
	if !decode(req, &body) || len(body.Token) > 200 {
		return errorResponse(http.StatusBadRequest, "invalid_link")
	}
	user, secret, ok := strings.Cut(body.Token, ".")
	if !ok || user == "" || secret == "" || h.Resets == nil {
		return errorResponse(http.StatusNotFound, "invalid_link")
	}
	p, err := h.Store.GetProfile(ctx, user)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return internal(err)
	}
	if err != nil || !reset.TokenMatches(p.PendingReset, secret) {
		return errorResponse(http.StatusNotFound, "invalid_link")
	}
	return h.cancelReset(ctx, user, *p.PendingReset, "invalid_link")
}

// cancelPendingReset is DELETE /profile/pending-reset: the banner's cancel button in a
// logged-in session. 404 nothing_pending when no reset waits.
func (h *Handler) cancelPendingReset(ctx context.Context, _ request, user string) response {
	p, err := h.Store.GetProfile(ctx, user)
	if errors.Is(err, store.ErrNotFound) {
		return errorResponse(http.StatusNotFound, "nothing_pending")
	}
	if err != nil {
		return internal(err)
	}
	if p.PendingReset == nil || h.Resets == nil {
		return errorResponse(http.StatusNotFound, "nothing_pending")
	}
	return h.cancelReset(ctx, user, *p.PendingReset, "nothing_pending")
}

func (h *Handler) cancelReset(ctx context.Context, user string, r store.PendingReset, gone string) response {
	err := h.Resets.Cancel(ctx, user, r)
	if errors.Is(err, store.ErrNotFound) {
		return errorResponse(http.StatusNotFound, gone)
	}
	if errors.Is(err, store.ErrFiring) {
		// The wait is over and the timer is turning MFA off now (TLP-039).
		return errorResponse(http.StatusConflict, "reset_completing")
	}
	if err != nil {
		return internal(err)
	}
	return jsonResponse(http.StatusOK, map[string]string{"cancelled": r.Type})
}

// CompleteReset runs when a reset timer fires. It completes only a reset that is still
// pending under that schedule name; a cancelled or already completed one does nothing. If
// completing fails, the reset is put back with a retry timer (RetryAfter) and the error
// returned, so Lambda's retry of the event or the retry timer can complete it; a cancel
// meanwhile deletes both timers.
func (h *Handler) CompleteReset(ctx context.Context, f reset.Fired) error {
	if h.Resets == nil || h.MFA == nil {
		return errors.New("resets are not configured")
	}
	r, claimed, err := h.Resets.Claim(ctx, f)
	if err != nil || !claimed {
		return err
	}
	switch f.Type {
	case reset.TypeMFA:
		email, err := h.MFA.Email(ctx, f.UserID)
		if err == nil {
			err = h.finishMFAReset(ctx, f.UserID, email)
		}
		if err != nil {
			if retryErr := h.Resets.Retry(ctx, f, r); retryErr != nil {
				slog.ErrorContext(ctx, "reset retry not set up", "error", retryErr)
			}
			return err
		}
		return nil
	case reset.TypeRecovery:
		// The reset is still on the profile (firing), so the Lambda's retry of the same event
		// claims it again and runs the steps once more.
		return h.readyRecovery(ctx, f.UserID, r)
	case reset.TypeStartOver:
		if err := h.readyStartOver(ctx, f.UserID); err != nil {
			// Until the profile's keys are removed (the last step) the reset can go back, so
			// the Lambda's retry runs it again.
			if restoreErr := h.Resets.Restore(ctx, f.UserID, r); restoreErr != nil {
				slog.ErrorContext(ctx, "claimed reset not restored", "error", restoreErr)
			}
			return err
		}
		return nil
	default:
		slog.ErrorContext(ctx, "unknown reset type", "type", f.Type)
		return nil
	}
}

// Invoke is the Lambda entry point for both API Gateway requests and reset timers.
func (h *Handler) Invoke(ctx context.Context, raw json.RawMessage) (any, error) {
	var ev reset.Event
	if json.Unmarshal(raw, &ev) == nil && ev.Reset != nil {
		return nil, h.CompleteReset(ctx, *ev.Reset)
	}
	var req request
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	return h.Handle(ctx, req)
}
