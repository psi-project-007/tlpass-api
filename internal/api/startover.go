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
	if startOverReady(r, now) && leaseLive(r.EmptyingUntil, now) {
		// The timer (or an MFA-proven request) is emptying the account right now.
		return errorResponse(http.StatusConflict, "start_over_in_progress")
	}
	if startOverReady(r, now) {
		// The reset was allowed (MFA proven or the wait over). The token replaces this attempt
		// first, at the version read: of two requests with the same code only one goes on, and
		// one whose attempt was used meanwhile (its token may since have set up a fresh vault)
		// stops before it empties anything. Then emptying is finished if it was cut short; a
		// failure there answers 500, and a new email code runs it again (the marker stays).
		token, res := h.issueStartOverToken(ctx, user, r)
		if res != nil {
			return *res
		}
		if res := h.finishStartOver(ctx, user); res != nil {
			return *res
		}
		return startOverDone(user, token)
	}
	_, err := h.Store.GetProfile(ctx, user)
	if errors.Is(err, store.ErrNotFound) {
		return errorResponse(http.StatusBadRequest, "invalid_code")
	}
	if err != nil {
		return internal(err)
	}

	if body.MFACode == "" {
		return h.startOverWait(ctx, user, email, r)
	}

	if r.MFAAttempts >= maxRecoveryTries {
		return errorResponse(http.StatusTooManyRequests, "mfa_locked")
	}
	// ProveMFA gives Cognito a temporary password, which a later step cannot undo. As in
	// /recovery/mfa, one request at a time claims the attempt first (counted up front, with a
	// short lease), so a parallel or delayed one is refused before it touches Cognito.
	if mfaClaimLive(r, now) {
		return errorResponse(http.StatusConflict, "mfa_in_progress")
	}
	claimed := r
	claimed.MFAAttempts++
	claimed.MFAClaimUntil = now.Add(mfaClaimLease).Format(time.RFC3339)
	if err := h.Store.PutRecovery(ctx, user, r.Version, claimed); errors.Is(err, store.ErrConflict) {
		return errorResponse(http.StatusConflict, "mfa_in_progress")
	} else if err != nil {
		return internal(err)
	}
	claimed.Version = r.Version + 1
	ok, err := h.Recovery.ProveMFA(ctx, user, body.MFACode)
	next := claimed
	next.MFAClaimUntil = ""
	if ok || err != nil {
		next.MFAAttempts = r.MFAAttempts // only a wrong code counts
	}
	if perr := h.Store.PutRecovery(ctx, user, claimed.Version, next); errors.Is(perr, store.ErrConflict) {
		return errorResponse(http.StatusBadRequest, "invalid_code")
	} else if perr != nil {
		return internal(perr)
	}
	if errors.Is(err, ErrNoMFADevice) {
		return errorResponse(http.StatusConflict, "no_mfa_device")
	}
	if err != nil {
		return internal(err)
	}
	if !ok {
		if next.MFAAttempts >= maxRecoveryTries {
			return errorResponse(http.StatusTooManyRequests, "mfa_locked")
		}
		return errorResponse(http.StatusBadRequest, "invalid_mfa_code")
	}
	// The ready marker goes first: if the response is lost, the token runs out or a step below
	// fails, a new email code finishes the start-over for 7 days.
	r, err = h.markStartOverReady(ctx, user, false)
	if err != nil {
		return internal(err)
	}
	if res := h.finishStartOver(ctx, user); res != nil {
		h.releaseEmptying(ctx, user)
		return *res
	}
	h.tell(ctx, email, startOverSubject, startOverDeletedNotice+"Log in with your new master password to set the account up again. "+startOverNotMeNotice)
	token, res := h.issueStartOverToken(ctx, user, r)
	if res != nil {
		return *res
	}
	return startOverDone(user, token)
}

func startOverDone(user, token string) response {
	return jsonResponse(http.StatusOK, map[string]string{"reset": "done", "recoveryToken": user + "." + token})
}

// issueStartOverToken replaces the attempt r (at its version) with a token that finishes the
// start-over; 400 invalid_code when another request changed the attempt first.
func (h *Handler) issueStartOverToken(ctx context.Context, user string, r store.Recovery) (string, *response) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		res := internal(err)
		return "", &res
	}
	token := base64.RawURLEncoding.EncodeToString(secret)
	now := h.Now().UTC()
	next := store.Recovery{
		EmailHash: r.EmailHash, SentAt: r.SentAt, TokenHash: verify.Hash(token),
		TokenExpiresAt: now.Add(recoveryTokenTTL).Format(time.RFC3339), TTL: max(store.RecoveryTTL(now), readyTTL(r)),
		MFAProven: true, StartOver: true, StartOverReadyUntil: r.StartOverReadyUntil,
	}
	if err := h.Store.PutRecovery(ctx, user, r.Version, next); errors.Is(err, store.ErrConflict) {
		res := errorResponse(http.StatusBadRequest, "invalid_code")
		return "", &res
	} else if err != nil {
		res := internal(err)
		return "", &res
	}
	return token, nil
}

// startOverWait starts the timed start-over (no authenticator). As for /recovery/request-wait,
// the warning email with the cancel link and using up the email code are both part of
// accepting: if the email cannot be sent, or the code cannot be made unusable, the reset is
// cancelled and 500 keeps the code for the same request to try again. A code left usable
// could schedule the reset again after the owner cancels it.
func (h *Handler) startOverWait(ctx context.Context, user, email string, r store.Recovery) response {
	pending, token, err := h.Resets.Start(ctx, user, reset.TypeStartOver)
	if errors.Is(err, reset.ErrPending) {
		// Another request may have started it since the profile was read.
		if p, err := h.Store.GetProfile(ctx, user); err == nil && p.PendingReset != nil {
			return jsonResponse(http.StatusConflict, map[string]string{"error": "reset_pending", "completesAt": p.PendingReset.CompletesAt})
		}
		return errorResponse(http.StatusConflict, "reset_pending")
	}
	if err != nil {
		return internal(err)
	}
	stop := func(why string, err error) response {
		if cerr := h.Resets.Cancel(ctx, user, pending); cerr != nil {
			slog.ErrorContext(ctx, "start-over wait not stopped", "after", why, "error", cerr)
		}
		return internal(fmt.Errorf("%s: %w", why, err))
	}
	link := h.PortalURL + "/reset/cancel#" + user + "." + token
	if err := h.notifyLink(ctx, email, startOverWaitSubject, startOverRequestedTitle+"It happens at "+pending.CompletesAt+
		" (UTC). If this was not you, cancel it now: "+link, link); err != nil {
		return stop("start-over warning email not sent", err)
	}
	if err := h.useUpCode(ctx, user, r); err != nil {
		return stop("start-over code not used up", err)
	}
	return jsonResponse(http.StatusAccepted, map[string]string{"completesAt": pending.CompletesAt})
}

// useUpCode removes the email code r holds. When the record changed since it was read (a
// parallel wrong code, say), it is read again: a record that no longer holds that code is fine;
// one that still does is written again at its new version.
func (h *Handler) useUpCode(ctx context.Context, user string, r store.Recovery) error {
	code := r.CodeHash
	for try := 0; try < 5; try++ {
		used := r
		used.CodeHash = ""
		err := h.Store.PutRecovery(ctx, user, r.Version, used)
		if err == nil {
			return nil
		}
		if !errors.Is(err, store.ErrConflict) {
			return err
		}
		if r, err = h.Store.GetRecovery(ctx, user); errors.Is(err, store.ErrNotFound) {
			return nil
		} else if err != nil {
			return err
		}
		if r.CodeHash != code {
			return nil
		}
	}
	return errors.New("recovery record kept changing")
}

// markStartOverReady stores in the RECOVERY record that the email code alone may finish a
// start-over for startOverReadyFor (TLP-042). It is written before the account is emptied, so
// every later failure can be finished from a new email code. The same write takes the
// emptying lease (EmptyingUntil): until the caller has emptied the account and released it
// (or the lease runs out), an email code is refused rather than set up a fresh vault the
// emptying would delete. fresh drops the rest of the record (a running recovery attempt or
// token). It returns the record as stored.
func (h *Handler) markStartOverReady(ctx context.Context, user string, fresh bool) (store.Recovery, error) {
	until := h.Now().UTC().Add(startOverReadyFor)
	for try := 0; ; try++ {
		r, err := h.Store.GetRecovery(ctx, user)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return store.Recovery{}, err
		}
		next := r
		if fresh {
			next = store.Recovery{EmailHash: r.EmailHash, SentAt: r.SentAt}
		}
		next.StartOverReadyUntil = until.Format(time.RFC3339)
		next.EmptyingUntil = h.Now().UTC().Add(emptyingLease).Format(time.RFC3339)
		next.TTL = max(next.TTL, until.Unix())
		err = h.Store.PutRecovery(ctx, user, r.Version, next)
		if err == nil {
			return h.Store.GetRecovery(ctx, user)
		}
		if !errors.Is(err, store.ErrConflict) || try == 2 {
			return store.Recovery{}, err
		}
	}
}

// emptyingLease bounds the emptying lease, like mfaClaimLease: longer than the API Lambda's
// limit, so it outlives the run that holds it.
const emptyingLease = mfaClaimLease

// releaseEmptying gives the emptying lease back once the account is emptied, so an email code
// finishes the start-over at once. A failure only means the code waits for the lease to end.
func (h *Handler) releaseEmptying(ctx context.Context, user string) {
	for try := 0; try < 3; try++ {
		r, err := h.Store.GetRecovery(ctx, user)
		if err != nil || r.EmptyingUntil == "" {
			return
		}
		next := r
		next.EmptyingUntil = ""
		if err = h.Store.PutRecovery(ctx, user, r.Version, next); err == nil || !errors.Is(err, store.ErrConflict) {
			if err != nil {
				slog.ErrorContext(ctx, "emptying lease not given back", "error", err)
			}
			return
		}
	}
}

// finishStartOver empties the account unless that is done already: any pending reset is
// cancelled and runStartOver runs. A profile without a master slot is already emptied.
func (h *Handler) finishStartOver(ctx context.Context, user string) *response {
	p, err := h.Store.GetProfile(ctx, user)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		res := internal(err)
		return &res
	}
	if p.Slots.Master == "" && p.PendingReset == nil {
		return nil
	}
	if p.PendingReset != nil {
		if err := h.Resets.Cancel(ctx, user, *p.PendingReset); err != nil && !errors.Is(err, store.ErrNotFound) {
			res := internal(err)
			return &res
		}
	}
	if err := h.runStartOver(ctx, user); errors.Is(err, store.ErrExists) {
		res := errorResponse(http.StatusConflict, "change_in_progress")
		return &res
	} else if err != nil {
		res := internal(err)
		return &res
	}
	return nil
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
	// A master password change that is still running could write or roll back Cognito after
	// the new password is set: the start-over waits for it (409 change_in_progress, or the
	// timer's retry) instead of removing its slot.
	return h.Store.StartOver(ctx, user, h.Now().UTC().Add(-changeStale).Format(time.RFC3339Nano))
}

// readyStartOver runs a claimed startOver reset when its timer fires: the account is emptied,
// the RECOVERY record says the email code alone can finish it for 7 days, and the email says so.
//
// The marker is written first: while the vault is still there, a failure leaves the claimed
// reset restorable for the retry, and once the marker exists an email code also finishes it.
func (h *Handler) readyStartOver(ctx context.Context, user string) error {
	if _, err := h.markStartOverReady(ctx, user, true); err != nil {
		return err
	}
	// Done or failed, this run no longer empties anything: an email code may go on.
	err := h.runStartOver(ctx, user)
	h.releaseEmptying(ctx, user)
	if err != nil {
		return err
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

// completeStartOver sets the new master password's Auth Hash on the emptied account (TLP-042),
// ends every session and uses up the token. The new vault comes from the usual first login (POST /profile).
func (h *Handler) completeStartOver(ctx context.Context, token, user string, r store.Recovery, authHash string) response {
	if p, err := h.Store.GetProfile(ctx, user); err == nil && p.Slots.Master != "" {
		// A vault was set up again since: the token no longer applies.
		return errorResponse(http.StatusForbidden, "invalid_token")
	}
	// The first request binds the token to its password before Cognito changes: another
	// request with a different password is refused (409), the same one may retry.
	r, res := h.claimCompletion(ctx, token, r, verify.Hash("start-over|"+authHash))
	if res != nil {
		return *res
	}
	if err := h.Passwords.SetPassword(ctx, user, authHash); err != nil {
		h.releaseCompletion(ctx, user, r)
		return internal(err)
	}
	// The old password still worked until the line above, so a sign-in made with it during
	// the ready window ends here, before the token is used up: a failure keeps the token for
	// the same request to try again.
	var err error
	for try := 0; try < 3; try++ {
		if err = h.deleteOtherSessions(ctx, user, ""); err == nil {
			break
		}
	}
	if err != nil {
		h.releaseCompletion(ctx, user, r)
		return internal(fmt.Errorf("sessions not ended for a start-over: %w", err))
	}
	// This request holds the completion lease, so the record is still at the version it wrote.
	if err := h.Store.DeleteRecovery(ctx, user, r.Version); err != nil {
		h.releaseCompletion(ctx, user, r)
		return internal(err)
	}
	return response{StatusCode: http.StatusNoContent, Headers: headers}
}

// readyTTL keeps a record with a start-over ready marker until the marker ends, so DynamoDB
// does not remove it inside the 7 days (0 without a marker).
func readyTTL(r store.Recovery) int64 {
	until, err := time.Parse(time.RFC3339, r.StartOverReadyUntil)
	if err != nil {
		return 0
	}
	return until.Unix()
}
