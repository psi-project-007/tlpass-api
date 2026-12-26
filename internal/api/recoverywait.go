package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/reset"
	"github.com/psi-project-007/tlpass-api/internal/store"
)

const (
	recoveryWaitSubject  = "A recovery of your TLPass account without its authenticator was requested"
	recoveryReadySubject = "You can finish the recovery of your TLPass account"
)

// recoveryRequestWait is POST /recovery/request-wait {recoveryToken} (TLP-039, TPASS-226): the
// email code and the recovery key are proven, the authenticator is lost too. A recovery reset
// starts with the shared timer (72 hours; dev RESET_WAIT), the email carries the one-click cancel
// link, and signed-in sessions see it in GET /profile. The token is used up once the email is
// sent; if it cannot be sent the reset is cancelled and 500 keeps the token. 202 {completesAt};
// 409 reset_pending while any reset waits.
func (h *Handler) recoveryRequestWait(ctx context.Context, req request) response {
	var body struct {
		RecoveryToken string `json:"recoveryToken"`
	}
	if !decode(req, &body) || len(body.RecoveryToken) > 200 {
		return errorResponse(http.StatusBadRequest, "invalid_request")
	}
	if h.Resets == nil || h.MFA == nil {
		return errorResponse(http.StatusNotImplemented, "not_available")
	}
	user, r, res := h.recoveryAttempt(ctx, body.RecoveryToken)
	if res != nil {
		return *res
	}
	// A completion that claimed this token keeps it to finish; a wait must not use it up.
	if completionClaimed(r, h.Now()) {
		return errorResponse(http.StatusConflict, "recovery_in_progress")
	}
	if r.StartOver {
		// A start-over token only sets the new master password (TLP-042).
		return errorResponse(http.StatusForbidden, "invalid_token")
	}
	// A ready recovery that ran out of time no longer counts as a pending reset.
	if p, err := h.Store.GetProfile(ctx, user); err == nil && p.PendingReset != nil && p.PendingReset.Ready &&
		!p.PendingReset.ReadyRecovery(h.Now()) {
		if err := h.Store.ClearPendingReset(ctx, user, p.PendingReset.ScheduleName); err != nil && !errors.Is(err, store.ErrNotFound) {
			return internal(err)
		}
	}
	email, err := h.MFA.Email(ctx, user)
	if err != nil || email == "" {
		return internal(fmt.Errorf("no email for a recovery wait: %w", err))
	}
	pending, token, err := h.Resets.Start(ctx, user, reset.TypeRecovery)
	if errors.Is(err, reset.ErrPending) {
		if p, err := h.Store.GetProfile(ctx, user); err == nil && p.PendingReset != nil {
			return jsonResponse(http.StatusConflict, map[string]string{"error": "reset_pending", "completesAt": p.PendingReset.CompletesAt})
		}
		return errorResponse(http.StatusConflict, "reset_pending")
	}
	if err != nil {
		return internal(err)
	}
	link := h.PortalURL + "/reset/cancel#" + user + "." + token
	text := "Someone asked to recover your TLPass account without its authenticator, using its recovery key. " +
		"It completes at " + pending.CompletesAt + " (UTC). If this was not you, cancel it now: " + link
	if err := h.notifyLink(ctx, email, recoveryWaitSubject, text, link); err != nil {
		// Without the cancel email the owner might never hear of it: the reset stops and the
		// token stays, so the same request can be tried again.
		if cerr := h.Resets.Cancel(ctx, user, pending); cerr != nil {
			slog.ErrorContext(ctx, "recovery wait not stopped after a failed email", "error", cerr)
		}
		return internal(fmt.Errorf("recovery wait email not sent: %w", err))
	}
	// Using up the token is part of accepting: a token left valid could start the wait again
	// after the owner cancels it. If it cannot be removed the reset stops and 500 lets the same
	// request run again.
	if err := h.useUpRecoveryToken(ctx, body.RecoveryToken, user, r); err != nil {
		if cerr := h.Resets.Cancel(ctx, user, pending); cerr != nil {
			slog.ErrorContext(ctx, "recovery wait not stopped after the token stayed", "error", cerr)
		}
		if errors.Is(err, errCompletionClaimed) {
			return errorResponse(http.StatusConflict, "recovery_in_progress")
		}
		if errors.Is(err, errTokenGone) {
			return errorResponse(http.StatusForbidden, "invalid_token")
		}
		return internal(fmt.Errorf("recovery token not used up: %w", err))
	}
	return jsonResponse(http.StatusAccepted, map[string]string{"completesAt": pending.CompletesAt})
}

// readyRecovery completes the wait of a claimed (firing) recovery reset (TPASS-227): the TOTP
// device is removed (old codes stop working), every session ends, and the reset is marked ready
// for reset.ReadyFor, so the email code and recovery key release the recovery slot without MFA.
// An email says the recovery can be finished.
func (h *Handler) readyRecovery(ctx context.Context, user string, r store.PendingReset) error {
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
		return fmt.Errorf("sessions not ended for a ready recovery: %w", err)
	}
	// Only the firing reset turns ready: if a completion or a cancel removed it meanwhile, the
	// recovery is over and nothing may skip MFA again.
	err = h.Store.ReadyPendingReset(ctx, user, r.ScheduleName, h.Now().UTC().Add(reset.ReadyFor).Format(time.RFC3339))
	if errors.Is(err, store.ErrNotFound) {
		slog.InfoContext(ctx, "recovery reset ended while it fired")
		return nil
	}
	if err != nil {
		return err
	}
	email, err := h.MFA.Email(ctx, user)
	if err != nil || email == "" {
		slog.ErrorContext(ctx, "ready recovery email has no address", "error", err)
		return nil
	}
	link := h.PortalURL + "/recover"
	h.tellLink(ctx, email, recoveryReadySubject, "The wait is over: you can finish the recovery of your TLPass account "+
		"within 7 days. Your old authenticator no longer works. Finish it here with your email code and recovery key: "+link, link)
	return nil
}

// tellLink is notifyLink that only logs a failure.
func (h *Handler) tellLink(ctx context.Context, email, subject, text, link string) {
	if err := h.notifyLink(ctx, email, subject, text, link); err != nil {
		slog.ErrorContext(ctx, "notice not sent", "subject", subject, "error", err)
	}
}

// errCompletionClaimed: a recovery completion claimed the token, so it is not used up here.
var errCompletionClaimed = errors.New("recovery completion claimed the token")

// errTokenGone: another request used the token up (a completion), or it was replaced or ended
// (a new code, a new recovery key), after this request checked it. The wait was not
// authorized by a live token, so it must not go on.
var errTokenGone = errors.New("recovery token used up by another request")

// useUpRecoveryToken deletes the recovery record that holds token. When the record changed
// since it was read, it is read again: a record that still holds the token is deleted at its
// new version, unless a completion has claimed it meanwhile (errCompletionClaimed: that
// completion keeps it); one that no longer does gives errTokenGone.
func (h *Handler) useUpRecoveryToken(ctx context.Context, token, user string, r store.Recovery) error {
	for try := 0; try < 3; try++ {
		if completionClaimed(r, h.Now()) {
			return errCompletionClaimed
		}
		err := h.Store.DeleteRecovery(ctx, user, r.Version)
		if err == nil {
			return nil
		}
		if errors.Is(err, store.ErrNotFound) {
			return errTokenGone
		}
		if !errors.Is(err, store.ErrConflict) {
			return err
		}
		var res *response
		if _, r, res = h.recoveryAttempt(ctx, token); res != nil {
			if res.StatusCode >= 500 {
				return errors.New("recovery record not read")
			}
			return errTokenGone
		}
	}
	return errors.New("recovery record kept changing")
}
