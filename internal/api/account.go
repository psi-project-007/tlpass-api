package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/psi-project-007/tlpass-api/internal/store"
)

// TLP-011: delete my account.

const accountDeletedSubject = "Your TLPass account was deleted"

const accountDeletedText = "Your TLPass account and everything in it were deleted at your request: " +
	"your entries, settings, sessions and known devices. Backups that still contain this data are " +
	"removed within 30 days. You can sign up again with this email at any time.\n\n" +
	"If you did not ask for this, contact support at once."

// AccountAdmin deletes the Cognito user (TLP-011).
type AccountAdmin interface {
	DeleteUser(ctx context.Context, userID string) error
}

// deleteAccount is DELETE /account (TLP-011, TPASS-158). It needs a sign-in with MFA in the
// last 5 minutes (403 reauth_required), unless a deletion already started: its fence is the
// proof that the user asked, and the asking session is kept until the end, so a retry after a
// failure can finish the job however long the store was down. In order: the account is
// fenced (no new sign-in, entry or reset timer), any pending reset's timer is cancelled,
// every record but the sessions is deleted (items, profile, devices, the email's prelogin
// record), the confirmation email is sent, the Cognito user is deleted, and last the
// sessions, so the sign-in that asked can send the request again after any failure and
// finish the job. 204 when done.
func (h *Handler) deleteAccount(ctx context.Context, req request, user string) response {
	if h.Users == nil {
		return errorResponse(http.StatusNotImplemented, "not_configured")
	}
	if !h.recentSignIn(req) {
		closing, err := h.Store.AccountClosing(ctx, user)
		if err != nil {
			return internal(err)
		}
		if !closing {
			return errorResponse(http.StatusForbidden, "reauth_required")
		}
	}
	email := claim(req, "email")
	if email == "" {
		return errorResponse(http.StatusBadRequest, "no_email")
	}
	if err := h.finishDelete(ctx, user, email, claim(req, "origin_jti")); err != nil {
		return internal(err)
	}
	return response{StatusCode: http.StatusNoContent, Headers: headers}
}

// finishDelete does the deletion; mine is the asking sign-in's session, which is deleted only
// after every other session, so a failure part-way leaves it able to send the request again.
func (h *Handler) finishDelete(ctx context.Context, user, email, mine string) error {
	// The fence goes up before the profile is read: a reset that starts after it fails, and one
	// stored before it is in the profile read here (its timer is checked again in reset.Start).
	if err := h.Store.CloseAccount(ctx, user); err != nil {
		return fmt.Errorf("account not fenced: %w", err)
	}
	p, err := h.Store.GetProfile(ctx, user)
	switch {
	case errors.Is(err, store.ErrNotFound): // no vault yet, or a retry after the data went
	case err != nil:
		return err
	case p.PendingReset != nil && h.Resets != nil:
		// A firing reset is not cancelled: its steps find the account gone.
		if err := h.Resets.Cancel(ctx, user, *p.PendingReset); err != nil && !errors.Is(err, store.ErrNotFound) && !errors.Is(err, store.ErrFiring) {
			return fmt.Errorf("pending reset not cancelled: %w", err)
		}
	}
	if err := h.Store.DeleteAccountData(ctx, user, store.EmailHash(email)); err != nil {
		return fmt.Errorf("account data not deleted: %w", err)
	}
	// The email goes before the Cognito user, as the ticket asks; a failure is retried once,
	// then logged, since the deletion itself must go on.
	if h.notifyText(ctx, email, accountDeletedSubject, accountDeletedText) != nil {
		h.tell(ctx, email, accountDeletedSubject, accountDeletedText)
	}
	if err := h.Users.DeleteUser(ctx, user); err != nil {
		return fmt.Errorf("cognito user not deleted: %w", err)
	}
	for try := 0; ; try++ {
		err := h.deleteOtherSessions(ctx, user, mine)
		if err == nil {
			break
		}
		if try == 2 {
			slog.ErrorContext(ctx, "account deleted, sessions left", "error", err)
			return fmt.Errorf("sessions not deleted: %w", err)
		}
	}
	if mine == "" {
		return nil
	}
	if err := h.Store.DeleteSession(ctx, user, mine); err != nil && !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("asking session not deleted: %w", err)
	}
	return nil
}
