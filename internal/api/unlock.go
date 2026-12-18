package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/psi-project-007/tlpass-api/internal/store"
)

// MaxWrongUnlocks is how many wrong master passwords in a row on the unlock screen end the
// session (TLP-018).
const MaxWrongUnlocks = 5

const (
	wrongUnlockSubject = "TLPass logged you out after wrong master passwords"
	wrongUnlockText    = "Someone entered a wrong master password 5 times in a row on the TLPass unlock screen, " +
		"so that browser was logged out. Logging in again needs your master password and authenticator code.\n\n" +
		"If this was not you, change your master password and check your active sessions in Settings."
)

// unlockResult is the answer to POST /unlock/failed.
type unlockResult struct {
	AttemptsLeft int  `json:"attemptsLeft"`
	Ended        bool `json:"ended"`
}

// unlockFailed counts one wrong master password on the unlock screen (POST /unlock/failed,
// TLP-018). The count is on the profile, so reloading the page cannot reset it. The 5th in a
// row resets the count, deletes this sign-in's session record, so its tokens (refreshed ones
// too) get 401 from then on, and emails the user.
func (h *Handler) unlockFailed(ctx context.Context, req request, user string) response {
	n, err := h.Store.AddWrongUnlock(ctx, user)
	if errors.Is(err, store.ErrNotFound) {
		return errorResponse(http.StatusNotFound, "no_profile")
	}
	if err != nil {
		return internal(err)
	}
	if n < MaxWrongUnlocks {
		return jsonResponse(http.StatusOK, unlockResult{AttemptsLeft: MaxWrongUnlocks - n})
	}
	if err := h.Store.ResetWrongUnlock(ctx, user); err != nil {
		return internal(err)
	}
	if err := h.Store.DeleteSession(ctx, user, claim(req, "origin_jti")); err != nil {
		return internal(err)
	}
	// A failed email is logged; the logout stands.
	if email := claim(req, "email"); email != "" && h.Mail != nil {
		if err := h.Mail.Send(ctx, email, wrongUnlockSubject, wrongUnlockText); err != nil {
			slog.Error("wrong unlock email", "err", err)
		}
	}
	return jsonResponse(http.StatusOK, unlockResult{Ended: true})
}

// unlockSucceeded resets the count after a right master password (POST /unlock/succeeded).
func (h *Handler) unlockSucceeded(ctx context.Context, _ request, user string) response {
	if err := h.Store.ResetWrongUnlock(ctx, user); err != nil {
		return internal(err)
	}
	return response{StatusCode: http.StatusNoContent, Headers: headers}
}
