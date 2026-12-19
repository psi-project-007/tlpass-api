package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"

	"github.com/psi-project-007/tlpass-api/internal/store"
	"github.com/psi-project-007/tlpass-api/internal/verify"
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
	// Stale: the report named a reset other than the last one applied, so it was not counted;
	// Reset is that last one. A report from before that reset is dropped; otherwise the portal
	// takes Reset as the reset it knows and sends the report again.
	Stale bool    `json:"stale,omitempty"`
	Reset *string `json:"reset,omitempty"`
}

// attemptID is the portal's id for one wrong master password: a UUID, or anything of 8 to 64
// letters, digits and dashes.
var attemptID = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

// unlockFailed counts one wrong master password on the unlock screen (POST /unlock/failed,
// TLP-018). The count is on the profile, so reloading the page cannot reset it. The body names
// the attempt, {"attempt": id}: a report sent again because its answer was lost is not counted
// twice. The 5th in a row resets the count, deletes this sign-in's session record, so its
// tokens (refreshed ones too) get 401 from then on, and emails the user. The body may name
// the last reset the portal knows, {"since": id or ""}: a report that a newer reset overtook
// (a right password in another tab while it was on its way) is not counted (stale).
func (h *Handler) unlockFailed(ctx context.Context, req request, user string) response {
	var body struct {
		Attempt string  `json:"attempt"`
		Since   *string `json:"since"`
	}
	if json.Unmarshal([]byte(req.Body), &body) != nil || !attemptID.MatchString(body.Attempt) ||
		(body.Since != nil && *body.Since != "" && !attemptID.MatchString(*body.Since)) {
		return errorResponse(http.StatusBadRequest, "invalid_attempt")
	}
	n, err := h.Store.AddWrongUnlock(ctx, user, body.Attempt, body.Since)
	if errors.Is(err, store.ErrStaleReset) {
		p, perr := h.Store.GetProfile(ctx, user)
		if perr != nil {
			return internal(perr)
		}
		last := p.Lockout.LastReset
		return jsonResponse(http.StatusOK, unlockResult{AttemptsLeft: max(MaxWrongUnlocks-p.Lockout.WrongUnlock, 0), Stale: true, Reset: &last})
	}
	if errors.Is(err, store.ErrNotFound) {
		return errorResponse(http.StatusNotFound, "no_profile")
	}
	if err != nil {
		return internal(err)
	}
	if n < MaxWrongUnlocks {
		return jsonResponse(http.StatusOK, unlockResult{AttemptsLeft: MaxWrongUnlocks - n})
	}
	// The reset and the session delete are one transaction: a failure leaves the count at
	// 5, so the next wrong password tries again to end the session. Only the request that
	// actually ends the session sends the notice. One that finds it already ended (two wrong
	// passwords at once) clears the count only while it is still at least the count it saw:
	// failures other sessions added after the first request's reset stay counted. Both are
	// bound to the reset generation the report was counted in (since), so a right password
	// elsewhere in between keeps the failures counted after it.
	err = h.Store.EndWrongUnlocks(ctx, user, claim(req, "origin_jti"), body.Since)
	if errors.Is(err, store.ErrNotFound) {
		if err := h.Store.ClearWrongUnlocksFrom(ctx, user, n, body.Since); err != nil {
			return internal(err)
		}
		return jsonResponse(http.StatusOK, unlockResult{Ended: true})
	}
	if err != nil {
		return internal(err)
	}
	// A failed email is logged; the logout stands.
	if email := claim(req, "email"); email != "" {
		if err := h.notify(ctx, email, wrongUnlockSubject, wrongUnlockText); err != nil {
			slog.Error("wrong unlock email", "err", err)
		}
	}
	return jsonResponse(http.StatusOK, unlockResult{Ended: true})
}

// notify emails a notice (no code) to the user. A reserved .test address never gets email:
// where TestInbox is on (dev, local) the subject goes to the test inbox for a day, so an
// end-to-end test can check the notice was sent, and elsewhere it is dropped.
func (h *Handler) notify(ctx context.Context, email, subject, text string) error {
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

// unlockSucceeded resets the count after a right master password (POST /unlock/succeeded).
// The body names the reset, {"reset": id}: a reset sent again because its answer was lost
// changes nothing, so it cannot clear wrong passwords counted after it.
func (h *Handler) unlockSucceeded(ctx context.Context, req request, user string) response {
	var body struct {
		Reset string `json:"reset"`
	}
	if json.Unmarshal([]byte(req.Body), &body) != nil || !attemptID.MatchString(body.Reset) {
		return errorResponse(http.StatusBadRequest, "invalid_reset")
	}
	err := h.Store.ResetWrongUnlock(ctx, user, body.Reset, h.Now())
	if errors.Is(err, store.ErrClosed) {
		// The account is being deleted (TLP-011).
		return errorResponse(http.StatusGone, "account_closed")
	}
	if err != nil {
		return internal(err)
	}
	return response{StatusCode: http.StatusNoContent, Headers: headers}
}
