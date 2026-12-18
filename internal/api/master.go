package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/store"
	"github.com/psi-project-007/tlpass-api/internal/verify"
)

// Passwords sets a user's Cognito password, which is the Auth Hash (TLP-007). In AWS it is
// AdminSetUserPassword with Permanent true; cmd/local accepts every change.
type Passwords interface {
	SetPassword(ctx context.Context, userID, authHash string) error
}

// FaultAfterCognito is the dev-only fault a master password change can ask for in its body
// ("fault"), when the handler's FaultSwitch is on and the token's address is a reserved .test
// one: the step after Cognito fails, as a test of the half-way case (TPASS-147 AC2).
const FaultAfterCognito = "after-cognito"

// authHash is the login hash tlpass-crypto derives: 32 bytes, base64url without padding.
var authHash = verifier

// masterPasswordBody is a new master password, as the portal derives it: the Vault Key
// wrapped under the new Master Key, the new Auth Hash, and the current one for a rollback.
type masterPasswordBody struct {
	KDF         store.KDF `json:"kdf"`
	MasterSlot  string    `json:"masterSlot"`
	AuthHash    string    `json:"authHash"`
	OldAuthHash string    `json:"oldAuthHash"`
	Fault       string    `json:"fault,omitempty"`
}

// recentSignIn: the token comes from a sign-in with MFA within reauthWindow (auth_time).
func (h *Handler) recentSignIn(req request) bool {
	authTime, err := strconv.ParseInt(claim(req, "auth_time"), 10, 64)
	return err == nil && h.Now().Sub(time.Unix(authTime, 0)) <= reauthWindow
}

// changeMasterPassword is PUT /profile/master-password (TLP-007, TPASS-145). The ID token must
// come from a sign-in with MFA in the last 5 minutes, or 403 reauth_required. Entries are not
// touched: only the master slot changes. The steps keep Cognito and the slot in step:
//
//  1. the new slot is saved as slots.masterPending;
//  2. Cognito gets the new Auth Hash (a failure removes the pending slot: nothing changed);
//  3. the pending slot is marked as held by Cognito, then promoted to slots.master. If either
//     fails, Cognito is set back to the old Auth Hash and the pending slot removed, so the old
//     password works; if that rollback fails too, the marked pending slot stays, and a login
//     with the new password unwraps it and promotes it (POST /profile/master-password/promote).
//
// Then every other session record of the account is deleted (their next call gets 401) and
// the address in the token is told. The KDF settings stay as they are (they must match).
func (h *Handler) changeMasterPassword(ctx context.Context, req request, user string) response {
	if !h.recentSignIn(req) {
		return errorResponse(http.StatusForbidden, "reauth_required")
	}
	email := claim(req, "email")
	if email == "" {
		return errorResponse(http.StatusBadRequest, "id_token_required")
	}
	var body masterPasswordBody
	if !decode(req, &body) || !envelope.MatchString(body.MasterSlot) || !authHash.MatchString(body.AuthHash) ||
		!authHash.MatchString(body.OldAuthHash) || body.AuthHash == body.OldAuthHash {
		return errorResponse(http.StatusBadRequest, "invalid_master_password")
	}
	fault := body.Fault == FaultAfterCognito && h.FaultSwitch && verify.IsTestAddress(email)
	if body.Fault != "" && !fault {
		return errorResponse(http.StatusBadRequest, "invalid_master_password")
	}
	if h.Passwords == nil {
		return errorResponse(http.StatusNotImplemented, "not_available")
	}
	p, err := h.Store.GetProfile(ctx, user)
	if errors.Is(err, store.ErrNotFound) {
		return errorResponse(http.StatusNotFound, "no_profile")
	}
	if err != nil {
		return internal(err)
	}
	if body.KDF != p.KDF {
		return errorResponse(http.StatusBadRequest, "invalid_kdf")
	}

	if err := h.Store.SetPendingMaster(ctx, user, body.MasterSlot); err != nil {
		return internal(err)
	}
	if err := h.Passwords.SetPassword(ctx, user, body.AuthHash); err != nil {
		if cerr := h.Store.ClearPendingMaster(ctx, user); cerr != nil {
			slog.Error("master password: pending slot left after a Cognito failure", "err", cerr)
		}
		slog.Error("master password: Cognito refused the new password", "err", err)
		return errorResponse(http.StatusInternalServerError, "change_failed")
	}
	err = h.Store.MarkPendingInCognito(ctx, user, h.now())
	if err == nil && fault {
		err = errors.New("fault injected after the Cognito step")
	}
	if err == nil {
		err = h.Store.PromotePendingMaster(ctx, user)
	}
	if err != nil {
		slog.Error("master password: slot not promoted", "err", err)
		if rerr := h.Passwords.SetPassword(ctx, user, body.OldAuthHash); rerr != nil {
			// Cognito keeps the new Auth Hash; the marked pending slot lets the new password in.
			slog.Error("master password: rollback failed, the pending slot stays", "err", rerr)
		} else if cerr := h.Store.ClearPendingMaster(ctx, user); cerr != nil {
			slog.Error("master password: pending slot left after a rollback", "err", cerr)
		}
		return errorResponse(http.StatusInternalServerError, "change_failed")
	}

	if err := h.deleteOtherSessions(ctx, user, claim(req, "origin_jti")); err != nil {
		// The change itself is done; a session left behind is logged, not reported as a failure.
		slog.Error("master password: other sessions not all ended", "err", err)
	}
	if err := h.notify(ctx, email, masterChangedSubject, masterChangedText); err != nil {
		slog.Error("master password email failed", "err", err)
	}
	return h.getProfile(ctx, req, user)
}

// deleteOtherSessions deletes every session record of the user except keep, trying them all.
func (h *Handler) deleteOtherSessions(ctx context.Context, user, keep string) error {
	all, err := h.Store.ListSessions(ctx, user)
	if err != nil {
		return err
	}
	var errs []error
	for _, s := range all {
		if s.ID == "" || s.ID == keep {
			continue
		}
		if err := h.Store.DeleteSession(ctx, user, s.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// promoteMasterPassword is POST /profile/master-password/promote: after a change that stopped
// half-way, a login with the new password unwrapped slots.masterPending, which proves it is
// the slot Cognito holds. It becomes slots.master. 409 nothing_pending when no marked slot is
// pending (an unmarked one never matches Cognito, so it cannot be promoted).
func (h *Handler) promoteMasterPassword(ctx context.Context, req request, user string) response {
	err := h.Store.PromotePendingMaster(ctx, user)
	if errors.Is(err, store.ErrNotFound) {
		return errorResponse(http.StatusConflict, "nothing_pending")
	}
	if err != nil {
		return internal(err)
	}
	return h.getProfile(ctx, req, user)
}

const masterChangedSubject = "Your TLPass master password was changed"

const masterChangedText = `Your TLPass master password was just changed. Every other device that was logged in has been logged out.

If you did not do this, use your recovery key to regain access at once.`
