package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
//  3. the pending slot is promoted to slots.master. If that fails, Cognito is set back to the
//     old Auth Hash and the pending slot removed, so the old password works; if that rollback
//     fails too, the pending slot stays, and a login with the new password unwraps it and
//     finishes the change (POST /profile/master-password/promote).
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

	// A change that started more than changeStale ago has stopped half-way: its pending slot
	// may be replaced. A newer one is still running: one change at a time per account.
	now := h.Now().UTC()
	// The change is checked against this profile: a recovery that completes before the slot is
	// stored changes the KDF or the master slot, and the change stops (409 master_changed).
	err = h.Store.SetPendingMaster(ctx, user, body.MasterSlot, pendingAuth(body.AuthHash), now.Format(time.RFC3339Nano), now.Add(-changeStale).Format(time.RFC3339Nano),
		store.MasterBasis{KDF: p.KDF, Master: p.Slots.Master})
	if errors.Is(err, store.ErrExists) {
		return errorResponse(http.StatusConflict, "change_in_progress")
	}
	if errors.Is(err, store.ErrConflict) {
		return errorResponse(http.StatusConflict, "master_changed")
	}
	if errors.Is(err, store.ErrClosed) {
		// The account is being emptied (TLP-042) or deleted (TLP-011).
		return errorResponse(http.StatusGone, "account_closed")
	}
	if err != nil {
		return internal(err)
	}
	if err := h.Passwords.SetPassword(ctx, user, body.AuthHash); err != nil {
		if cerr := h.Store.ClearPendingMaster(ctx, user, body.MasterSlot); cerr != nil {
			slog.Error("master password: pending slot left after a Cognito failure", "err", cerr)
		}
		slog.Error("master password: Cognito refused the new password", "err", err)
		return errorResponse(http.StatusInternalServerError, "change_failed")
	}
	if fault {
		err = errors.New("fault injected after the Cognito step")
	} else {
		err = h.Store.PromotePendingMaster(ctx, user, body.MasterSlot)
		if errors.Is(err, store.ErrNotFound) {
			// A login with the new password may have promoted this slot already (it is shown
			// as pending while the change runs): then the change is done, not failed.
			if p, perr := h.Store.GetProfile(ctx, user); perr == nil && p.Slots.Master == body.MasterSlot {
				err = nil
			}
		}
	}
	if err != nil {
		slog.Error("master password: slot not promoted", "err", err)
		if rerr := h.Passwords.SetPassword(ctx, user, body.OldAuthHash); rerr != nil {
			// Cognito keeps the new Auth Hash; the pending slot lets the new password in.
			slog.Error("master password: rollback failed, the pending slot stays", "err", rerr)
		} else if cerr := h.Store.ClearPendingMaster(ctx, user, body.MasterSlot); cerr != nil {
			// Harmless: the new password no longer logs in, so nothing opens this slot.
			slog.Error("master password: pending slot left after a rollback", "err", cerr)
		}
		return errorResponse(http.StatusInternalServerError, "change_failed")
	}
	return h.finishMasterChange(ctx, req, user, email)
}

// changeStale is how old a pending master slot must be before another change may replace it:
// far beyond the API's 10-second Lambda timeout, so only a change that stopped is replaced.
const changeStale = time.Minute

// finishMasterChange ends every other session and sends the email, once the new slot is the
// master slot. Each is tried again before it is given up. The change itself stands either way,
// so the answer is still the profile, with "incomplete" naming what did not happen
// ("sessions", "email"), for the portal to tell the user.
func (h *Handler) finishMasterChange(ctx context.Context, req request, user, email string) response {
	var incomplete []string
	var err error
	for try := 0; try < 3; try++ {
		if err = h.deleteOtherSessions(ctx, user, claim(req, "origin_jti")); err == nil {
			break
		}
	}
	if err != nil {
		slog.Error("master password: other sessions not all ended", "err", err)
		incomplete = append(incomplete, "sessions")
	}
	if email != "" {
		if err = h.notify(ctx, email, masterChangedSubject, masterChangedText); err != nil {
			err = h.notify(ctx, email, masterChangedSubject, masterChangedText)
		}
		if err != nil {
			slog.Error("master password email failed", "err", err)
			incomplete = append(incomplete, "email")
		}
	}
	res := h.getProfile(ctx, req, user)
	if len(incomplete) == 0 || res.StatusCode != http.StatusOK {
		return res
	}
	var body map[string]any
	if json.Unmarshal([]byte(res.Body), &body) != nil {
		return res
	}
	body["incomplete"] = incomplete
	return jsonResponse(http.StatusOK, body)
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

// pendingAuth is what a pending slot keeps of the Auth Hash its change gives Cognito: a
// SHA-256, so the profile never holds the password itself.
func pendingAuth(authHash string) string {
	sum := sha256.Sum256([]byte(authHash))
	return hex.EncodeToString(sum[:])
}

// promoteBody is the Auth Hash of the password the login used, the new one of the change.
type promoteBody struct {
	AuthHash string `json:"authHash"`
}

// promoteMasterPassword is POST /profile/master-password/promote: it finishes a change that
// stopped half-way, after a login with the new password opened slots.masterPending. The body
// names that password's Auth Hash, which must be the one the change gave Cognito (409
// nothing_pending otherwise, or when no slot is pending). The sign-in must be fresh (403
// reauth_required), as for the change itself.
//
// The change may have stopped before or after Cognito took the new Auth Hash, and the API
// cannot tell which, so it never promotes on trust (TPASS-145 AC2): it claims the pending
// slot (renewing its start time, so no other change or promote starts meanwhile), sets the
// new Auth Hash in Cognito again, and only then promotes the slot. If it stops anywhere
// between, Cognito holds the old or the new Auth Hash with the matching slot in place
// (master or pending), so one of the two passwords still logs in and opens the vault. A slot
// less than a minute old belongs to a change that may still be running and could still roll
// Cognito back: 409 change_in_progress, and the portal opens the vault from the pending slot
// until a later login finishes it. Then the change is finished like a normal one: other
// sessions end and the email goes out.
func (h *Handler) promoteMasterPassword(ctx context.Context, req request, user string) response {
	if !h.recentSignIn(req) {
		return errorResponse(http.StatusForbidden, "reauth_required")
	}
	var body promoteBody
	if !decode(req, &body) || !authHash.MatchString(body.AuthHash) {
		return errorResponse(http.StatusBadRequest, "invalid_master_password")
	}
	if h.Passwords == nil {
		return errorResponse(http.StatusNotImplemented, "not_available")
	}
	p, err := h.Store.GetProfile(ctx, user)
	if errors.Is(err, store.ErrNotFound) {
		return errorResponse(http.StatusConflict, "nothing_pending")
	}
	if err != nil {
		return internal(err)
	}
	slot, auth := p.Slots.MasterPending, pendingAuth(body.AuthHash)
	if slot == "" || p.MasterPendingAuth != auth {
		return errorResponse(http.StatusConflict, "nothing_pending")
	}
	now := h.Now().UTC()
	// The claim holds only while the master slot and KDF are still the ones read here (a
	// recovery that completed meanwhile replaced them) and no recovery completion is running.
	err = h.Store.SetPendingMaster(ctx, user, slot, auth, now.Format(time.RFC3339Nano), now.Add(-changeStale).Format(time.RFC3339Nano),
		store.MasterBasis{KDF: p.KDF, Master: p.Slots.Master})
	if errors.Is(err, store.ErrExists) {
		return errorResponse(http.StatusConflict, "change_in_progress")
	}
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrConflict) {
		return errorResponse(http.StatusConflict, "nothing_pending")
	}
	if errors.Is(err, store.ErrClosed) {
		return errorResponse(http.StatusGone, "account_closed")
	}
	if err != nil {
		return internal(err)
	}
	if err := h.Passwords.SetPassword(ctx, user, body.AuthHash); err != nil {
		// The claimed slot stays pending: Cognito holds either Auth Hash, and each opens a slot.
		slog.Error("master password promote: Cognito refused the new password", "err", err)
		return errorResponse(http.StatusInternalServerError, "change_failed")
	}
	err = h.Store.PromotePendingMaster(ctx, user, slot)
	if errors.Is(err, store.ErrNotFound) {
		return errorResponse(http.StatusConflict, "nothing_pending")
	}
	if err != nil {
		return internal(err)
	}
	return h.finishMasterChange(ctx, req, user, claim(req, "email"))
}

const masterChangedSubject = "Your TLPass master password was changed"

const masterChangedText = `Your TLPass master password was just changed. Every other device that was logged in has been logged out.

If you did not do this, use your recovery key to regain access at once.`
