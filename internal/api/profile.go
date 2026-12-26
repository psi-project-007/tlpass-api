package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/store"
)

// envelope matches tlpass-crypto's v1.<nonce>.<ciphertext> in base64url.
var envelope = regexp.MustCompile(`^v1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{22,}$`)

// verifier is 32 bytes in base64url without padding.
var verifier = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

type profileBody struct {
	KDF              store.KDF   `json:"kdf"`
	Slots            store.Slots `json:"slots"`
	RecoveryVerifier string      `json:"recoveryVerifier"`
}

// profileView is what GET /profile returns (TPASS-136): never the recovery slot,
// the recovery verifier or an email code.
type profileView struct {
	KDF   store.KDF `json:"kdf"`
	Slots struct {
		Master string `json:"master"`
		// MasterPending is a new master slot from a change that is running or stopped
		// half-way (TLP-007): a login whose password fails Master tries it, and opens it only
		// if Cognito took that password.
		MasterPending string `json:"masterPending,omitempty"`
	} `json:"slots"`
	Settings store.Settings `json:"settings"`
	// RecoveryKeyRequired is true until the recovery key is confirmed (TLP-037).
	RecoveryKeyRequired bool   `json:"recoveryKeyRequired"`
	EmailVerifiedAt     string `json:"emailVerifiedAt"`
	// MasterChangeUnfinished: a master password change is master, but its other sessions
	// may not have ended or its email may not have gone out. A sign-in with the new password
	// finishes it through POST /profile/master-password/promote (TLP-007 AC3).
	MasterChangeUnfinished bool `json:"masterChangeUnfinished,omitempty"`
	// PendingReset is a timed reset waiting to complete (TLP-008): its type and completesAt,
	// for the banner every logged-in session shows.
	PendingReset *store.PendingReset `json:"pendingReset,omitempty"`
}

// validKDF refuses an unknown type or anything below the tlpass-crypto minimums (DEC-019).
func validKDF(k store.KDF) bool {
	d := store.DefaultKDF
	return k.Type == d.Type && k.Memory >= d.Memory && k.Iterations >= d.Iterations &&
		k.Parallelism >= d.Parallelism && k.Memory <= 1024 && k.Iterations <= 20 && k.Parallelism <= 16
}

func (h *Handler) getProfile(ctx context.Context, _ request, user string) response {
	p, err := h.Store.GetProfile(ctx, user)
	if errors.Is(err, store.ErrNotFound) {
		return errorResponse(http.StatusNotFound, "no_profile")
	}
	if err != nil {
		return internal(err)
	}
	view := profileView{
		KDF: p.KDF, Settings: p.Settings,
		RecoveryKeyRequired: p.RecoveryConfirmedAt == "",
		EmailVerifiedAt:     p.EmailVerifiedAt,
	}
	view.Slots.Master = p.Slots.Master
	view.PendingReset = p.PendingReset
	view.Slots.MasterPending = p.Slots.MasterPending
	view.MasterChangeUnfinished = p.MasterUnfinishedAuth != ""
	return jsonResponse(http.StatusOK, view)
}

// createProfile stores the first setup: KDF settings, both key slots and the hash of the
// recovery verifier (TLP-037). The email comes from the verified ID token, never the body.
func (h *Handler) createProfile(ctx context.Context, req request, user string) response {
	email := claim(req, "email")
	if email == "" {
		return errorResponse(http.StatusBadRequest, "id_token_required")
	}
	var body profileBody
	if !decode(req, &body) || !validKDF(body.KDF) || !envelope.MatchString(body.Slots.Master) ||
		!envelope.MatchString(body.Slots.Recovery) || !verifier.MatchString(body.RecoveryVerifier) {
		return errorResponse(http.StatusBadRequest, "invalid_profile")
	}
	sum := sha256.Sum256([]byte(body.RecoveryVerifier))
	now := h.now()
	err := h.Store.CreateProfile(ctx, user, EmailHash(email), store.Profile{
		KDF:                  body.KDF,
		Slots:                body.Slots,
		RecoveryVerifierHash: hex.EncodeToString(sum[:]),
		Settings:             store.DefaultSettings,
		// emailVerifiedAt is set only by POST /verify-email (TLP-002); until then entry
		// writes are refused (TPASS-180 AC3).
		CreatedAt: now,
	})
	if errors.Is(err, store.ErrExists) {
		return errorResponse(http.StatusConflict, "profile_exists")
	}
	if errors.Is(err, store.ErrNotFound) {
		// No live sign-up: the account was never created here, or the cleanup removed it.
		return errorResponse(http.StatusNotFound, "signup_not_found")
	}
	if err != nil {
		return internal(err)
	}
	return h.getProfile(ctx, req, user)
}

// confirmRecoveryBody names the words the user just checked, by their verifier.
type confirmRecoveryBody struct {
	Verifier string `json:"verifier"`
}

// confirmRecovery is POST /profile/recovery-confirmed {verifier} (TLP-037, TLP-040): the user
// typed back the words with this verifier. It opens the vault routes only while those words
// are still the stored recovery key: a late confirmation from a key that a newer one
// replaced is 409 recovery_key_replaced and leaves the gate closed (TPASS-217 AC2).
//
// An empty body is the deployed portal from before TLP-040 confirming its sign-up key, kept
// so that portal works until it is replaced: it is accepted only while the account never
// had a new key, so it can never confirm a replacement.
func (h *Handler) confirmRecovery(ctx context.Context, req request, user string) response {
	verifierHash := ""
	if req.Body != "" {
		var body confirmRecoveryBody
		if !decode(req, &body) || !verifier.MatchString(body.Verifier) {
			return errorResponse(http.StatusBadRequest, "invalid_recovery_key")
		}
		sum := sha256.Sum256([]byte(body.Verifier))
		verifierHash = hex.EncodeToString(sum[:])
	}
	err := h.Store.ConfirmRecoveryKey(ctx, user, verifierHash, h.now())
	if errors.Is(err, store.ErrNotFound) {
		return errorResponse(http.StatusNotFound, "no_profile")
	}
	if errors.Is(err, store.ErrConflict) {
		return errorResponse(http.StatusConflict, "recovery_key_replaced")
	}
	if err != nil {
		return internal(err)
	}
	return response{StatusCode: http.StatusNoContent, Headers: headers}
}

// autoLockChoices are the only auto-lock periods the portal offers (TLP-015).
var autoLockChoices = map[int]bool{1: true, 5: true, 15: true, 30: true, 60: true}

// settingsBody needs both fields: a missing one is refused rather than reset to a default.
type settingsBody struct {
	AutoLockMinutes *int  `json:"autoLockMinutes"`
	LockOnSleep     *bool `json:"lockOnSleep"`
}

// updateSettings stores the auto-lock period and the lock-on-sleep switch (TLP-015, TLP-017).
// Other devices pick them up from GET /profile at their next unlock.
func (h *Handler) updateSettings(ctx context.Context, req request, user string) response {
	var body settingsBody
	if !decode(req, &body) || body.AutoLockMinutes == nil || body.LockOnSleep == nil ||
		!autoLockChoices[*body.AutoLockMinutes] {
		return errorResponse(http.StatusBadRequest, "invalid_settings")
	}
	settings := store.Settings{AutoLockMinutes: *body.AutoLockMinutes, LockOnSleep: *body.LockOnSleep}
	err := h.Store.UpdateSettings(ctx, user, settings)
	if errors.Is(err, store.ErrNotFound) {
		return errorResponse(http.StatusNotFound, "no_profile")
	}
	if err != nil {
		return internal(err)
	}
	return jsonResponse(http.StatusOK, settings)
}

// reauthWindow is how recent the sign-in must be for a recovery key change (TLP-040).
const reauthWindow = 5 * time.Minute

// recoveryKeyBody is a new recovery slot (the Vault Key wrapped under the new words) and the
// new words' verifier.
type recoveryKeyBody struct {
	RecoverySlot string `json:"recoverySlot"`
	Verifier     string `json:"verifier"`
}

// replaceRecoveryKey stores a new recovery key (TLP-040, TPASS-230). The ID token must come
// from a sign-in with MFA in the last 5 minutes (auth_time), or 403 reauth_required. One write
// replaces the slot and the verifier hash, so the old words stop working at once, ends any
// recovery attempt (and its token) the old words began, and clears the confirmation: the vault routes wait until the new words are checked. An email to the
// token's address says the key changed; a token without an email claim gets 400
// id_token_required.
func (h *Handler) replaceRecoveryKey(ctx context.Context, req request, user string) response {
	if !h.recentSignIn(req) {
		return errorResponse(http.StatusForbidden, "reauth_required")
	}
	// The change email goes to the ID token's address, so a token without one is refused
	// before anything changes.
	email := claim(req, "email")
	if email == "" {
		return errorResponse(http.StatusBadRequest, "id_token_required")
	}
	var body recoveryKeyBody
	if !decode(req, &body) || !envelope.MatchString(body.RecoverySlot) || !verifier.MatchString(body.Verifier) {
		return errorResponse(http.StatusBadRequest, "invalid_recovery_key")
	}
	sum := sha256.Sum256([]byte(body.Verifier))
	err := h.Store.ReplaceRecovery(ctx, user, body.RecoverySlot, hex.EncodeToString(sum[:]))
	if errors.Is(err, store.ErrNotFound) {
		return errorResponse(http.StatusNotFound, "no_profile")
	}
	if errors.Is(err, store.ErrExists) {
		// A forgotten-password recovery is completing; it ends this session anyway.
		return errorResponse(http.StatusConflict, "recovery_in_progress")
	}
	if err != nil {
		return internal(err)
	}
	if h.Mail != nil {
		// The key is already replaced; a failed email is logged, not reported as a failed change.
		if merr := h.Mail.Send(ctx, email, recoveryChangedSubject, recoveryChangedText); merr != nil {
			slog.Error("recovery key email failed", "err", merr)
		}
	}
	return h.getProfile(ctx, req, user)
}

const recoveryChangedSubject = "Your TLPass recovery key was changed"

const recoveryChangedText = `Your TLPass recovery key was just replaced. The old recovery words no longer work.

If you did not do this, log in and create a new recovery key at once, and change your master password.`
