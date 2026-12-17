package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"regexp"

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
	} `json:"slots"`
	Settings store.Settings `json:"settings"`
	// RecoveryKeyRequired is true until the recovery key is confirmed (TLP-037).
	RecoveryKeyRequired bool   `json:"recoveryKeyRequired"`
	EmailVerifiedAt     string `json:"emailVerifiedAt"`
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

func (h *Handler) confirmRecovery(ctx context.Context, _ request, user string) response {
	err := h.Store.ConfirmRecovery(ctx, user, h.now())
	if errors.Is(err, store.ErrNotFound) {
		return errorResponse(http.StatusNotFound, "no_profile")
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
