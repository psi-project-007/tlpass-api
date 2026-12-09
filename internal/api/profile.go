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

type profileView struct {
	KDF               store.KDF      `json:"kdf"`
	Slots             store.Slots    `json:"slots"`
	Settings          store.Settings `json:"settings"`
	RecoveryConfirmed bool           `json:"recoveryConfirmed"`
	EmailVerified     bool           `json:"emailVerified"`
	CreatedAt         string         `json:"createdAt"`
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
	return jsonResponse(http.StatusOK, profileView{
		KDF: p.KDF, Slots: p.Slots, Settings: p.Settings,
		RecoveryConfirmed: p.RecoveryConfirmedAt != "",
		EmailVerified:     p.EmailVerifiedAt != "",
		CreatedAt:         p.CreatedAt,
	})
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
		// Email verification (TLP-002) is deferred for the demo (DEC-024).
		EmailVerifiedAt: now,
		CreatedAt:       now,
	})
	if errors.Is(err, store.ErrExists) {
		return errorResponse(http.StatusConflict, "profile_exists")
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
