package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"regexp"

	"github.com/psi-project-007/tlpass-api/internal/store"
	"github.com/psi-project-007/tlpass-api/internal/verify"
)

var codeFormat = regexp.MustCompile(`^[0-9]{6}$`)

type verifyBody struct {
	Email string `json:"email"`
	Code  string `json:"code"`
}

func validEmail(e string) bool { return e != "" && len(e) <= 254 }

// verifyEmail checks a code and marks the email verified (TLP-002, TPASS-127). An expired
// code gets 410 code_expired and a code with 5 wrong tries 429 code_locked, both until a
// resend. A wrong code and an unknown or verified email get the same 400 invalid_code.
func (h *Handler) verifyEmail(ctx context.Context, req request) response {
	var body verifyBody
	if !decode(req, &body) || !validEmail(body.Email) || !codeFormat.MatchString(body.Code) {
		return errorResponse(http.StatusBadRequest, "invalid_request")
	}
	err := h.verifier().Check(ctx, body.Email, body.Code)
	switch {
	case errors.Is(err, verify.ErrInvalid):
		return errorResponse(http.StatusBadRequest, "invalid_code")
	case errors.Is(err, verify.ErrExpired):
		return errorResponse(http.StatusGone, "code_expired")
	case errors.Is(err, verify.ErrLocked):
		return errorResponse(http.StatusTooManyRequests, "code_locked")
	}
	if err != nil {
		return internal(err)
	}
	return response{StatusCode: http.StatusNoContent, Headers: headers}
}

// resendCode sends a new code that replaces the old one (TPASS-126). It answers 202 for
// any well-formed email, known or not, verified or not, and within the limits or not.
func (h *Handler) resendCode(ctx context.Context, req request) response {
	var body struct {
		Email string `json:"email"`
	}
	if !decode(req, &body) || !validEmail(body.Email) {
		return errorResponse(http.StatusBadRequest, "invalid_request")
	}
	if err := h.verifier().Resend(ctx, body.Email); err != nil {
		// A failed send must not tell the caller anything the 202 would not.
		slog.Error("resend failed", "err", err)
	}
	return response{StatusCode: http.StatusAccepted, Headers: headers}
}

type testInboxView struct {
	Code          string   `json:"code,omitempty"`
	Notifications []string `json:"notifications"`
}

// testInbox returns the last code sent to a reserved .test address and the subjects of the
// notices sent to it in the last day, for end-to-end tests on dev and local runs. It is off (404) unless TestInbox is set, and never answers for
// any other address, so it cannot reveal a real person's code.
func (h *Handler) testInbox(ctx context.Context, req request) response {
	email := req.QueryStringParameters["email"]
	if !h.TestInbox || !validEmail(email) || !verify.IsTestAddress(email) {
		return errorResponse(http.StatusNotFound, "not_found")
	}
	code, err := h.Store.GetTestCode(ctx, email, h.Now())
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return internal(err)
	}
	notes, err := h.Store.GetTestNotes(ctx, email, h.Now())
	if err != nil {
		return internal(err)
	}
	if code == "" && len(notes) == 0 {
		return errorResponse(http.StatusNotFound, "not_found")
	}
	return jsonResponse(http.StatusOK, testInboxView{Code: code, Notifications: notes})
}
