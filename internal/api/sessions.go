package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/psi-project-007/tlpass-api/internal/session"
	"github.com/psi-project-007/tlpass-api/internal/store"
)

// createSession records the caller's sign-in (POST /sessions, TLP-009). The session id is
// the token's origin_jti. Calling it again for the same sign-in returns the stored record.
func (h *Handler) createSession(ctx context.Context, req request, user string) response {
	id := claim(req, "origin_jti")
	if id == "" {
		return errorResponse(http.StatusUnauthorized, "unauthorized")
	}
	rec := session.New(id, header(req, "user-agent"), session.Location(req.Headers), h.Now())
	err := h.Store.CreateSession(ctx, user, rec)
	if errors.Is(err, store.ErrExists) {
		existing, err := h.Store.GetSession(ctx, user, id)
		if err != nil {
			return internal(err)
		}
		existing.ID = id
		return jsonResponse(http.StatusOK, existing)
	}
	if err != nil {
		return internal(err)
	}
	return jsonResponse(http.StatusCreated, rec)
}

// endSession is logout (DELETE /sessions/current, TLP-006): it deletes this sign-in's session
// record, so every token from this sign-in is refused at once, before it expires. It runs after
// the session check, so a sign-in that has already ended gets 401 session_ended.
func (h *Handler) endSession(ctx context.Context, req request, user string) response {
	if err := h.Store.DeleteSession(ctx, user, claim(req, "origin_jti")); err != nil {
		return internal(err)
	}
	return response{StatusCode: http.StatusNoContent, Headers: headers}
}

func header(req request, name string) string {
	for k, v := range req.Headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}
