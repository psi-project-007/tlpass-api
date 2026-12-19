package api

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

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
	if errors.Is(err, store.ErrClosed) {
		// The account is being deleted (TLP-011).
		return errorResponse(http.StatusGone, "account_closed")
	}
	if err != nil {
		return internal(err)
	}
	h.noticeNewDevice(ctx, req, user, rec)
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

// sessionView is one row of GET /sessions: the record plus whether it is the caller's.
type sessionView struct {
	store.Session
	Current bool `json:"current"`
}

// listSessions returns the caller's active sessions (GET /sessions, TLP-009): device, browser,
// approximate location and last activity, with current: true on the caller's own sign-in.
// Records past their expiry are left out, since DynamoDB TTL deletes them late. The caller's
// session comes first, then the rest by last activity, newest first.
func (h *Handler) listSessions(ctx context.Context, req request, user string) response {
	all, err := h.Store.ListSessions(ctx, user)
	if err != nil {
		return internal(err)
	}
	now, mine := h.Now(), claim(req, "origin_jti")
	out := []sessionView{}
	for _, s := range all {
		if exp, err := time.Parse(time.RFC3339, s.ExpiresAt); err != nil || !now.Before(exp) {
			continue
		}
		out = append(out, sessionView{Session: s, Current: s.ID == mine})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Current != out[j].Current {
			return out[i].Current
		}
		return out[i].LastActiveAt > out[j].LastActiveAt
	})
	return jsonResponse(http.StatusOK, map[string]any{"sessions": out})
}

// endOneSession ends one of the caller's sessions (DELETE /sessions/{id}, TLP-009). The record
// is looked up and deleted in the caller's own partition only, so an id from another account
// is simply not found. That sign-in's next request gets 401 session_ended, refreshed tokens
// included, because they keep the same origin_jti.
func (h *Handler) endOneSession(ctx context.Context, req request, user string) response {
	id := req.PathParameters["id"]
	if id == "" {
		return errorResponse(http.StatusNotFound, "session_not_found")
	}
	if _, err := h.Store.GetSession(ctx, user, id); errors.Is(err, store.ErrNotFound) {
		return errorResponse(http.StatusNotFound, "session_not_found")
	} else if err != nil {
		return internal(err)
	}
	if err := h.Store.DeleteSession(ctx, user, id); err != nil {
		return internal(err)
	}
	return response{StatusCode: http.StatusNoContent, Headers: headers}
}

// endOtherSessions ends every session of the caller except its own
// (DELETE /sessions?others=true, TLP-009). It answers with how many it ended.
func (h *Handler) endOtherSessions(ctx context.Context, req request, user string) response {
	if req.QueryStringParameters["others"] != "true" {
		return errorResponse(http.StatusBadRequest, "others_required")
	}
	all, err := h.Store.ListSessions(ctx, user)
	if err != nil {
		return internal(err)
	}
	mine, ended := claim(req, "origin_jti"), 0
	for _, s := range all {
		if s.ID == "" || s.ID == mine {
			continue
		}
		if err := h.Store.DeleteSession(ctx, user, s.ID); err != nil {
			return internal(err)
		}
		ended++
	}
	return jsonResponse(http.StatusOK, map[string]int{"ended": ended})
}
