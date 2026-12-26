// Package api handles the TLPass HTTP API routes behind API Gateway (HTTP API, payload v2).
// API Gateway's Cognito JWT authorizer has already checked the token on protected routes.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-lambda-go/events"
	"github.com/psi-project-007/tlpass-api/internal/mail"
	"github.com/psi-project-007/tlpass-api/internal/reset"
	"github.com/psi-project-007/tlpass-api/internal/session"
	"github.com/psi-project-007/tlpass-api/internal/store"
	"github.com/psi-project-007/tlpass-api/internal/verify"
)

type (
	request  = events.APIGatewayV2HTTPRequest
	response = events.APIGatewayV2HTTPResponse
)

// Handler routes each request by its API Gateway route key.
type Handler struct {
	Store store.Store
	Now   func() time.Time
	// PageSize is the GET /items page size; 0 means the default (pageSize).
	PageSize int
	// Mail sends the email codes (TLP-002). Nil sends nothing.
	Mail verify.Sender
	// TestInbox turns on GET /test-inbox, which returns the last code sent to a reserved
	// .test address. Only dev and local runs set it, never production.
	TestInbox bool
	// The sign-in proxy (POST /cognito, DEC-037): the app client's id and secret, and the
	// Cognito user pool endpoint it forwards to. Unset, the route answers 404.
	ClientID, ClientSecret, CognitoEndpoint string
	// HTTP sends the proxied calls; nil uses a client with a 10-second timeout.
	HTTP *http.Client
	// Passwords sets the Cognito password for a master password change (TLP-007).
	Passwords Passwords
	// FaultSwitch lets a change to a .test address ask for a failure after the Cognito step.
	// Only dev (FAULT_AFTER_COGNITO=on) and local runs turn it on, never production.
	FaultSwitch bool
	// MFA and Resets turn on the lost MFA device paths (TLP-008); PortalURL starts the
	// cancel link in the email.
	MFA       MFAAdmin
	Resets    *reset.Pending
	PortalURL string
	// Users deletes the Cognito user of a deleted account (TLP-011).
	Users AccountAdmin
	// Recovery proves the TOTP code in 'forgot master password' (TLP-038); it also needs
	// Passwords and MFA (for the address of the alert).
	Recovery RecoveryAdmin
}

// verifier is the email code service over the handler's store and sender.
func (h *Handler) verifier() *verify.Service {
	m := h.Mail
	if m == nil {
		m = mail.Discard{}
	}
	return &verify.Service{Store: h.Store, Mail: m, Now: h.Now, TestInbox: h.TestInbox}
}

// public routes need no Cognito token (TLP-002 runs before the first login).
var public = map[string]func(h *Handler, ctx context.Context, req request) response{
	"GET /prelogin":             (*Handler).prelogin,
	"POST /verify-email":        (*Handler).verifyEmail,
	"POST /verify-email/resend": (*Handler).resendCode,
	"GET /test-inbox":           (*Handler).testInbox,
	"POST /cognito":             (*Handler).cognito,

	// TLP-008 lost MFA device.
	"POST /mfa/reset":    (*Handler).mfaReset,
	"POST /reset/cancel": (*Handler).cancelResetByLink,

	// TLP-038 forgot master password, with the recovery key.
	"POST /recovery/start":    (*Handler).recoveryStart,
	"POST /recovery/verify":   (*Handler).recoveryVerify,
	"POST /recovery/mfa":      (*Handler).recoveryMFA,
	"POST /recovery/complete": (*Handler).recoveryComplete,

	// TLP-039 the authenticator is lost too: a timed recovery.
	"POST /recovery/request-wait": (*Handler).recoveryRequestWait,

	// TLP-042 start over when recovery is impossible.
	"POST /recovery/start-over": (*Handler).recoveryStartOver,
}

type route func(h *Handler, ctx context.Context, req request, user string) response

var routes = map[string]route{
	"GET /profile":                     (*Handler).getProfile,
	"POST /profile":                    (*Handler).createProfile,
	"POST /profile/recovery-confirmed": (*Handler).confirmRecovery,
	"PUT /profile/recovery-key":        (*Handler).replaceRecoveryKey,
	"PUT /profile/settings":            (*Handler).updateSettings,
	"POST /unlock/failed":              (*Handler).unlockFailed,
	"POST /unlock/succeeded":           (*Handler).unlockSucceeded,
	"GET /items":                       (*Handler).listItems,
	"POST /items":                      (*Handler).createItem,
	"PUT /items/{id}":                  (*Handler).updateItem,
	"DELETE /items/{id}":               (*Handler).deleteItem,
	"POST /items/{id}/trash":           (*Handler).trashItem,
	"POST /items/{id}/restore":         (*Handler).restoreItem,
	"DELETE /items/trash":              (*Handler).emptyTrash,
	"DELETE /sessions/current":         (*Handler).endSession,
	"GET /sessions":                    (*Handler).listSessions,
	"DELETE /sessions/{id}":            (*Handler).endOneSession,
	"DELETE /sessions":                 (*Handler).endOtherSessions,

	// TLP-007 master password change.
	"PUT /profile/master-password":          (*Handler).changeMasterPassword,
	"POST /profile/master-password/promote": (*Handler).promoteMasterPassword,

	// TLP-008 pending reset banner.
	"DELETE /profile/pending-reset": (*Handler).cancelPendingReset,

	// TLP-011 delete my account.
	"DELETE /account": (*Handler).deleteAccount,
}

// Handle is the Lambda entry point. Whatever a route returns, the response goes out with
// Cache-Control: no-store, so no browser or proxy keeps an API response (TLP-016, TPASS-170).
func (h *Handler) Handle(ctx context.Context, req request) (response, error) {
	res, err := h.route(ctx, req)
	return noStore(res), err
}

// noStore returns the response with its own copy of the headers and Cache-Control: no-store.
func noStore(res response) response {
	out := make(map[string]string, len(res.Headers)+1)
	for k, v := range res.Headers {
		out[k] = v
	}
	out["Cache-Control"] = "no-store"
	res.Headers = out
	return res
}

func (h *Handler) route(ctx context.Context, req request) (response, error) {
	if fn, ok := public[req.RouteKey]; ok {
		return fn(h, ctx, req), nil
	}
	fn, ok := routes[req.RouteKey]
	if !ok && req.RouteKey != "POST /sessions" {
		return errorResponse(http.StatusNotFound, "not_found"), nil
	}
	user := claim(req, "sub")
	if user == "" {
		return errorResponse(http.StatusUnauthorized, "unauthorized"), nil
	}
	if req.RouteKey == "POST /sessions" {
		return h.createSession(ctx, req, user), nil
	}
	// Every other authenticated route needs this sign-in's session record (TPASS-135).
	if err := session.Check(ctx, h.Store, h.Now(), user, claim(req, "origin_jti")); err != nil {
		if errors.Is(err, session.ErrEnded) {
			return errorResponse(http.StatusUnauthorized, "session_ended"), nil
		}
		return internal(err), nil
	}
	// Vault routes wait until the recovery key is confirmed (TPASS-217 AC2, TLP-040).
	if strings.Contains(req.RouteKey, " /items") {
		var res *response
		if ctx, res = h.requireConfirmedVault(ctx, user, !strings.HasPrefix(req.RouteKey, "GET ")); res != nil {
			return *res, nil
		}
	}
	return fn(h, ctx, req, user), nil
}

func claim(req request, name string) string {
	if req.RequestContext.Authorizer == nil || req.RequestContext.Authorizer.JWT == nil {
		return ""
	}
	return req.RequestContext.Authorizer.JWT.Claims[name]
}

func (h *Handler) now() string {
	return h.Now().UTC().Format(time.RFC3339)
}

// stamp is an entry's updatedAt: microseconds, so saves in the same second stay apart for
// sync (store.TimeLayout).
func (h *Handler) stamp() string {
	return h.Now().UTC().Format(store.TimeLayout)
}

// headers: no response may be cached by the browser or a proxy (TLP-016).
var headers = map[string]string{
	"Content-Type":  "application/json",
	"Cache-Control": "no-store",
}

func jsonResponse(status int, body any) response {
	b, err := json.Marshal(body)
	if err != nil {
		return errorResponse(http.StatusInternalServerError, "internal")
	}
	return response{StatusCode: status, Headers: headers, Body: string(b)}
}

func errorResponse(status int, code string) response {
	b, _ := json.Marshal(map[string]string{"error": code})
	return response{StatusCode: status, Headers: headers, Body: string(b)}
}

func internal(err error) response {
	slog.Error("request failed", "err", err)
	return errorResponse(http.StatusInternalServerError, "internal")
}

func decode(req request, v any) bool {
	dec := json.NewDecoder(strings.NewReader(req.Body))
	dec.DisallowUnknownFields()
	return dec.Decode(v) == nil
}

// EmailHash is the prelogin key: SHA-256 of the trimmed, lowercased email, hex encoded.
func EmailHash(email string) string { return store.EmailHash(email) }

// prelogin returns the KDF settings for an email. An unknown email gets the defaults,
// the same answer as most real accounts, so it never shows whether an account exists.
func (h *Handler) prelogin(ctx context.Context, req request) response {
	email := req.QueryStringParameters["email"]
	if email == "" || len(email) > 254 {
		return errorResponse(http.StatusBadRequest, "invalid_email")
	}
	kdf, err := h.Store.GetPrelogin(ctx, EmailHash(email))
	if errors.Is(err, store.ErrNotFound) {
		kdf = store.DefaultKDF
	} else if err != nil {
		return internal(err)
	}
	return jsonResponse(http.StatusOK, map[string]any{"kdf": kdf})
}
