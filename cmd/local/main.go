// Command local serves the API over plain HTTP with an in-memory store, for portal
// development without AWS. It trusts the X-Local-User header in place of a Cognito
// token, so it must never be deployed.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-lambda-go/events"
	"github.com/psi-project-007/tlpass-api/internal/api"
	"github.com/psi-project-007/tlpass-api/internal/lockout"
	"github.com/psi-project-007/tlpass-api/internal/store"
	"github.com/psi-project-007/tlpass-api/internal/triggers"
)

// routeKey turns a request into the API Gateway route key the handler expects.
func routeKey(method, path string) (string, map[string]string) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) >= 2 && parts[0] == "items" && parts[1] != "trash" {
		params := map[string]string{"id": parts[1]}
		parts[1] = "{id}"
		return method + " /" + strings.Join(parts, "/"), params
	}
	if len(parts) == 2 && parts[0] == "sessions" && parts[1] != "current" {
		return method + " /sessions/{id}", map[string]string{"id": parts[1]}
	}
	return method + " " + path, nil
}

// localUser is the user id cmd/local gives an email: the first 32 hex digits of its hash.
func localUser(email string) string { return api.EmailHash(email)[:32] }

func main() {
	addr := flag.String("addr", "127.0.0.1:8787", "listen address")
	origin := flag.String("origin", "http://localhost:5173", "allowed CORS origin")
	flag.Parse()

	// The test inbox is on, so the portal's offline e2e tests read the email codes.
	mem := store.NewMemory()
	h := &api.Handler{Store: mem, Now: time.Now, TestInbox: true}
	signups := &triggers.Handler{Store: h.Store, Now: time.Now, TestInbox: true, HumanCheck: testKeyCheck{}}

	// POST /local/signup stands in for Cognito's sign-up: it runs the real pre-signup
	// trigger for the user id the X-Local-User email maps to, which writes the unverified
	// profile and sends the code to the test inbox (.test addresses) (TLP-001, TLP-002).
	http.HandleFunc("/local/signup", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", *origin)
		w.Header().Set("Access-Control-Allow-Headers", "content-type")
		w.Header().Set("Access-Control-Allow-Methods", "POST")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var body struct {
			Email string `json:"email"`
		}
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&body) != nil || body.Email == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		ev, _ := json.Marshal(map[string]any{
			"triggerSource": "PreSignUp_SignUp", "userName": localUser(body.Email),
			"request": map[string]any{"userAttributes": map[string]string{"email": body.Email}}, "response": map[string]any{},
		})
		if _, err := signups.Handle(r.Context(), ev); err != nil {
			http.Error(w, "exists", http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// POST /local/expire-code backdates the pending code of an email so it has expired and a
	// resend is allowed, the local stand-in for e2e/table.ts on the dev table (TPASS-129 AC2).
	http.HandleFunc("/local/expire-code", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", *origin)
		w.Header().Set("Access-Control-Allow-Headers", "content-type")
		w.Header().Set("Access-Control-Allow-Methods", "POST")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var body struct {
			Email string `json:"email"`
		}
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&body) != nil || body.Email == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		ctx := r.Context()
		user, err := h.Store.FindUser(ctx, store.EmailHash(body.Email))
		if err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		v, _, err := h.Store.GetVerification(ctx, user)
		if err != nil || v.CodeHash == "" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		next := v
		next.ExpiresAt = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
		// Sent long enough ago that a resend is allowed at once.
		next.SentAt = time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339)
		if err := h.Store.SetVerification(ctx, user, v, next); err != nil {
			http.Error(w, "conflict", http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// POST /local/preauth and /local/postauth stand in for Cognito's sign-in: the offline
	// login runs the real pre-authentication trigger before it checks the password, and the
	// post-authentication trigger after the MFA code (TLP-005). A refusal answers 403 with
	// the trigger's error, like Cognito's UserLambdaValidationException.
	for path, source := range map[string]string{
		"/local/preauth": "PreAuthentication_Authentication", "/local/postauth": "PostAuthentication_Authentication",
	} {
		http.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Email     string `json:"email"`
				Turnstile string `json:"turnstile"`
			}
			if !localPost(w, r, *origin, &body) {
				return
			}
			req := map[string]any{"userAttributes": map[string]string{"email": body.Email}}
			if body.Turnstile != "" {
				req["validationData"] = map[string]string{triggers.TurnstileField: body.Turnstile}
			}
			ev, _ := json.Marshal(map[string]any{
				"triggerSource": source, "userName": localUser(body.Email), "request": req, "response": map[string]any{},
			})
			if _, err := signups.Handle(r.Context(), ev); err != nil {
				http.Error(w, err.Error(), http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
	}

	// POST /local/failed is the local stand-in for the sign-in proxy seeing Cognito refuse a
	// password (DEC-037): the offline login reports each wrong password here, and the 5th
	// starts the lock and puts the email in the test inbox.
	http.HandleFunc("/local/failed", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Email string `json:"email"`
		}
		if !localPost(w, r, *origin, &body) {
			return
		}
		notify := func(ctx context.Context, email, subject, _ string) error {
			return mem.PutTestNote(ctx, email, subject, time.Now())
		}
		if _, err := lockout.Failed(r.Context(), mem, time.Now(), localUser(body.Email), body.Email, notify); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// POST /local/end-login-lock moves a running sign-in lock's end into the past, the local
	// stand-in for backdating lockout.lockedUntil on the dev table (TLP-005 AC4).
	http.HandleFunc("/local/end-login-lock", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Email string `json:"email"`
		}
		if !localPost(w, r, *origin, &body) {
			return
		}
		mem.SetLoginLockedUntil(localUser(body.Email), time.Now().UTC().Add(-time.Second).Format(time.RFC3339))
		w.WriteHeader(http.StatusNoContent)
	})

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", *origin)
		w.Header().Set("Access-Control-Allow-Headers", "authorization, content-type, x-local-user, x-local-session")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		body, _ := io.ReadAll(r.Body)
		key, params := routeKey(r.Method, r.URL.Path)
		query := map[string]string{}
		for k, v := range r.URL.Query() {
			query[k] = v[0]
		}
		headers := map[string]string{}
		for k, v := range r.Header {
			headers[strings.ToLower(k)] = v[0]
		}
		req := events.APIGatewayV2HTTPRequest{
			RouteKey: key, Body: string(body), PathParameters: params, QueryStringParameters: query, Headers: headers,
		}
		if email := r.Header.Get("X-Local-User"); email != "" {
			// X-Local-Session stands in for Cognito's origin_jti: the portal's fake login sends a
			// new one per sign-in, so the sessions list (TLP-009) sees each browser. Without it,
			// one fixed session per email. There is no real sign-in here, so every request
			// counts as a fresh one (auth_time now, TLP-040).
			hash := api.EmailHash(email)
			jti := "local-" + hash[32:48]
			if sid := r.Header.Get("X-Local-Session"); sid != "" {
				jti = "local-" + sid
			}
			req.RequestContext.Authorizer = &events.APIGatewayV2HTTPRequestContextAuthorizerDescription{
				JWT: &events.APIGatewayV2HTTPRequestContextAuthorizerJWTDescription{
					Claims: map[string]string{
						"sub": localUser(email), "email": email, "origin_jti": jti,
						"auth_time": authTime(r),
					},
				},
			}
		}
		res, err := h.Handle(r.Context(), req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		for k, v := range res.Headers {
			w.Header().Set(k, v)
		}
		w.WriteHeader(res.StatusCode)
		_, _ = io.WriteString(w, res.Body)
	})

	log.Printf("local API on http://%s (in-memory, no auth checks)", *addr)
	// The offline portal keeps its fake Cognito passwords in the browser and updates them after
	// a master password change (TLP-007); here every change is accepted, and a .test address
	// may ask for the failure after the Cognito step (TPASS-147).
	h.Passwords, h.FaultSwitch = localPasswords{}, true
	// The lost MFA device paths, with the offline login's passwords and a short wait (TLP-008).
	addMFAReset(h, *origin)

	log.Fatal(http.ListenAndServe(*addr, nil))
}

// localPost answers CORS for a /local/ helper and decodes its JSON body, which must name an
// email. It reports whether the handler goes on.
func localPost(w http.ResponseWriter, r *http.Request, origin string, body any) bool {
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Headers", "content-type")
	w.Header().Set("Access-Control-Allow-Methods", "POST")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return false
	}
	raw, _ := io.ReadAll(r.Body)
	var email struct {
		Email string `json:"email"`
	}
	if r.Method != http.MethodPost || json.Unmarshal(raw, &email) != nil || email.Email == "" || json.Unmarshal(raw, body) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return false
	}
	return true
}

// testKeyCheck stands in for Cloudflare: it passes only the token the Turnstile test site
// keys produce, so the offline portal's widget (with a test key) passes the check.
type testKeyCheck struct{}

func (testKeyCheck) Verify(_ context.Context, token string) (bool, error) {
	return token == "XXXX.DUMMY.TOKEN.XXXX", nil
}

// localPasswords stands in for Cognito's AdminSetUserPassword.
type localPasswords struct{}

func (localPasswords) SetPassword(context.Context, string, string) error { return nil }

// authTime is the auth_time claim: now, since there is no real sign-in here (TLP-040), unless
// a test sends X-Local-Auth-Time (Unix seconds) to stand in for an older sign-in (TPASS-160).
func authTime(r *http.Request) string {
	if t := r.Header.Get("X-Local-Auth-Time"); t != "" {
		if _, err := strconv.ParseInt(t, 10, 64); err == nil {
			return t
		}
	}
	return strconv.FormatInt(time.Now().Unix(), 10)
}
