package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/lockout"
	"github.com/psi-project-007/tlpass-api/internal/store"
)

// The sign-in proxy (TLP-005, DEC-037). The portal's Amplify sends its Cognito user pool
// calls to POST /cognito instead of Cognito, and this handler forwards them. The app client
// has a client secret that only this handler holds, so Cognito refuses a sign-in step that
// does not come through here: every password answer passes this handler, which counts the
// wrong ones (lockout.Failed). It adds the secret (SECRET_HASH or ClientSecret) to each call
// and changes nothing else.

// cognitoTarget is the X-Amz-Target prefix of the Cognito user pool API.
const cognitoTarget = "AWSCognitoIdentityProviderService."

// proxiedOps are the calls the portal makes, and which secret each one needs.
var proxiedOps = map[string]string{
	"InitiateAuth":              "hash",
	"RespondToAuthChallenge":    "hash",
	"SignUp":                    "hash",
	"ConfirmSignUp":             "hash",
	"ResendConfirmationCode":    "hash",
	"AssociateSoftwareToken":    "",
	"VerifySoftwareToken":       "",
	"GetUser":                   "",
	"GlobalSignOut":             "",
	"RevokeToken":               "secret",
	"GetTokensFromRefreshToken": "secret",
}

// signinTTL outlives a Cognito sign-in session (3 minutes by default), so a password answer
// always finds the record its first step left.
const signinTTL = 10 * time.Minute

// refreshTTL outlives the refresh token (TLP-016: 7 days).
const refreshTTL = 8 * 24 * time.Hour

// wrongPassword is Cognito's answer to a wrong password at PASSWORD_VERIFIER.
const wrongPassword = "Incorrect username or password."

func hashID(prefix, v string) string {
	sum := sha256.Sum256([]byte(v))
	return prefix + hex.EncodeToString(sum[:])
}

// secretHash is Cognito's SECRET_HASH: Base64(HMAC-SHA256(client secret, username + client id)).
func (h *Handler) secretHash(username string) string {
	m := hmac.New(sha256.New, []byte(h.ClientSecret))
	m.Write([]byte(username + h.ClientID))
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}

func (h *Handler) cognito(ctx context.Context, req request) response {
	if h.ClientID == "" || h.ClientSecret == "" || h.CognitoEndpoint == "" {
		return errorResponse(http.StatusNotFound, "not_found")
	}
	target := header(req, "x-amz-target")
	op, ok := strings.CutPrefix(target, cognitoTarget)
	need, known := proxiedOps[op]
	if !ok || !known {
		return errorResponse(http.StatusBadRequest, "unsupported_operation")
	}
	raw := []byte(req.Body)
	if req.IsBase64Encoded {
		var err error
		if raw, err = base64.StdEncoding.DecodeString(req.Body); err != nil {
			return errorResponse(http.StatusBadRequest, "invalid_request")
		}
	}
	var body map[string]any
	if json.Unmarshal(raw, &body) != nil || body == nil {
		return errorResponse(http.StatusBadRequest, "invalid_request")
	}
	if id, has := body["ClientId"]; has && id != h.ClientID {
		return errorResponse(http.StatusBadRequest, "invalid_client")
	}

	var after func(status int, out map[string]any)
	switch need {
	case "hash":
		var err error
		if after, err = h.prepareHashed(ctx, op, body); err != nil {
			if errors.Is(err, errBadRequest) {
				return errorResponse(http.StatusBadRequest, "invalid_request")
			}
			return internal(err)
		}
	case "secret":
		body["ClientSecret"] = h.ClientSecret
	}

	status, out, resHeaders, err := h.forward(ctx, target, body)
	if err != nil {
		return internal(err)
	}
	var parsed map[string]any
	_ = json.Unmarshal(out, &parsed)
	if after != nil {
		after(status, parsed)
	}
	if status == http.StatusOK {
		h.rememberRefresh(ctx, parsed)
	}
	return response{StatusCode: status, Headers: resHeaders, Body: string(out)}
}

var errBadRequest = errors.New("bad request")

func params(body map[string]any, name string) map[string]any {
	m, _ := body[name].(map[string]any)
	if m == nil {
		m = map[string]any{}
		body[name] = m
	}
	return m
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

// prepareHashed adds SECRET_HASH to a call that needs one and returns what to do with
// Cognito's answer: at the first sign-in step, remember the account; at the password
// answer, count a wrong password.
func (h *Handler) prepareHashed(ctx context.Context, op string, body map[string]any) (func(int, map[string]any), error) {
	now := h.Now()
	switch op {
	case "InitiateAuth":
		ap := params(body, "AuthParameters")
		switch str(body, "AuthFlow") {
		case "USER_SRP_AUTH":
			email := str(ap, "USERNAME")
			if email == "" {
				return nil, errBadRequest
			}
			ap["SECRET_HASH"] = h.secretHash(email)
			return func(status int, out map[string]any) {
				if status != http.StatusOK || str(out, "ChallengeName") != "PASSWORD_VERIFIER" {
					return
				}
				cp, _ := out["ChallengeParameters"].(map[string]any)
				block, user := str(cp, "SECRET_BLOCK"), str(cp, "USER_ID_FOR_SRP")
				if block == "" || user == "" {
					return
				}
				// The password answer echoes SECRET_BLOCK; Cognito's own answer names the account.
				if err := h.Store.PutSignin(ctx, hashID("pw#", block),
					store.SigninRecord{EmailHash: EmailHash(email), Email: email, User: user}, now.Add(signinTTL)); err != nil {
					logErr("sign-in record not stored", err)
				}
			}, nil
		case "REFRESH_TOKEN_AUTH", "REFRESH_TOKEN":
			rec, err := h.Store.GetSignin(ctx, hashID("rt#", str(ap, "REFRESH_TOKEN")), now)
			if errors.Is(err, store.ErrNotFound) {
				// Unknown here: Cognito refuses it for want of SECRET_HASH, as for a revoked token.
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			ap["SECRET_HASH"] = h.secretHash(rec.User)
			return nil, nil
		default:
			return nil, errBadRequest
		}
	case "RespondToAuthChallenge":
		cr := params(body, "ChallengeResponses")
		user := str(cr, "USERNAME")
		if user == "" {
			return nil, errBadRequest
		}
		cr["SECRET_HASH"] = h.secretHash(user)
		if str(body, "ChallengeName") != "PASSWORD_VERIFIER" {
			return nil, nil
		}
		block := str(cr, "PASSWORD_CLAIM_SECRET_BLOCK")
		return func(status int, out map[string]any) {
			rec, err := h.Store.TakeSignin(ctx, hashID("pw#", block), now)
			if err != nil {
				// No record of the first step (its write failed): count against the name in
				// the answer, without the email, rather than not at all.
				rec = store.SigninRecord{User: user}
			}
			if status != http.StatusBadRequest || !strings.HasSuffix(str(out, "__type"), "NotAuthorizedException") ||
				str(out, "message") != wrongPassword {
				return
			}
			// Counted against the account Cognito named at the first step.
			if _, err := lockout.Failed(ctx, h.Store, now, rec.User, rec.Email, h.notify); err != nil {
				logErr("wrong password not counted", err)
			}
		}, nil
	default: // SignUp, ConfirmSignUp, ResendConfirmationCode
		user := str(body, "Username")
		if user == "" {
			return nil, errBadRequest
		}
		body["SecretHash"] = h.secretHash(user)
		return nil, nil
	}
}

// rememberRefresh keeps the account of each refresh token Cognito issues, which its later
// refresh needs for SECRET_HASH. The ID token comes straight from Cognito here.
func (h *Handler) rememberRefresh(ctx context.Context, out map[string]any) {
	ar, _ := out["AuthenticationResult"].(map[string]any)
	rt, id := str(ar, "RefreshToken"), str(ar, "IdToken")
	if rt == "" || id == "" {
		return
	}
	parts := strings.Split(id, ".")
	if len(parts) != 3 {
		return
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct {
		Sub string `json:"sub"`
	}
	if err != nil || json.Unmarshal(payload, &claims) != nil || claims.Sub == "" {
		return
	}
	if err := h.Store.PutSignin(ctx, hashID("rt#", rt), store.SigninRecord{User: claims.Sub}, h.Now().Add(refreshTTL)); err != nil {
		logErr("refresh token not remembered", err)
	}
}

// forward sends the call to Cognito and returns its status, body and the headers the
// portal's Amplify reads.
func (h *Handler) forward(ctx context.Context, target string, body map[string]any) (int, []byte, map[string]string, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return 0, nil, nil, err
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, h.CognitoEndpoint, bytes.NewReader(b))
	if err != nil {
		return 0, nil, nil, err
	}
	hr.Header.Set("Content-Type", "application/x-amz-json-1.1")
	hr.Header.Set("X-Amz-Target", target)
	client := h.HTTP
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	res, err := client.Do(hr)
	if err != nil {
		return 0, nil, nil, err
	}
	defer res.Body.Close()
	out, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return 0, nil, nil, err
	}
	hdrs := map[string]string{"Content-Type": "application/x-amz-json-1.1"}
	if v := res.Header.Get("X-Amzn-Errortype"); v != "" {
		hdrs["x-amzn-ErrorType"] = v
	}
	if v := res.Header.Get("X-Amzn-Requestid"); v != "" {
		hdrs["x-amzn-RequestId"] = v
	}
	return res.StatusCode, out, hdrs, nil
}

func logErr(msg string, err error) { slog.Error(msg, "err", err) }
