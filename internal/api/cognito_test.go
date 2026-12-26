package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-lambda-go/events"
	"github.com/psi-project-007/tlpass-api/internal/lockout"
)

// DEC-037, TPASS-139: the sign-in proxy. Fake data only; a fake Cognito stands in for the
// user pool and checks every SECRET_HASH.

const (
	proxyClient = "fakeclientid"
	proxySecret = "fake-client-secret"
	proxyEmail  = "proxy@example.test"
	rightProof  = "right-signature"
)

func wantHash(user string) string {
	m := hmac.New(sha256.New, []byte(proxySecret))
	m.Write([]byte(user + proxyClient))
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// fakeCognitoPool answers the calls the portal makes. A password answer is right only with
// rightProof as its signature. calls records each target and body it was sent.
type fakeCognitoPool struct {
	t      *testing.T
	blocks int
	calls  []string
	bodies []map[string]any
}

func (f *fakeCognitoPool) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(b, &body)
	op := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), cognitoTarget)
	f.calls, f.bodies = append(f.calls, op), append(f.bodies, body)
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	fail := func(kind, msg string) {
		w.Header().Set("X-Amzn-Errortype", kind)
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"__type": kind, "message": msg})
	}
	ap, _ := body["AuthParameters"].(map[string]any)
	cr, _ := body["ChallengeResponses"].(map[string]any)
	switch op {
	case "InitiateAuth":
		switch body["AuthFlow"] {
		case "USER_SRP_AUTH":
			if ap["SECRET_HASH"] != wantHash(ap["USERNAME"].(string)) {
				fail("NotAuthorizedException", "Unable to verify secret hash for client "+proxyClient)
				return
			}
			f.blocks++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ChallengeName": "PASSWORD_VERIFIER",
				"ChallengeParameters": map[string]string{
					"USER_ID_FOR_SRP": userA, "SECRET_BLOCK": "block-" + string(rune('a'+f.blocks)), "SRP_B": "b", "SALT": "s",
				},
			})
		case "REFRESH_TOKEN_AUTH":
			if ap["SECRET_HASH"] != wantHash(userA) {
				fail("NotAuthorizedException", "Unable to verify secret hash for client "+proxyClient)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"AuthenticationResult": map[string]string{"IdToken": "x.y.z"}})
		}
	case "RespondToAuthChallenge":
		if cr["SECRET_HASH"] != wantHash(cr["USERNAME"].(string)) {
			fail("NotAuthorizedException", "Unable to verify secret hash for client "+proxyClient)
			return
		}
		if cr["PASSWORD_CLAIM_SIGNATURE"] != rightProof {
			fail("NotAuthorizedException", wrongPassword)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"AuthenticationResult": map[string]string{
			"IdToken": "h." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"`+userA+`"}`)) + ".s", "RefreshToken": "fake-refresh",
		}})
	case "RevokeToken":
		if body["ClientSecret"] != proxySecret {
			fail("NotAuthorizedException", "bad secret")
			return
		}
		_, _ = w.Write([]byte("{}"))
	default:
		f.t.Errorf("unexpected call %s", op)
	}
}

func proxyHandler(t *testing.T) (*Handler, *fakeCognitoPool, *time.Time) {
	t.Helper()
	h := newVerifiedHandler(t)
	clock := fixedNow
	h.Now = func() time.Time { return clock }
	h.TestInbox = true
	fake := &fakeCognitoPool{t: t}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	h.ClientID, h.ClientSecret, h.CognitoEndpoint, h.HTTP = proxyClient, proxySecret, srv.URL, srv.Client()
	return h, fake, &clock
}

func proxied(t *testing.T, h *Handler, op string, body any, base64Body bool) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	req := events.APIGatewayV2HTTPRequest{
		RouteKey: "POST /cognito", Body: string(b),
		Headers: map[string]string{"x-amz-target": cognitoTarget + op, "content-type": "application/x-amz-json-1.1"},
	}
	if base64Body {
		req.Body, req.IsBase64Encoded = base64.StdEncoding.EncodeToString(b), true
	}
	res, err := h.Handle(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	_ = json.Unmarshal([]byte(res.Body), &out)
	return res.StatusCode, out
}

// signIn runs the two password steps through the proxy (the body base64-encoded, as API
// Gateway passes application/x-amz-json-1.1) and returns the password answer's status.
func signIn(t *testing.T, h *Handler, signature string) int {
	t.Helper()
	s, out := proxied(t, h, "InitiateAuth", map[string]any{
		"ClientId": proxyClient, "AuthFlow": "USER_SRP_AUTH",
		"AuthParameters": map[string]string{"USERNAME": proxyEmail, "SRP_A": "a"},
	}, true)
	if s != http.StatusOK {
		t.Fatalf("first step: %d %v", s, out)
	}
	cp := out["ChallengeParameters"].(map[string]any)
	s, _ = proxied(t, h, "RespondToAuthChallenge", map[string]any{
		"ClientId": proxyClient, "ChallengeName": "PASSWORD_VERIFIER",
		"ChallengeResponses": map[string]string{
			"USERNAME": cp["USER_ID_FOR_SRP"].(string), "PASSWORD_CLAIM_SECRET_BLOCK": cp["SECRET_BLOCK"].(string),
			"PASSWORD_CLAIM_SIGNATURE": signature, "TIMESTAMP": "t",
		},
	}, false)
	return s
}

// TPASS-139 AC2 (DEC-037): the proxy adds SECRET_HASH to both steps, counts each wrong
// password Cognito reports, and the 5th starts the lock and sends one email at once.
func TestProxyLocksOnTheFifthWrongPassword(t *testing.T) {
	h, _, clock := proxyHandler(t)
	ctx := context.Background()
	for i := 1; i < lockout.Limit; i++ {
		if s := signIn(t, h, "wrong"); s != http.StatusBadRequest {
			t.Fatalf("wrong password %d: %d", i, s)
		}
		*clock = clock.Add(time.Minute)
	}
	if l, _ := h.Store.GetLoginLockout(ctx, userA); l.Attempts != 4 || l.LockedUntil != "" {
		t.Fatalf("after 4: %+v", l)
	}
	fifth := *clock
	signIn(t, h, "wrong")
	l, _ := h.Store.GetLoginLockout(ctx, userA)
	if want := fifth.Add(lockout.Lock).UTC().Format(time.RFC3339); l.LockedUntil != want || !l.CaptchaRequired {
		t.Fatalf("after 5: %+v, want lockedUntil %s", l, want)
	}
	if notes, _ := h.Store.GetTestNotes(ctx, proxyEmail, *clock); len(notes) != 1 || notes[0] != lockout.Subject {
		t.Fatalf("lock emails %q", notes)
	}
}

// TPASS-27 AC5 (DEC-037): 4 wrong passwords and a right 5th count 4, start no lock and send
// no email; the post-authentication trigger then clears the count.
func TestProxyFourWrongThenRight(t *testing.T) {
	h, _, clock := proxyHandler(t)
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		signIn(t, h, "wrong")
	}
	if s := signIn(t, h, rightProof); s != http.StatusOK {
		t.Fatalf("right password: %d", s)
	}
	l, _ := h.Store.GetLoginLockout(ctx, userA)
	if l.Attempts != 4 || l.LockedUntil != "" || l.CaptchaRequired {
		t.Fatalf("after 4 wrong and 1 right: %+v", l)
	}
	if notes, _ := h.Store.GetTestNotes(ctx, proxyEmail, *clock); len(notes) != 0 {
		t.Fatalf("lock emails %q", notes)
	}
}

// A refresh token the proxy saw issued is refreshed with SECRET_HASH for its account; the
// client secret is added where Cognito takes it whole; nothing else gets through.
func TestProxyRefreshSecretAndRefusals(t *testing.T) {
	h, fake, _ := proxyHandler(t)
	signIn(t, h, rightProof)
	s, out := proxied(t, h, "InitiateAuth", map[string]any{
		"ClientId": proxyClient, "AuthFlow": "REFRESH_TOKEN_AUTH", "AuthParameters": map[string]string{"REFRESH_TOKEN": "fake-refresh"},
	}, true)
	if s != http.StatusOK {
		t.Fatalf("refresh: %d %v", s, out)
	}
	if s, out := proxied(t, h, "RevokeToken", map[string]any{"ClientId": proxyClient, "Token": "fake-refresh"}, false); s != http.StatusOK {
		t.Fatalf("revoke: %d %v", s, out)
	}
	before := len(fake.calls)
	for _, c := range []struct {
		op   string
		body map[string]any
	}{
		{"AdminDeleteUser", map[string]any{"UserPoolId": "x", "Username": "y"}},
		{"InitiateAuth", map[string]any{"ClientId": "another-client", "AuthFlow": "USER_SRP_AUTH", "AuthParameters": map[string]string{"USERNAME": proxyEmail}}},
		{"InitiateAuth", map[string]any{"ClientId": proxyClient, "AuthFlow": "USER_PASSWORD_AUTH", "AuthParameters": map[string]string{"USERNAME": proxyEmail}}},
	} {
		if s, _ := proxied(t, h, c.op, c.body, false); s != http.StatusBadRequest {
			t.Errorf("%s %v: %d", c.op, c.body, s)
		}
	}
	if len(fake.calls) != before {
		t.Fatalf("refused calls reached Cognito: %v", fake.calls[before:])
	}
}

// Without the client secret configured (cmd/local) the route does not exist.
func TestProxyOffWithoutSecret(t *testing.T) {
	h := newHandler()
	if s, _ := proxied(t, h, "InitiateAuth", map[string]any{}, false); s != http.StatusNotFound {
		t.Fatalf("status %d", s)
	}
}
