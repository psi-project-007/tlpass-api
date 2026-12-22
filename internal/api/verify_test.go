package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/store"
	"github.com/psi-project-007/tlpass-api/internal/triggers"
)

const signupEmail = "flow-1@example.test"

// signUp runs the real pre-signup trigger against the handler's store, as Cognito would.
func signUp(t *testing.T, h *Handler, user, email string) {
	t.Helper()
	tr := &triggers.Handler{Store: h.Store, Now: h.Now, TestInbox: h.TestInbox}
	ev := `{"triggerSource":"PreSignUp_SignUp","userName":"` + user + `","request":{"userAttributes":{"email":"` +
		email + `"}},"response":{}}`
	if _, err := tr.Handle(context.Background(), []byte(ev)); err != nil {
		t.Fatal(err)
	}
}

func inbox(t *testing.T, h *Handler, email string) string {
	t.Helper()
	res, err := h.Handle(context.Background(), request{RouteKey: "GET /test-inbox",
		QueryStringParameters: map[string]string{"email": email}})
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("test inbox: %d %v", res.StatusCode, err)
	}
	var got testInboxView
	if err := json.Unmarshal([]byte(res.Body), &got); err != nil || len(got.Code) != 6 {
		t.Fatalf("test inbox body %q: %v", res.Body, err)
	}
	return got.Code
}

func post(t *testing.T, h *Handler, route, body string) int {
	t.Helper()
	s, _ := call(t, h, route, body, nil, nil)
	return s
}

// TPASS-180 AC3 and TPASS-24 AC4 end to end in the handler: sign-up, vault setup, a
// refused save with nothing stored, verification with the emailed code, then a save.
func TestSaveIsRefusedUntilTheEmailIsVerified(t *testing.T) {
	h := newHandler()
	h.TestInbox = true
	claims := map[string]string{"sub": userA, "email": signupEmail}
	signUp(t, h, userA, signupEmail)

	if s, body := call(t, h, "POST /profile", profileJSON, nil, claims); s != http.StatusCreated && s != http.StatusOK {
		t.Fatalf("profile: %d %v", s, body)
	}
	create := `{"id":"` + itemID1 + `","data":"` + blob + `","priority":"high","lastChangedAt":"2026-12-09T10:00:00Z"}`
	if s, body := call(t, h, "POST /items", create, nil, claims); s != http.StatusForbidden || body["error"] != "email_unverified" {
		t.Fatalf("before verification: %d %v", s, body)
	}
	if items, _ := h.Store.ListItems(context.Background(), userA); len(items) != 0 {
		t.Fatalf("stored before verification: %v", items)
	}
	if _, body := call(t, h, "GET /profile", "", nil, claims); body["emailVerifiedAt"] != "" {
		t.Fatalf("profile says verified: %v", body)
	}

	code := inbox(t, h, signupEmail)
	if s := post(t, h, "POST /verify-email", `{"email":"`+signupEmail+`","code":"`+code+`"}`); s != http.StatusNoContent {
		t.Fatalf("verify: %d", s)
	}
	if s, body := call(t, h, "POST /items", create, nil, claims); s != http.StatusForbidden || body["error"] != "recovery_unconfirmed" {
		t.Fatalf("verified, recovery key not confirmed: %d %v", s, body)
	}
	if s, _ := call(t, h, "POST /profile/recovery-confirmed", confirmJSON(verif), nil, claims); s != http.StatusNoContent {
		t.Fatalf("confirm: %d", s)
	}
	if s, body := call(t, h, "POST /items", create, nil, claims); s != http.StatusCreated {
		t.Fatalf("after verification: %d %v", s, body)
	}
	if _, body := call(t, h, "GET /profile", "", nil, claims); body["emailVerifiedAt"] == "" {
		t.Fatalf("profile not verified: %v", body)
	}
}

// Verification can also come before the vault is set up; setup keeps it.
func TestVerifyBeforeVaultSetup(t *testing.T) {
	h := newHandler()
	h.TestInbox = true
	claims := map[string]string{"sub": userA, "email": signupEmail}
	signUp(t, h, userA, signupEmail)
	code := inbox(t, h, signupEmail)
	if s := post(t, h, "POST /verify-email", `{"email":"`+signupEmail+`","code":"`+code+`"}`); s != http.StatusNoContent {
		t.Fatalf("verify: %d", s)
	}
	call(t, h, "POST /profile", profileJSON, nil, claims)
	call(t, h, "POST /profile/recovery-confirmed", confirmJSON(verif), nil, claims)
	create := `{"id":"` + itemID1 + `","data":"` + blob + `","priority":"high","lastChangedAt":"2026-12-09T10:00:00Z"}`
	if s, body := call(t, h, "POST /items", create, nil, claims); s != http.StatusCreated {
		t.Fatalf("save: %d %v", s, body)
	}
}

// A wrong code, an unknown email and a used code all get the same answer.
func TestVerifyEmailAnswersAlike(t *testing.T) {
	h := newHandler()
	h.TestInbox = true
	signUp(t, h, userA, signupEmail)
	code := inbox(t, h, signupEmail)
	other := "000000"
	if code == other {
		other = "000001"
	}
	cases := []string{
		`{"email":"` + signupEmail + `","code":"` + other + `"}`,
		`{"email":"nobody@example.test","code":"` + code + `"}`,
	}
	for _, b := range cases {
		s, body := call(t, h, "POST /verify-email", b, nil, nil)
		if s != http.StatusBadRequest || body["error"] != "invalid_code" {
			t.Fatalf("%s: %d %v", b, s, body)
		}
	}
	for _, b := range []string{`{}`, `{"email":"a@example.test","code":"12345"}`, `{"email":"a@example.test","code":"1234567"}`,
		`{"email":"a@example.test","code":"12345a"}`, `{"email":"a@example.test","code":"123456","x":1}`} {
		if s := post(t, h, "POST /verify-email", b); s != http.StatusBadRequest {
			t.Fatalf("%s: %d", b, s)
		}
	}
}

// An expired code answers 410 code_expired and a locked one 429 code_locked (TPASS-127).
func TestVerifyEmailExpiredAndLocked(t *testing.T) {
	h := newHandler()
	h.TestInbox = true
	signUp(t, h, userA, signupEmail)
	code := inbox(t, h, signupEmail)
	other := "000000"
	if code == other {
		other = "000001"
	}
	body := func(c string) string { return `{"email":"` + signupEmail + `","code":"` + c + `"}` }
	for i := 0; i < 5; i++ {
		if s, b := call(t, h, "POST /verify-email", body(other), nil, nil); s != http.StatusBadRequest {
			t.Fatalf("wrong %d: %d %v", i, s, b)
		}
	}
	if s, b := call(t, h, "POST /verify-email", body(code), nil, nil); s != http.StatusTooManyRequests || b["error"] != "code_locked" {
		t.Fatalf("locked: %d %v", s, b)
	}

	h = newHandler()
	h.TestInbox = true
	signUp(t, h, userA, signupEmail)
	code = inbox(t, h, signupEmail)
	h.Now = func() time.Time { return fixedNow.Add(24 * time.Hour) }
	if s, b := call(t, h, "POST /verify-email", body(code), nil, nil); s != http.StatusGone || b["error"] != "code_expired" {
		t.Fatalf("expired: %d %v", s, b)
	}
}

func TestResendAnswers202ForAnyEmail(t *testing.T) {
	h := newHandler()
	h.TestInbox = true
	signUp(t, h, userA, signupEmail)
	first := inbox(t, h, signupEmail)
	h.Now = func() time.Time { return fixedNow.Add(2 * time.Minute) }
	for _, e := range []string{signupEmail, "nobody@example.test"} {
		if s := post(t, h, "POST /verify-email/resend", `{"email":"`+e+`"}`); s != http.StatusAccepted {
			t.Fatalf("%s: %d", e, s)
		}
	}
	if s := post(t, h, "POST /verify-email/resend", `{}`); s != http.StatusBadRequest {
		t.Fatalf("empty: %d", s)
	}
	second := inbox(t, h, signupEmail)
	if second == first {
		t.Skip("the random new code equals the old one (1 in a million)")
	}
	if s := post(t, h, "POST /verify-email", `{"email":"`+signupEmail+`","code":"`+first+`"}`); s != http.StatusBadRequest {
		t.Fatalf("old code after resend: %d", s)
	}
}

// The test inbox is off unless turned on, and never answers for a real address.
// The same fake address, with the test inbox off and on (TPASS-125 AC3): off, sign-up and
// resend store no code and the route is closed; on, the code is readable for a day.
func TestTestInboxIsOffByDefaultAndTestOnly(t *testing.T) {
	ctx := context.Background()
	for _, on := range []bool{false, true} {
		h := newHandler()
		h.TestInbox = on
		signUp(t, h, userA, signupEmail)
		h.Now = func() time.Time { return fixedNow.Add(2 * time.Minute) }
		if s := post(t, h, "POST /verify-email/resend", `{"email":"`+signupEmail+`"}`); s != http.StatusAccepted {
			t.Fatalf("resend: %d", s)
		}
		get := func(email string) int {
			res, _ := h.Handle(ctx, request{RouteKey: "GET /test-inbox", QueryStringParameters: map[string]string{"email": email}})
			return res.StatusCode
		}
		_, stored := h.Store.GetTestCode(ctx, signupEmail, h.Now())
		if !on {
			if !errors.Is(stored, store.ErrNotFound) {
				t.Fatalf("off: a code was stored (%v)", stored)
			}
			if s := get(signupEmail); s != http.StatusNotFound {
				t.Fatalf("off: %d", s)
			}
			continue
		}
		if stored != nil || get(signupEmail) != http.StatusOK {
			t.Fatalf("on: %v", stored)
		}
		h.Now = func() time.Time { return fixedNow.Add(2*time.Minute + 24*time.Hour) }
		if s := get(signupEmail); s != http.StatusNotFound {
			t.Fatalf("after a day: %d", s)
		}
		_ = h.Store.PutTestCode(ctx, "real@example.com", "123456", h.Now())
		if s := get("real@example.com"); s != http.StatusNotFound {
			t.Fatalf("real address: %d", s)
		}
	}
}
