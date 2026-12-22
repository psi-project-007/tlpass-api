package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-lambda-go/events"
	"github.com/psi-project-007/tlpass-api/internal/session"
	"github.com/psi-project-007/tlpass-api/internal/store"
)

const (
	userA   = "11111111-aaaa-4aaa-8aaa-111111111111"
	itemID1 = "0f8fad5b-d9cb-469f-a165-70867728950e"
	slot    = "v1.AAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	blob    = "v1.BBBBBBBBBBBBBBBB.BBBBBBBBBBBBBBBBBBBBBBBB"
	verif   = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
)

var fixedNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func newHandler() *Handler {
	return &Handler{Store: store.NewMemory(), Now: func() time.Time { return fixedNow }}
}

const userB = "22222222-bbbb-4bbb-8bbb-222222222222"

// newVerifiedHandler is newHandler with set-up, email-verified profiles for userA and userB,
// so item tests are about the item routes and not the TLP-002 guard.
func newVerifiedHandler(t *testing.T) *Handler {
	t.Helper()
	h := newHandler()
	ctx := context.Background()
	for _, u := range []string{userA, userB} {
		hash := store.EmailHash(u + "@example.test")
		if err := h.Store.CreateSignup(ctx, u, hash, "2026-12-09T09:00:00Z", store.Verification{CodeHash: "h"}); err != nil {
			t.Fatal(err)
		}
		if err := h.Store.VerifyEmail(ctx, u, "h", 5, "2026-12-09T09:30:00Z"); err != nil {
			t.Fatal(err)
		}
		if err := h.Store.CreateProfile(ctx, u, hash, store.Profile{CreatedAt: "2026-12-09T09:00:00Z"}); err != nil {
			t.Fatal(err)
		}
		if err := h.Store.ConfirmRecovery(ctx, u, "2026-12-09T09:05:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func call(t *testing.T, h *Handler, routeKey, body string, path map[string]string, claims map[string]string) (int, map[string]any) {
	t.Helper()
	req := events.APIGatewayV2HTTPRequest{RouteKey: routeKey, Body: body, PathParameters: path}
	// "GET /items?nextToken=x" sends x as a query parameter on route "GET /items".
	if route, query, ok := strings.Cut(routeKey, "?"); ok {
		values, _ := url.ParseQuery(query)
		req.RouteKey, req.QueryStringParameters = route, map[string]string{}
		for k := range values {
			req.QueryStringParameters[k] = values.Get(k)
		}
	}
	if claims != nil && claims["origin_jti"] == "" {
		// Most tests are about the route itself: give the caller a live session first.
		claims = withSession(t, h, claims)
	}
	if claims != nil {
		req.RequestContext.Authorizer = &events.APIGatewayV2HTTPRequestContextAuthorizerDescription{
			JWT: &events.APIGatewayV2HTTPRequestContextAuthorizerJWTDescription{Claims: claims},
		}
	}
	res, err := h.Handle(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if res.Headers["Cache-Control"] != "no-store" {
		t.Errorf("%s: Cache-Control = %q", routeKey, res.Headers["Cache-Control"])
	}
	out := map[string]any{}
	if res.Body != "" {
		if err := json.Unmarshal([]byte(res.Body), &out); err != nil {
			t.Fatalf("%s: body %q: %v", routeKey, res.Body, err)
		}
	}
	return res.StatusCode, out
}

// withSession copies the claims with an origin_jti and records that session in the store.
func withSession(t *testing.T, h *Handler, claims map[string]string) map[string]string {
	t.Helper()
	out := map[string]string{"origin_jti": "jti-" + claims["sub"]}
	for k, v := range claims {
		out[k] = v
	}
	rec := session.New(out["origin_jti"], "test", "", h.Now())
	if err := h.Store.CreateSession(context.Background(), out["sub"], rec); err != nil && !errors.Is(err, store.ErrExists) {
		t.Fatal(err)
	}
	return out
}

var userClaims = map[string]string{"sub": userA, "email": "Demo@Example.test "}

const profileJSON = `{"kdf":{"type":"argon2id","memory":64,"iterations":3,"parallelism":4},
	"slots":{"master":"` + slot + `","recovery":"` + slot + `"},"recoveryVerifier":"` + verif + `"}`

func TestPreloginUnknownEmailGetsDefaults(t *testing.T) {
	h := newHandler()
	res, err := h.Handle(context.Background(), events.APIGatewayV2HTTPRequest{
		RouteKey: "GET /prelogin", QueryStringParameters: map[string]string{"email": "nobody@example.test"},
	})
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("status %d err %v", res.StatusCode, err)
	}
	if res.Body != `{"kdf":{"type":"argon2id","memory":64,"iterations":3,"parallelism":4}}` {
		t.Errorf("body %s", res.Body)
	}
}

func prelogin(t *testing.T, h *Handler, email string) events.APIGatewayV2HTTPResponse {
	t.Helper()
	res, err := h.Handle(context.Background(), events.APIGatewayV2HTTPRequest{
		RouteKey: "GET /prelogin", QueryStringParameters: map[string]string{"email": email},
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func jsonKeys(t *testing.T, body string) []string {
	t.Helper()
	var out map[string]map[string]any
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("body %q: %v", body, err)
	}
	var keys []string
	for k, inner := range out {
		keys = append(keys, k)
		for ik := range inner {
			keys = append(keys, k+"."+ik)
		}
	}
	sort.Strings(keys)
	return keys
}

// TPASS-134: a registered email gets its stored settings; an unknown one, or one whose vault is
// not set up yet, gets the defaults in the same shape, status and headers.
func TestPreloginSameShapeForRegisteredAndUnknown(t *testing.T) {
	h := newHandler()
	ctx := context.Background()
	stored := store.KDF{Type: "argon2id", Memory: 128, Iterations: 4, Parallelism: 4}
	if err := h.Store.CreateSignup(ctx, userA, EmailHash("demo@example.test"), "2026-12-09T12:00:00Z", store.Verification{}); err != nil {
		t.Fatal(err)
	}
	if err := h.Store.CreateProfile(ctx, userA, EmailHash("demo@example.test"), store.Profile{
		KDF: stored, Slots: store.Slots{Master: slot, Recovery: slot}, RecoveryVerifierHash: verif,
	}); err != nil {
		t.Fatal(err)
	}
	const otherUser = "22222222-bbbb-4bbb-8bbb-222222222222"
	if err := h.Store.CreateSignup(ctx, otherUser, EmailHash("pending@example.test"), "2026-12-09T12:00:00Z", store.Verification{}); err != nil {
		t.Fatal(err)
	}

	registered := prelogin(t, h, " Demo@Example.TEST")
	if registered.Body != `{"kdf":{"type":"argon2id","memory":128,"iterations":4,"parallelism":4}}` {
		t.Errorf("registered body %s", registered.Body)
	}
	for _, email := range []string{"nobody@example.test", "pending@example.test"} {
		other := prelogin(t, h, email)
		if other.Body != `{"kdf":{"type":"argon2id","memory":64,"iterations":3,"parallelism":4}}` {
			t.Errorf("%s body %s", email, other.Body)
		}
		if other.StatusCode != registered.StatusCode {
			t.Errorf("%s status %d, registered %d", email, other.StatusCode, registered.StatusCode)
		}
		if got, want := jsonKeys(t, other.Body), jsonKeys(t, registered.Body); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s keys %v, registered %v", email, got, want)
		}
		if len(other.Headers) != len(registered.Headers) {
			t.Errorf("%s headers %v, registered %v", email, other.Headers, registered.Headers)
		}
		for k, v := range registered.Headers {
			if other.Headers[k] != v {
				t.Errorf("%s header %s = %q, registered %q", email, k, other.Headers[k], v)
			}
		}
	}
}

func TestPreloginRejectsMissingEmail(t *testing.T) {
	if res := prelogin(t, newHandler(), ""); res.StatusCode != http.StatusBadRequest {
		t.Errorf("status %d", res.StatusCode)
	}
}

func TestProtectedRouteNeedsUser(t *testing.T) {
	status, _ := call(t, newHandler(), "GET /items", "", nil, nil)
	if status != http.StatusUnauthorized {
		t.Errorf("status %d", status)
	}
}

// signedUpA writes userA's sign-up record, as the pre-signup trigger does, so vault setup
// has a live sign-up to complete (TPASS-128).
func signedUpA(t *testing.T, h *Handler) {
	t.Helper()
	if err := h.Store.CreateSignup(context.Background(), userA, store.EmailHash(userClaims["email"]), "2026-12-09T09:00:00Z",
		store.Verification{CodeHash: "h"}); err != nil {
		t.Fatal(err)
	}
}

// Vault setup needs a live sign-up: none, or one the cleanup has claimed, gets 404 and
// leaves nothing behind (TPASS-128).
func TestProfileSetupNeedsALiveSignup(t *testing.T) {
	h := newHandler()
	if s, b := call(t, h, "POST /profile", profileJSON, nil, userClaims); s != http.StatusNotFound || b["error"] != "signup_not_found" {
		t.Fatalf("no sign-up: %d %v", s, b)
	}
	signedUpA(t, h)
	if err := h.Store.ClaimCleanup(context.Background(), userA, "2026-12-24T03:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if s, _ := call(t, h, "POST /profile", profileJSON, nil, userClaims); s != http.StatusNotFound {
		t.Fatalf("claimed: %d", s)
	}
	if _, err := h.Store.GetProfile(context.Background(), userA); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("profile after a refused setup: %v", err)
	}
}

func TestProfileLifecycle(t *testing.T) {
	h := newHandler()
	signedUpA(t, h)
	if s, _ := call(t, h, "GET /profile", "", nil, userClaims); s != http.StatusNotFound {
		t.Fatalf("before create: %d", s)
	}
	s, body := call(t, h, "POST /profile", profileJSON, nil, userClaims)
	if s != http.StatusOK || body["recoveryKeyRequired"] != true {
		t.Fatalf("create: %d %v", s, body)
	}
	// GET /profile returns only these fields (TPASS-136).
	_, body = call(t, h, "GET /profile", "", nil, userClaims)
	keys := []string{}
	for k := range body {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if strings.Join(keys, ",") != "emailVerifiedAt,kdf,recoveryKeyRequired,settings,slots" {
		t.Errorf("fields %v", keys)
	}
	if slots := body["slots"].(map[string]any); len(slots) != 1 || slots["master"] == nil {
		t.Errorf("slots %v", slots)
	}
	if s, _ := call(t, h, "POST /profile", profileJSON, nil, userClaims); s != http.StatusConflict {
		t.Errorf("second create: %d", s)
	}
	if s, _ := call(t, h, "POST /profile/recovery-confirmed", confirmJSON(verif), nil, userClaims); s != http.StatusNoContent {
		t.Errorf("confirm: %d", s)
	}
	_, body = call(t, h, "GET /profile", "", nil, userClaims)
	if body["recoveryKeyRequired"] != false {
		t.Errorf("after confirm: %v", body)
	}

	// The prelogin record uses the normalized email.
	kdf, err := h.Store.GetPrelogin(context.Background(), EmailHash("demo@example.test"))
	if err != nil || kdf != store.DefaultKDF {
		t.Errorf("prelogin %v %v", kdf, err)
	}

	// The server keeps only the hash of the verifier.
	p, _ := h.Store.GetProfile(context.Background(), userA)
	if p.RecoveryVerifierHash == verif || len(p.RecoveryVerifierHash) != 64 {
		t.Errorf("verifier stored as %q", p.RecoveryVerifierHash)
	}
}

func TestCreateProfileRejectsWeakKDFAndBadSlots(t *testing.T) {
	cases := map[string]string{
		"weak kdf":     `{"kdf":{"type":"argon2id","memory":32,"iterations":3,"parallelism":4},"slots":{"master":"` + slot + `","recovery":"` + slot + `"},"recoveryVerifier":"` + verif + `"}`,
		"bad slot":     `{"kdf":{"type":"argon2id","memory":64,"iterations":3,"parallelism":4},"slots":{"master":"plain","recovery":"` + slot + `"},"recoveryVerifier":"` + verif + `"}`,
		"extra field":  `{"kdf":{"type":"argon2id","memory":64,"iterations":3,"parallelism":4},"slots":{"master":"` + slot + `","recovery":"` + slot + `"},"recoveryVerifier":"` + verif + `","email":"x"}`,
		"bad verifier": `{"kdf":{"type":"argon2id","memory":64,"iterations":3,"parallelism":4},"slots":{"master":"` + slot + `","recovery":"` + slot + `"},"recoveryVerifier":"short"}`,
	}
	for name, body := range cases {
		if s, _ := call(t, newHandler(), "POST /profile", body, nil, userClaims); s != http.StatusBadRequest {
			t.Errorf("%s: %d", name, s)
		}
	}
	noEmail := map[string]string{"sub": userA}
	if s, _ := call(t, newHandler(), "POST /profile", profileJSON, nil, noEmail); s != http.StatusBadRequest {
		t.Errorf("access token: %d", s)
	}
}

func itemJSON(version int) string {
	v, _ := json.Marshal(map[string]any{
		"id": itemID1, "data": blob, "priority": "high", "lastChangedAt": "2026-12-09T10:00:00Z", "version": version,
	})
	return string(v)
}

func TestItemLifecycle(t *testing.T) {
	h := newVerifiedHandler(t)
	path := map[string]string{"id": itemID1}

	s, body := call(t, h, "POST /items", `{"id":"`+itemID1+`","data":"`+blob+`","priority":"high","lastChangedAt":"2026-12-09T10:00:00Z"}`, nil, userClaims)
	if s != http.StatusCreated || body["version"] != 1.0 {
		t.Fatalf("create: %d %v", s, body)
	}

	s, body = call(t, h, "PUT /items/{id}", itemJSON(1), path, userClaims)
	if s != http.StatusOK || body["version"] != 2.0 {
		t.Fatalf("update: %d %v", s, body)
	}

	// A save based on version 1 now conflicts and returns the stored copy.
	s, body = call(t, h, "PUT /items/{id}", itemJSON(1), path, userClaims)
	if s != http.StatusConflict || body["item"].(map[string]any)["version"] != 2.0 {
		t.Fatalf("stale update: %d %v", s, body)
	}

	// Only an item in Trash can be deleted for good.
	if s, _ := call(t, h, "DELETE /items/{id}", "", path, userClaims); s != http.StatusNotFound {
		t.Errorf("delete outside trash: %d", s)
	}
	s, body = call(t, h, "POST /items/{id}/trash", "", path, userClaims)
	if s != http.StatusOK || body["deletedAt"] != "2026-12-09T12:00:00Z" || body["purgeAt"] != "2027-01-08T12:00:00Z" {
		t.Fatalf("trash: %d %v", s, body)
	}
	s, body = call(t, h, "POST /items/{id}/restore", "", path, userClaims)
	if s != http.StatusOK || body["deletedAt"] != nil || body["version"] != 4.0 {
		t.Fatalf("restore: %d %v", s, body)
	}
	call(t, h, "POST /items/{id}/trash", "", path, userClaims)
	if s, _ := call(t, h, "DELETE /items/trash", "", nil, userClaims); s != http.StatusNoContent {
		t.Errorf("empty trash: %d", s)
	}
	_, body = call(t, h, "GET /items", "", nil, userClaims)
	if n := len(body["items"].([]any)); n != 0 {
		t.Errorf("items after empty trash: %d", n)
	}
}

func TestItemsAreSeparatedByUser(t *testing.T) {
	h := newVerifiedHandler(t)
	call(t, h, "POST /items", `{"id":"`+itemID1+`","data":"`+blob+`","priority":"low","lastChangedAt":"2026-12-09T10:00:00Z"}`, nil, userClaims)
	other := map[string]string{"sub": userB}
	_, body := call(t, h, "GET /items", "", nil, other)
	if n := len(body["items"].([]any)); n != 0 {
		t.Errorf("other user sees %d items", n)
	}
	if s, _ := call(t, h, "PUT /items/{id}", itemJSON(1), map[string]string{"id": itemID1}, other); s != http.StatusNotFound {
		t.Errorf("other user update: %d", s)
	}
}

func TestCreateItemValidation(t *testing.T) {
	bad := []string{
		`{"id":"not-a-uuid","data":"` + blob + `","priority":"high","lastChangedAt":"2026-12-09T10:00:00Z"}`,
		`{"id":"` + itemID1 + `","data":"plaintext","priority":"high","lastChangedAt":"2026-12-09T10:00:00Z"}`,
		`{"id":"` + itemID1 + `","data":"` + blob + `","priority":"urgent","lastChangedAt":"2026-12-09T10:00:00Z"}`,
		`{"id":"` + itemID1 + `","data":"` + blob + `","priority":"high","lastChangedAt":"yesterday"}`,
	}
	for _, b := range bad {
		if s, _ := call(t, newVerifiedHandler(t), "POST /items", b, nil, userClaims); s != http.StatusBadRequest {
			t.Errorf("%s: %d", b, s)
		}
	}
}

// TPASS-180: a repeated id, extra fields and an oversized entry are refused.
func TestCreateItemRules(t *testing.T) {
	h := newVerifiedHandler(t)
	valid := `{"id":"` + itemID1 + `","data":"` + blob + `","priority":"medium","lastChangedAt":"2026-12-09T10:00:00Z"}`
	s, body := call(t, h, "POST /items", valid, nil, userClaims)
	if s != http.StatusCreated || body["version"] != 1.0 || body["updatedAt"] != "2026-12-09T12:00:00.000000Z" {
		t.Fatalf("create: %d %v", s, body)
	}
	if s, _ := call(t, h, "POST /items", valid, nil, userClaims); s != http.StatusConflict {
		t.Errorf("repeated id: %d", s)
	}

	atLimit := "v1.BBBBBBBBBBBBBBBB." + strings.Repeat("B", 16*1024-20)
	overLimit := atLimit + "B"
	item := func(id, data string) string {
		return `{"id":"` + id + `","data":"` + data + `","priority":"low","lastChangedAt":"2026-12-09T10:00:00Z"}`
	}
	if s, _ := call(t, h, "POST /items", item("1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed", atLimit), nil, userClaims); s != http.StatusCreated {
		t.Errorf("16 KB entry: %d", s)
	}
	bad := map[string]string{
		"over 16 KB":       item("6ec0bd7f-11c0-43da-975e-2a8ad9ebae0b", overLimit),
		"not v1":           item("6ec0bd7f-11c0-43da-975e-2a8ad9ebae0b", "v2.BBBBBBBBBBBBBBBB.BBBBBBBBBBBBBBBBBBBBBBBB"),
		"plain name":       `{"id":"6ec0bd7f-11c0-43da-975e-2a8ad9ebae0b","data":"` + blob + `","priority":"low","lastChangedAt":"2026-12-09T10:00:00Z","name":"Fake Mail"}`,
		"plain password":   `{"id":"6ec0bd7f-11c0-43da-975e-2a8ad9ebae0b","data":"` + blob + `","priority":"low","lastChangedAt":"2026-12-09T10:00:00Z","password":"x"}`,
		"client deletedAt": `{"id":"6ec0bd7f-11c0-43da-975e-2a8ad9ebae0b","data":"` + blob + `","priority":"low","lastChangedAt":"2026-12-09T10:00:00Z","deletedAt":"2026-12-09T10:00:00Z"}`,
	}
	for name, b := range bad {
		if s, _ := call(t, h, "POST /items", b, nil, userClaims); s != http.StatusBadRequest {
			t.Errorf("%s: %d", name, s)
		}
	}
}

// TPASS-197: PUT applies the same body rules as POST.
func TestUpdateItemRules(t *testing.T) {
	h := newVerifiedHandler(t)
	call(t, h, "POST /items", `{"id":"`+itemID1+`","data":"`+blob+`","priority":"high","lastChangedAt":"2026-12-09T10:00:00Z"}`, nil, userClaims)
	path := map[string]string{"id": itemID1}
	bad := map[string]string{
		"plaintext data": `{"data":"plaintext","priority":"high","lastChangedAt":"2026-12-09T10:00:00Z","version":1}`,
		"bad priority":   `{"data":"` + blob + `","priority":"urgent","lastChangedAt":"2026-12-09T10:00:00Z","version":1}`,
		"bad date":       `{"data":"` + blob + `","priority":"high","lastChangedAt":"today","version":1}`,
		"extra field":    `{"data":"` + blob + `","priority":"high","lastChangedAt":"2026-12-09T10:00:00Z","version":1,"notes":"x"}`,
		"no version":     `{"data":"` + blob + `","priority":"high","lastChangedAt":"2026-12-09T10:00:00Z"}`,
		"other id":       `{"id":"6ec0bd7f-11c0-43da-975e-2a8ad9ebae0b","data":"` + blob + `","priority":"high","lastChangedAt":"2026-12-09T10:00:00Z","version":1}`,
		"over 16 KB":     `{"data":"v1.BBBBBBBBBBBBBBBB.` + strings.Repeat("B", 16*1024) + `","priority":"high","lastChangedAt":"2026-12-09T10:00:00Z","version":1}`,
	}
	for name, b := range bad {
		if s, _ := call(t, h, "PUT /items/{id}", b, path, userClaims); s != http.StatusBadRequest {
			t.Errorf("%s: %d", name, s)
		}
	}
	// A matching version saves and sets version and updatedAt.
	s, body := call(t, h, "PUT /items/{id}", itemJSON(1), path, userClaims)
	if s != http.StatusOK || body["version"] != 2.0 || body["updatedAt"] != "2026-12-09T12:00:00.000000Z" {
		t.Fatalf("update: %d %v", s, body)
	}
}

// TPASS-202: emptying Trash removes only items in Trash; trash and restore bump the version.
func TestEmptyTrashKeepsActiveItems(t *testing.T) {
	h := newVerifiedHandler(t)
	const active = "1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed"
	for _, id := range []string{itemID1, active} {
		call(t, h, "POST /items", `{"id":"`+id+`","data":"`+blob+`","priority":"low","lastChangedAt":"2026-12-09T10:00:00Z"}`, nil, userClaims)
	}
	s, body := call(t, h, "POST /items/{id}/trash", "", map[string]string{"id": itemID1}, userClaims)
	if s != http.StatusOK || body["version"] != 2.0 {
		t.Fatalf("trash: %d %v", s, body)
	}
	if s, _ := call(t, h, "DELETE /items/trash", "", nil, userClaims); s != http.StatusNoContent {
		t.Fatalf("empty trash: %d", s)
	}
	_, body = call(t, h, "GET /items", "", nil, userClaims)
	items := body["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["id"] != active {
		t.Fatalf("left after empty trash: %v", items)
	}
}

// TPASS-186 AC2: GET /items pages with an opaque nextToken, only inside the caller's items.
func TestListItemsPages(t *testing.T) {
	h := newVerifiedHandler(t)
	h.PageSize = 2
	ids := []string{
		"0b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed", "1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed", "2b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed",
		"3b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed", "4b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed",
	}
	for _, id := range ids {
		call(t, h, "POST /items", `{"id":"`+id+`","data":"`+blob+`","priority":"low","lastChangedAt":"2026-12-09T10:00:00Z"}`, nil, userClaims)
	}
	// Another user's item sorts between ours and must never appear.
	other := map[string]string{"sub": userB}
	call(t, h, "POST /items", `{"id":"2c9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed","data":"`+blob+`","priority":"low","lastChangedAt":"2026-12-09T10:00:00Z"}`, nil, other)

	var got []string
	var pages int
	token := ""
	for {
		route := "GET /items"
		if token != "" {
			route += "?nextToken=" + url.QueryEscape(token)
		}
		s, body := call(t, h, route, "", nil, userClaims)
		if s != http.StatusOK {
			t.Fatalf("page %d: %d %v", pages, s, body)
		}
		pages++
		for _, it := range body["items"].([]any) {
			got = append(got, it.(map[string]any)["id"].(string))
		}
		next, ok := body["nextToken"].(string)
		if !ok {
			break
		}
		if strings.Contains(next, "-") {
			t.Errorf("nextToken is not opaque: %s", next)
		}
		token = next
	}
	if strings.Join(got, ",") != strings.Join(ids, ",") || pages != 3 {
		t.Fatalf("%d pages: %v", pages, got)
	}

	// The other user continuing with our token sees only their own items after it.
	firstToken := base64.RawURLEncoding.EncodeToString([]byte(`{"after":"` + ids[1] + `","watermark":"2026-12-09T10:00:00.000000Z"}`))
	_, body := call(t, h, "GET /items?nextToken="+firstToken, "", nil, other)
	items := body["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["id"] != "2c9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed" {
		t.Fatalf("other user with our token: %v", items)
	}

	for _, bad := range []string{
		"not-base64!",
		base64.RawURLEncoding.EncodeToString([]byte("USER#someone")),
		base64.RawURLEncoding.EncodeToString([]byte(ids[1])),
		base64.RawURLEncoding.EncodeToString([]byte(`{"after":"USER#someone","watermark":"2026-12-09T10:00:00.000000Z"}`)),
		base64.RawURLEncoding.EncodeToString([]byte(`{"after":"` + ids[1] + `"}`)),
	} {
		if s, _ := call(t, h, "GET /items?nextToken="+url.QueryEscape(bad), "", nil, userClaims); s != http.StatusBadRequest {
			t.Errorf("token %q: %d", bad, s)
		}
	}
}

// TPASS-166: PUT /profile/settings takes only the offered periods and a boolean.
func TestProfileSettings(t *testing.T) {
	h := newHandler()
	signedUpA(t, h)
	if s, _ := call(t, h, "PUT /profile/settings", `{"autoLockMinutes":15,"lockOnSleep":false}`, nil, userClaims); s != http.StatusNotFound {
		t.Fatalf("before setup: %d", s)
	}
	if s, _ := call(t, h, "POST /profile", profileJSON, nil, userClaims); s != http.StatusOK {
		t.Fatalf("create: %d", s)
	}
	// Defaults: 5 minutes and lock on sleep.
	_, body := call(t, h, "GET /profile", "", nil, userClaims)
	if got := body["settings"].(map[string]any); got["autoLockMinutes"] != 5.0 || got["lockOnSleep"] != true {
		t.Fatalf("defaults %v", got)
	}

	for _, minutes := range []int{1, 5, 15, 30, 60} {
		in := fmt.Sprintf(`{"autoLockMinutes":%d,"lockOnSleep":%t}`, minutes, minutes%2 == 0)
		s, body := call(t, h, "PUT /profile/settings", in, nil, userClaims)
		if s != http.StatusOK || body["autoLockMinutes"] != float64(minutes) {
			t.Fatalf("%d minutes: %d %v", minutes, s, body)
		}
		_, body = call(t, h, "GET /profile", "", nil, userClaims)
		got := body["settings"].(map[string]any)
		if got["autoLockMinutes"] != float64(minutes) || got["lockOnSleep"] != (minutes%2 == 0) {
			t.Fatalf("stored %v for %s", got, in)
		}
	}

	bad := []string{
		`{"autoLockMinutes":0,"lockOnSleep":true}`,
		`{"autoLockMinutes":10,"lockOnSleep":true}`,
		`{"autoLockMinutes":-5,"lockOnSleep":true}`,
		`{"autoLockMinutes":5.5,"lockOnSleep":true}`,
		`{"autoLockMinutes":"5","lockOnSleep":true}`,
		`{"autoLockMinutes":5,"lockOnSleep":"yes"}`,
		`{"autoLockMinutes":5,"lockOnSleep":1}`,
		`{"autoLockMinutes":5,"lockOnSleep":null}`,
		`{"autoLockMinutes":5}`,
		`{"lockOnSleep":true}`,
		`{"autoLockMinutes":5,"lockOnSleep":true,"never":true}`,
		`{}`,
		`not json`,
	}
	for _, in := range bad {
		if s, body := call(t, h, "PUT /profile/settings", in, nil, userClaims); s != http.StatusBadRequest || body["error"] != "invalid_settings" {
			t.Errorf("%s: %d %v", in, s, body)
		}
	}
	// A refused body changes nothing.
	_, body = call(t, h, "GET /profile", "", nil, userClaims)
	if got := body["settings"].(map[string]any); got["autoLockMinutes"] != 60.0 || got["lockOnSleep"] != true {
		t.Errorf("after refused bodies %v", got)
	}
}

// TPASS-170: every handler, on success and on every error path reached here, answers with
// Cache-Control: no-store. Routes are read from the routing table, so a new route is covered.
func TestNoStoreOnAllHandlers(t *testing.T) {
	keys := []string{"GET /prelogin", "POST /sessions", "GET /unknown"}
	for k := range routes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	path := map[string]string{"id": itemID1}
	for _, key := range keys {
		for name, claims := range map[string]map[string]string{"anonymous": nil, "signed in": userClaims} {
			for _, body := range []string{"", "{}", "not json"} {
				h := newHandler()
				req := events.APIGatewayV2HTTPRequest{RouteKey: key, Body: body, PathParameters: path,
					QueryStringParameters: map[string]string{"email": "user@example.test"}}
				if claims != nil {
					req.RequestContext.Authorizer = &events.APIGatewayV2HTTPRequestContextAuthorizerDescription{
						JWT: &events.APIGatewayV2HTTPRequestContextAuthorizerJWTDescription{Claims: withSession(t, h, claims)},
					}
				}
				res, err := h.Handle(context.Background(), req)
				if err != nil {
					t.Fatal(err)
				}
				if got := res.Headers["Cache-Control"]; got != "no-store" {
					t.Errorf("%s (%s, body %q): status %d, Cache-Control = %q", key, name, body, res.StatusCode, got)
				}
			}
		}
	}
}

func TestNoStoreKeepsOtherHeadersAndCopiesTheMap(t *testing.T) {
	shared := map[string]string{"Content-Type": "application/json"}
	res := noStore(response{StatusCode: 200, Headers: shared})
	if res.Headers["Content-Type"] != "application/json" || res.Headers["Cache-Control"] != "no-store" {
		t.Fatalf("headers = %v", res.Headers)
	}
	if _, changed := shared["Cache-Control"]; changed {
		t.Fatal("the shared header map was changed")
	}
	if res := noStore(response{StatusCode: 204}); res.Headers["Cache-Control"] != "no-store" {
		t.Fatalf("nil headers: %v", res.Headers)
	}
}

// TPASS-180 AC3 (TLP-002 guard): entry writes are refused until the email is verified,
// with or without a set-up vault, and accepted once emailVerifiedAt is set.
func TestItemWritesNeedVerifiedEmail(t *testing.T) {
	h := newHandler()
	create := `{"id":"` + itemID1 + `","data":"` + blob + `","priority":"high","lastChangedAt":"2026-12-09T10:00:00Z"}`
	path := map[string]string{"id": itemID1}

	// No profile yet: the Cognito sign-up record only.
	if err := h.Store.CreateSignup(context.Background(), userA, store.EmailHash("demo@example.test"), "2026-12-09T09:00:00Z", store.Verification{CodeHash: "h"}); err != nil {
		t.Fatal(err)
	}
	s, body := call(t, h, "POST /items", create, nil, userClaims)
	if s != http.StatusForbidden || body["error"] != "email_unverified" {
		t.Fatalf("no profile: %d %v", s, body)
	}

	// A set-up vault whose email is still unverified.
	p := store.Profile{CreatedAt: "2026-12-09T09:00:00Z"}
	if err := h.Store.CreateProfile(context.Background(), userA, store.EmailHash("demo@example.test"), p); err != nil {
		t.Fatal(err)
	}
	if s, body := call(t, h, "POST /items", create, nil, userClaims); s != http.StatusForbidden || body["error"] != "email_unverified" {
		t.Fatalf("unverified create: %d %v", s, body)
	}
	if s, body := call(t, h, "PUT /items/{id}", itemJSON(1), path, userClaims); s != http.StatusForbidden || body["error"] != "email_unverified" {
		t.Fatalf("unverified update: %d %v", s, body)
	}
	if items, _ := h.Store.ListItems(context.Background(), userA); len(items) != 0 {
		t.Fatalf("an unverified write was stored: %v", items)
	}

	// Verified: the same writes go through.
	h2 := newVerifiedHandler(t)
	if s, _ := call(t, h2, "POST /items", create, nil, userClaims); s != http.StatusCreated {
		t.Fatalf("verified create: %d", s)
	}
	if s, _ := call(t, h2, "PUT /items/{id}", itemJSON(1), path, userClaims); s != http.StatusOK {
		t.Fatalf("verified update: %d", s)
	}
}

// TPASS-128 AC1: Trash, restore, permanent delete and empty Trash are refused with 403
// email_unverified until the email is verified, and change nothing.
func TestTrashRoutesNeedVerifiedEmail(t *testing.T) {
	h := newHandler()
	ctx := context.Background()
	hash := store.EmailHash("demo@example.test")
	if err := h.Store.CreateSignup(ctx, userA, hash, "2026-12-09T09:00:00Z", store.Verification{CodeHash: "h"}); err != nil {
		t.Fatal(err)
	}
	if err := h.Store.CreateProfile(ctx, userA, hash, store.Profile{CreatedAt: "2026-12-09T09:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	if err := h.Store.ConfirmRecovery(ctx, userA, "2026-12-09T09:05:00Z"); err != nil {
		t.Fatal(err)
	}
	// Seeded directly: one live entry and one already in Trash.
	live := store.Item{ID: itemID1, Data: blob, Priority: "low", LastChangedAt: "2026-12-09T10:00:00Z", Version: 1, UpdatedAt: "2026-12-09T10:00:00Z"}
	trashed := live
	trashed.ID, trashed.DeletedAt, trashed.PurgeAt = "1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed", "2026-12-09T11:00:00Z", "2027-01-08T11:00:00Z"
	for _, it := range []store.Item{live, trashed} {
		if err := h.Store.CreateItem(ctx, userA, it); err != nil {
			t.Fatal(err)
		}
	}
	calls := []struct {
		route string
		id    string
	}{
		{"POST /items/{id}/trash", live.ID},
		{"POST /items/{id}/restore", trashed.ID},
		{"DELETE /items/{id}", trashed.ID},
		{"DELETE /items/trash", ""},
	}
	for _, c := range calls {
		var path map[string]string
		if c.id != "" {
			path = map[string]string{"id": c.id}
		}
		if s, body := call(t, h, c.route, "", path, userClaims); s != http.StatusForbidden || body["error"] != "email_unverified" {
			t.Errorf("%s: %d %v", c.route, s, body)
		}
	}
	for _, want := range []store.Item{live, trashed} {
		got, err := h.Store.GetItem(ctx, userA, want.ID)
		if err != nil || got != want {
			t.Errorf("changed: %+v %v", got, err)
		}
	}

	// Once verified, the same routes work (the live entry is trashed, then deleted for good).
	if err := h.Store.VerifyEmail(ctx, userA, "h", 5, "2026-12-09T09:30:00Z"); err != nil {
		t.Fatal(err)
	}
	calls[2].id = live.ID
	for _, c := range calls {
		var path map[string]string
		if c.id != "" {
			path = map[string]string{"id": c.id}
		}
		if s, body := call(t, h, c.route, "", path, userClaims); s >= 400 {
			t.Errorf("verified %s: %d %v", c.route, s, body)
		}
	}
}
