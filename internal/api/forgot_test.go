package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/session"
	"github.com/psi-project-007/tlpass-api/internal/store"
)

// TPASS-221, TPASS-222, TPASS-223 tests (TLP-038 forgot master password). Fake data only.

const rightTOTP = "246810"

// fakeRecoveryAdmin accepts rightTOTP and counts the temporary passwords it set.
type fakeRecoveryAdmin struct {
	temps int
	noMFA bool
}

func (f *fakeRecoveryAdmin) ProveMFA(_ context.Context, _, code string) (bool, error) {
	if f.noMFA {
		return false, ErrNoMFADevice
	}
	f.temps++
	return code == rightTOTP, nil
}

// recoveryHandler is mfaHandler (userA, recovery key rightKey, two sessions) with the recovery
// paths on and a clock the test can move.
func recoveryHandler(t *testing.T) (*Handler, *fakeRecoveryAdmin, *fakeCognito, *time.Time) {
	t.Helper()
	h, _, _ := mfaHandler(t)
	now := fixedNow
	h.Now = func() time.Time { return now }
	admin, cognito := &fakeRecoveryAdmin{}, &fakeCognito{}
	h.Recovery, h.Passwords = admin, cognito
	return h, admin, cognito, &now
}

func jsonBody(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// startRecovery asks for a code and reads it from the test inbox.
func startRecovery(t *testing.T, h *Handler) string {
	t.Helper()
	if s, _ := call(t, h, "POST /recovery/start", jsonBody(map[string]string{"email": mfaEmail}), nil, nil); s != http.StatusAccepted {
		t.Fatalf("start: %d", s)
	}
	code, err := h.Store.GetTestCode(context.Background(), mfaEmail, h.Now())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func verifyRecovery(t *testing.T, h *Handler, code, key string) (int, map[string]any) {
	t.Helper()
	return call(t, h, "POST /recovery/verify", jsonBody(map[string]string{"email": mfaEmail, "code": code, "verifier": key}), nil, nil)
}

func recoveryMFA(t *testing.T, h *Handler, token, code string) (int, map[string]any) {
	t.Helper()
	return call(t, h, "POST /recovery/mfa", jsonBody(map[string]string{"recoveryToken": token, "code": code}), nil, nil)
}

func completeRecovery(t *testing.T, h *Handler, token string) (int, map[string]any) {
	t.Helper()
	body := `{"recoveryToken":"` + token + `","kdf":` + kdfJSON + `,"masterSlot":"` + newSlot2 + `","authHash":"` + newHash + `"}`
	return call(t, h, "POST /recovery/complete", body, nil, nil)
}

// noSlot fails if an answer holds slot data.
func noSlot(t *testing.T, what string, body map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	if strings.Contains(string(b), "slot") || strings.Contains(string(b), oldSlot) {
		t.Fatalf("%s reveals a slot: %s", what, b)
	}
}

// TPASS-221 AC1: start always answers 202 and sends a code only to a set-up account, at most
// one a minute.
func TestRecoveryStart(t *testing.T) {
	h, _, _, now := recoveryHandler(t)
	for _, email := range []string{"nobody@example.test", mfaEmail} {
		if s, _ := call(t, h, "POST /recovery/start", jsonBody(map[string]string{"email": email}), nil, nil); s != http.StatusAccepted {
			t.Fatalf("%s: %d", email, s)
		}
	}
	if _, err := h.Store.GetTestCode(context.Background(), "nobody@example.test", h.Now()); err == nil {
		t.Fatal("an unknown email got a code")
	}
	first, err := h.Store.GetTestCode(context.Background(), mfaEmail, h.Now())
	if err != nil || len(first) != 6 {
		t.Fatalf("code %q %v", first, err)
	}
	r, _ := h.Store.GetRecovery(context.Background(), userA)
	if r.CodeHash == first || r.CodeHash == "" {
		t.Fatal("the code must be stored only as a hash")
	}
	call(t, h, "POST /recovery/start", jsonBody(map[string]string{"email": mfaEmail}), nil, nil)
	if again, _ := h.Store.GetRecovery(context.Background(), userA); again.Version != r.Version {
		t.Fatal("a second code within a minute")
	}
	*now = now.Add(time.Minute)
	call(t, h, "POST /recovery/start", jsonBody(map[string]string{"email": mfaEmail}), nil, nil)
	if again, _ := h.Store.GetRecovery(context.Background(), userA); again.Version == r.Version {
		t.Fatal("no new code after a minute")
	}
	if s, _ := call(t, h, "POST /recovery/start", `{"email":"not-an-email"}`, nil, nil); s != http.StatusBadRequest {
		t.Fatalf("bad email: %d", s)
	}
}

// Story AC2, AC5-AC7, TPASS-223: email code, recovery key and MFA code are all needed, and
// none alone reveals anything; only the MFA step returns the recovery slot. Completing stores
// the new master slot and KDF, sets the new Auth Hash, asks for a new recovery key, ends every
// session and sends the alert with its 'This wasn't me' link. The token works once.
func TestRecoveryNeedsAllThreeProofs(t *testing.T) {
	h, admin, cognito, _ := recoveryHandler(t)
	code := startRecovery(t, h)
	s, res := verifyRecovery(t, h, code, rightKey)
	token, _ := res["recoveryToken"].(string)
	if s != http.StatusOK || !strings.HasPrefix(token, userA+".") {
		t.Fatalf("verify: %d %v", s, res)
	}
	noSlot(t, "verify", res)
	if r, _ := h.Store.GetRecovery(context.Background(), userA); r.TokenHash == "" || strings.Contains(token, r.TokenHash) {
		t.Fatal("the token must be stored only as a hash")
	}
	if s, _ := verifyRecovery(t, h, code, rightKey); s != http.StatusBadRequest {
		t.Fatalf("a code works once: %d", s)
	}

	s, res = completeRecovery(t, h, token)
	if s != http.StatusForbidden || res["error"] != "mfa_required" {
		t.Fatalf("complete before MFA: %d %v", s, res)
	}
	s, res = recoveryMFA(t, h, token, "000000")
	if s != http.StatusBadRequest || res["error"] != "invalid_mfa_code" {
		t.Fatalf("wrong MFA code: %d %v", s, res)
	}
	noSlot(t, "wrong MFA code", res)
	s, res = recoveryMFA(t, h, token, rightTOTP)
	slots, _ := res["slots"].(map[string]any)
	if s != http.StatusOK || slots["recovery"] != oldSlot || res["kdf"] == nil || slots["master"] != nil {
		t.Fatalf("MFA: %d %v", s, res)
	}
	// An answer that was lost can be fetched again without a new Cognito sign-in.
	if s, _ := recoveryMFA(t, h, token, rightTOTP); s != http.StatusOK || admin.temps != 2 {
		t.Fatalf("MFA again: %d, temporary passwords %d", s, admin.temps)
	}

	if s, res := completeRecovery(t, h, token); s != http.StatusNoContent {
		t.Fatalf("complete: %d %v", s, res)
	}
	p, _ := h.Store.GetProfile(context.Background(), userA)
	if p.Slots.Master != newSlot2 || p.Slots.Recovery != oldSlot || p.RecoveryConfirmedAt != "" {
		t.Fatalf("profile %+v", p)
	}
	if len(cognito.set) != 1 || cognito.set[0] != newHash || sessionCount(t, h) != 0 {
		t.Fatalf("passwords %v, sessions %d", cognito.set, sessionCount(t, h))
	}
	if n := mfaNotes(t, h); len(n) != 1 || n[0] != recoveryDoneSubject+" "+portalBase+"/settings/sessions" {
		t.Fatalf("notes %v", n)
	}
	if s, res := completeRecovery(t, h, token); s != http.StatusForbidden || res["error"] != "invalid_token" {
		t.Fatalf("token reused: %d %v", s, res)
	}
	if s, _ := recoveryMFA(t, h, token, rightTOTP); s != http.StatusForbidden {
		t.Fatalf("MFA with a used token: %d", s)
	}
	kdf, _ := h.Store.GetPrelogin(context.Background(), store.EmailHash(mfaEmail))
	if kdf != store.DefaultKDF {
		t.Fatalf("prelogin %+v", kdf)
	}
	s, res = call(t, h, "GET /profile", "", nil, map[string]string{"sub": userA})
	if s != http.StatusOK || res["recoveryKeyRequired"] != true {
		t.Fatalf("profile after recovery: %d %v", s, res)
	}
}

// TPASS-221: a wrong or unknown code reveals nothing; 5 wrong codes end it; codes expire.
func TestRecoveryCodeChecks(t *testing.T) {
	h, _, _, now := recoveryHandler(t)
	if s, _ := verifyRecovery(t, h, "123456", rightKey); s != http.StatusBadRequest {
		t.Fatalf("no code sent: %d", s)
	}
	code := startRecovery(t, h)
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	for i := 1; i <= 5; i++ {
		s, res := verifyRecovery(t, h, wrong, rightKey)
		want := http.StatusBadRequest
		if i == 5 {
			want = http.StatusTooManyRequests
		}
		if s != want {
			t.Fatalf("wrong code %d: %d %v", i, s, res)
		}
		noSlot(t, "wrong code", res)
	}
	if s, _ := verifyRecovery(t, h, code, rightKey); s != http.StatusTooManyRequests {
		t.Fatalf("right code after 5 wrong: %d", s)
	}
	*now = now.Add(2 * time.Minute)
	code = startRecovery(t, h)
	*now = now.Add(recoveryCodeTTL)
	if s, _ := verifyRecovery(t, h, code, rightKey); s != http.StatusGone {
		t.Fatalf("expired code: %d", s)
	}
}

// Story AC3, AC8, TPASS-221 AC3: a wrong recovery key reveals nothing and keeps the code; the
// 5th in a row blocks recovery for an hour with one email, even for the right key. The block
// is shared with the lost MFA device path (TLP-008).
func TestRecoveryWrongKeyBlocks(t *testing.T) {
	h, _, _, now := recoveryHandler(t)
	code := startRecovery(t, h)
	for i := 1; i <= 5; i++ {
		s, res := verifyRecovery(t, h, code, wrongKey)
		want, errCode := http.StatusForbidden, "wrong_recovery_key"
		if i == 5 {
			want, errCode = http.StatusTooManyRequests, "recovery_blocked"
		}
		if s != want || res["error"] != errCode {
			t.Fatalf("wrong key %d: %d %v", i, s, res)
		}
		noSlot(t, "wrong key", res)
	}
	if n := mfaNotes(t, h); len(n) != 1 || n[0] != recoveryBlockedSubj {
		t.Fatalf("notes %v", n)
	}
	if s, res := verifyRecovery(t, h, code, rightKey); s != http.StatusTooManyRequests || res["error"] != "recovery_blocked" {
		t.Fatalf("right key while blocked: %d %v", s, res)
	}
	if s, _ := call(t, h, "POST /mfa/reset", mfaBody(mfaEmail, rightHash, rightKey), nil, nil); s != http.StatusTooManyRequests {
		t.Fatalf("lost MFA path while blocked: %d", s)
	}
	*now = now.Add(time.Hour)
	if s, res := verifyRecovery(t, h, code, rightKey); s != http.StatusGone {
		t.Fatalf("the code ran out during the hour: %d %v", s, res)
	}
	code = startRecovery(t, h)
	if s, res := verifyRecovery(t, h, code, rightKey); s != http.StatusOK {
		t.Fatalf("after the hour: %d %v", s, res)
	}
}

// TPASS-222: 5 wrong MFA codes end the token; a token runs out after 15 minutes; an account
// without a TOTP device cannot go on.
func TestRecoveryMFAChecks(t *testing.T) {
	h, admin, _, now := recoveryHandler(t)
	_, res := verifyRecovery(t, h, startRecovery(t, h), rightKey)
	token := res["recoveryToken"].(string)
	for i := 1; i <= 5; i++ {
		s, res := recoveryMFA(t, h, token, "000000")
		if (i < 5 && s != http.StatusBadRequest) || (i == 5 && s != http.StatusTooManyRequests) {
			t.Fatalf("wrong MFA %d: %d %v", i, s, res)
		}
	}
	if s, res := recoveryMFA(t, h, token, rightTOTP); s != http.StatusTooManyRequests {
		t.Fatalf("right code after 5 wrong: %d %v", s, res)
	}
	if s, _ := recoveryMFA(t, h, userA+".AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", rightTOTP); s != http.StatusForbidden {
		t.Fatalf("made-up token: %d", s)
	}

	*now = now.Add(time.Minute)
	_, res = verifyRecovery(t, h, startRecovery(t, h), rightKey)
	token = res["recoveryToken"].(string)
	*now = now.Add(recoveryTokenTTL)
	if s, _ := recoveryMFA(t, h, token, rightTOTP); s != http.StatusForbidden {
		t.Fatalf("expired token: %d", s)
	}

	*now = now.Add(time.Minute)
	_, res = verifyRecovery(t, h, startRecovery(t, h), rightKey)
	admin.noMFA = true
	if s, res := recoveryMFA(t, h, res["recoveryToken"].(string), rightTOTP); s != http.StatusConflict || res["error"] != "no_mfa_device" {
		t.Fatalf("no TOTP device: %d %v", s, res)
	}
}

// A failure before the token is used up leaves it, so the same request finishes the job.
func TestRecoveryCompleteCanBeRetried(t *testing.T) {
	h, _, cognito, _ := recoveryHandler(t)
	_, res := verifyRecovery(t, h, startRecovery(t, h), rightKey)
	token := res["recoveryToken"].(string)
	recoveryMFA(t, h, token, rightTOTP)
	cognito.fail = map[int]bool{1: true}
	if s, _ := completeRecovery(t, h, token); s != http.StatusInternalServerError {
		t.Fatalf("Cognito down: %d", s)
	}
	if s, _ := completeRecovery(t, h, token); s != http.StatusNoContent {
		t.Fatalf("retry: %d", s)
	}
	if len(cognito.set) != 2 || cognito.set[1] != newHash || sessionCount(t, h) != 0 {
		t.Fatalf("passwords %v, sessions %d", cognito.set, sessionCount(t, h))
	}
}

// The first completion payload claims the token: a different new password on the same token
// is refused before anything changes, so the master slot and the Cognito password can never
// come from two different passwords.
func TestRecoveryCompleteIsBoundToOnePayload(t *testing.T) {
	h, _, cognito, _ := recoveryHandler(t)
	_, res := verifyRecovery(t, h, startRecovery(t, h), rightKey)
	token := res["recoveryToken"].(string)
	recoveryMFA(t, h, token, rightTOTP)
	cognito.fail = map[int]bool{1: true}
	if s, _ := completeRecovery(t, h, token); s != http.StatusInternalServerError {
		t.Fatalf("Cognito down: %d", s)
	}
	other := `{"recoveryToken":"` + token + `","kdf":` + kdfJSON + `,"masterSlot":"` + oldSlot + `","authHash":"` + oldHash + `"}`
	if s, res := call(t, h, "POST /recovery/complete", other, nil, nil); s != http.StatusConflict || res["error"] != "recovery_in_progress" {
		t.Fatalf("another payload: %d %v", s, res)
	}
	if len(cognito.set) != 1 {
		t.Fatalf("the other payload reached Cognito: %v", cognito.set)
	}
	if s, _ := completeRecovery(t, h, token); s != http.StatusNoContent {
		t.Fatalf("retry: %d", s)
	}
	p, _ := h.Store.GetProfile(context.Background(), userA)
	if cognito.set[len(cognito.set)-1] != newHash || p.Slots.Master != newSlot2 {
		t.Fatalf("password %v, slot %s", cognito.set, p.Slots.Master)
	}
}

// Ending the sessions is part of completing: when it fails, the token stays, and the same
// request ends them and sends the alert.
func TestRecoveryCompleteKeepsTheTokenUntilSessionsEnd(t *testing.T) {
	h, _, _, _ := recoveryHandler(t)
	_, res := verifyRecovery(t, h, startRecovery(t, h), rightKey)
	token := res["recoveryToken"].(string)
	recoveryMFA(t, h, token, rightTOTP)
	base := h.Store
	var stuck string
	all, _ := base.ListSessions(context.Background(), userA)
	stuck = all[0].ID
	h.Store = &failSessionStore{Store: base, fail: stuck}
	if s, _ := completeRecovery(t, h, token); s != http.StatusInternalServerError {
		t.Fatalf("sessions stuck: %d", s)
	}
	if n := mfaNotes(t, h); len(n) != 0 {
		t.Fatalf("alert before the sessions ended: %v", n)
	}
	h.Store = base
	if s, _ := completeRecovery(t, h, token); s != http.StatusNoContent {
		t.Fatalf("retry: %d", s)
	}
	if n := mfaNotes(t, h); sessionCount(t, h) != 0 || len(n) != 1 || n[0] != recoveryDoneSubject+" "+portalBase+"/settings/sessions" {
		t.Fatalf("sessions %d, notes %v", sessionCount(t, h), n)
	}
	if s, _ := completeRecovery(t, h, token); s != http.StatusForbidden {
		t.Fatalf("token used up: %d", s)
	}
}

// nestedAdmin runs another /recovery/mfa request while the first one is inside ProveMFA.
type nestedAdmin struct {
	*fakeRecoveryAdmin
	during func()
}

func (n *nestedAdmin) ProveMFA(ctx context.Context, user, code string) (bool, error) {
	if n.during != nil {
		during := n.during
		n.during = nil
		during()
	}
	return n.fakeRecoveryAdmin.ProveMFA(ctx, user, code)
}

// Only one /recovery/mfa request proves MFA at a time: a parallel one is refused before it
// gives Cognito another temporary password. Fake data.
func TestRecoveryMFAIsOneAtATime(t *testing.T) {
	h, admin, _, _ := recoveryHandler(t)
	_, res := verifyRecovery(t, h, startRecovery(t, h), rightKey)
	token := res["recoveryToken"].(string)
	var inner int
	var innerRes map[string]any
	h.Recovery = &nestedAdmin{fakeRecoveryAdmin: admin, during: func() { inner, innerRes = recoveryMFA(t, h, token, rightTOTP) }}
	if s, res := recoveryMFA(t, h, token, rightTOTP); s != http.StatusOK {
		t.Fatalf("first: %d %v", s, res)
	}
	if inner != http.StatusConflict || innerRes["error"] != "mfa_in_progress" || admin.temps != 1 {
		t.Fatalf("parallel: %d %v, temporary passwords %d", inner, innerRes, admin.temps)
	}
	// Once proven, a repeat touches Cognito no more.
	if s, _ := recoveryMFA(t, h, token, rightTOTP); s != http.StatusOK || admin.temps != 1 {
		t.Fatalf("repeat: %d, temporary passwords %d", s, admin.temps)
	}
}

// A new recovery code does not replace a completion that already started: its retry still
// finishes. Fake data.
func TestRecoveryCodeKeepsAClaimedCompletion(t *testing.T) {
	h, _, _, now := recoveryHandler(t)
	_, res := verifyRecovery(t, h, startRecovery(t, h), rightKey)
	token := res["recoveryToken"].(string)
	recoveryMFA(t, h, token, rightTOTP)
	base := h.Store
	all, _ := base.ListSessions(context.Background(), userA)
	h.Store = &failSessionStore{Store: base, fail: all[0].ID}
	if s, _ := completeRecovery(t, h, token); s != http.StatusInternalServerError {
		t.Fatalf("sessions stuck: %d", s)
	}
	h.Store = base
	*now = now.Add(recoveryResendGap + time.Second)
	if s, _ := call(t, h, "POST /recovery/start", jsonBody(map[string]string{"email": mfaEmail}), nil, nil); s != http.StatusAccepted {
		t.Fatalf("start: %d", s)
	}
	if s, res := completeRecovery(t, h, token); s != http.StatusNoContent {
		t.Fatalf("retry after a new code was asked: %d %v", s, res)
	}
}

// A recovery does not remove the pending slot of a master password change that is still
// running (it could still set or roll back the Cognito password): 409 change_in_progress, with
// nothing changed and the token kept, and the same request finishes once that change has
// gone stale. The other way round, a change does not start beside a claimed completion
// (store TestRecoveryRecordContract). Fake data.
func TestRecoveryWaitsForARunningPasswordChange(t *testing.T) {
	h, _, cognito, now := recoveryHandler(t)
	ctx := context.Background()
	_, res := verifyRecovery(t, h, startRecovery(t, h), rightKey)
	token := res["recoveryToken"].(string)
	recoveryMFA(t, h, token, rightTOTP)
	at := now.UTC()
	if err := h.Store.SetPendingMaster(ctx, userA, "running", "", at.Format(time.RFC3339Nano), at.Add(-changeStale).Format(time.RFC3339Nano), basisOf(t, h)); err != nil {
		t.Fatal(err)
	}
	if s, res := completeRecovery(t, h, token); s != http.StatusConflict || res["error"] != "change_in_progress" {
		t.Fatalf("beside a running change: %d %v", s, res)
	}
	p, _ := h.Store.GetProfile(ctx, userA)
	if len(cognito.set) != 0 || p.Slots.MasterPending != "running" || p.Slots.Master == newSlot2 {
		t.Fatalf("changed anyway: passwords %v, profile %+v", cognito.set, p.Slots)
	}
	*now = now.Add(changeStale + time.Second)
	if s, res := completeRecovery(t, h, token); s != http.StatusNoContent {
		t.Fatalf("after the change went stale: %d %v", s, res)
	}
	p, _ = h.Store.GetProfile(ctx, userA)
	if len(cognito.set) != 1 || cognito.set[0] != newHash || p.Slots.Master != newSlot2 || p.Slots.MasterPending != "" {
		t.Fatalf("passwords %v, profile %+v", cognito.set, p.Slots)
	}
}

// A new code is not sent over a /recovery/mfa request that is proving MFA now: its claim
// stays, so no second attempt can run beside it. Fake data.
func TestRecoveryCodeKeepsALiveMFAClaim(t *testing.T) {
	h, admin, _, now := recoveryHandler(t)
	_, res := verifyRecovery(t, h, startRecovery(t, h), rightKey)
	token := res["recoveryToken"].(string)
	var inner int
	// MFA starts more than a minute after the code was sent, so a new code may be asked.
	*now = now.Add(recoveryResendGap + time.Second)
	h.Recovery = &nestedAdmin{fakeRecoveryAdmin: admin, during: func() {
		if s, _ := call(t, h, "POST /recovery/start", jsonBody(map[string]string{"email": mfaEmail}), nil, nil); s != http.StatusAccepted {
			t.Errorf("start: %d", s)
		}
		code, _ := h.Store.GetTestCode(context.Background(), mfaEmail, h.Now())
		inner, _ = verifyRecovery(t, h, code, rightKey)
	}}
	if s, res := recoveryMFA(t, h, token, rightTOTP); s != http.StatusOK {
		t.Fatalf("first: %d %v", s, res)
	}
	if inner == http.StatusOK {
		t.Fatal("a second attempt started beside the MFA claim")
	}
	if s, _ := completeRecovery(t, h, token); s != http.StatusNoContent {
		t.Fatalf("complete: %d", s)
	}
}

// racingStore lets the wrong-code counter lose its first write to a parallel wrong try.
type racingStore struct {
	store.Store
	race func()
}

func (r *racingStore) PutRecovery(ctx context.Context, user string, prev int, rec store.Recovery) error {
	if f := r.race; f != nil {
		r.race = nil
		f()
	}
	return r.Store.PutRecovery(ctx, user, prev, rec)
}

// Parallel wrong codes each count, so the fifth wrong try locks the code however they
// interleave. Fake data.
func TestRecoveryCountsParallelWrongCodes(t *testing.T) {
	h, _, _, _ := recoveryHandler(t)
	code := startRecovery(t, h)
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	base := h.Store
	rs := &racingStore{Store: base}
	h.Store = rs
	for i := 0; i < 2; i++ {
		rs.race = func() {
			h.Store = base
			if s, _ := verifyRecovery(t, h, wrong, rightKey); s != http.StatusBadRequest {
				t.Errorf("parallel wrong code: %d", s)
			}
			h.Store = rs
		}
		if s, _ := verifyRecovery(t, h, wrong, rightKey); s != http.StatusBadRequest {
			t.Fatalf("wrong code %d", i)
		}
	}
	r, _ := base.GetRecovery(context.Background(), userA)
	if r.CodeAttempts != 4 {
		t.Fatalf("counted %d of 4 wrong codes", r.CodeAttempts)
	}
	if s, res := verifyRecovery(t, h, wrong, rightKey); s != http.StatusTooManyRequests || res["error"] != "code_locked" {
		t.Fatalf("fifth: %d %v", s, res)
	}
	if s, _ := verifyRecovery(t, h, code, rightKey); s != http.StatusTooManyRequests {
		t.Fatalf("right code after the lock: %d", s)
	}
}

// hookPasswords runs before once, inside the first SetPassword call.
type hookPasswords struct {
	*fakeCognito
	before func()
}

func (p *hookPasswords) SetPassword(ctx context.Context, user, hash string) error {
	if f := p.before; f != nil {
		p.before = nil
		f()
	}
	return p.fakeCognito.SetPassword(ctx, user, hash)
}

// One completion writes at a time, even with the same payload: a copy sent while the first
// still writes is refused, so it cannot use the token up under the first. A failed
// completion gives its lease back, so its retry goes through at once. Fake data.
func TestRecoveryCompletionIsOneAtATime(t *testing.T) {
	h, _, cognito, _ := recoveryHandler(t)
	ctx := context.Background()
	_, res := verifyRecovery(t, h, startRecovery(t, h), rightKey)
	token := res["recoveryToken"].(string)
	recoveryMFA(t, h, token, rightTOTP)
	cognito.fail = map[int]bool{1: true}
	if s, _ := completeRecovery(t, h, token); s != http.StatusInternalServerError {
		t.Fatalf("failing completion: %d", s)
	}
	hook := &hookPasswords{fakeCognito: cognito}
	h.Passwords = hook
	var inner int
	var innerRes map[string]any
	hook.before = func() { inner, innerRes = completeRecovery(t, h, token) }
	if s, res := completeRecovery(t, h, token); s != http.StatusNoContent {
		t.Fatalf("retry: %d %v", s, res)
	}
	if inner != http.StatusConflict || innerRes["error"] != "recovery_in_progress" {
		t.Fatalf("copy while the first writes: %d %v", inner, innerRes)
	}
	if _, err := h.Store.GetRecovery(ctx, userA); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("token not used up: %v", err)
	}
	if len(cognito.set) != 2 {
		t.Errorf("password writes: %v", cognito.set)
	}
}

// profileHookStore runs before once, right before the first GetProfile read, and after once,
// right after it.
type profileHookStore struct {
	store.Store
	before, after func()
}

func (s *profileHookStore) GetProfile(ctx context.Context, user string) (store.Profile, error) {
	if f := s.before; f != nil {
		s.before = nil
		f()
	}
	p, err := s.Store.GetProfile(ctx, user)
	if f := s.after; f != nil {
		s.after = nil
		f()
	}
	return p, err
}

// A master password change that read the profile before a recovery completed stops when it
// stores its slot (409 master_changed), before Cognito, and the recovered slot stays.
func TestMasterChangeStopsAfterARecovery(t *testing.T) {
	h, _, cognito, _ := recoveryHandler(t)
	_, res := verifyRecovery(t, h, startRecovery(t, h), rightKey)
	token := res["recoveryToken"].(string)
	recoveryMFA(t, h, token, rightTOTP)
	if err := h.Store.CreateSession(context.Background(), userA, session.New("jti-here", "test", "", h.Now())); err != nil {
		t.Fatal(err)
	}
	h.Store = &profileHookStore{Store: h.Store, after: func() {
		if s, res := completeRecovery(t, h, token); s != http.StatusNoContent {
			t.Errorf("completion: %d %v", s, res)
		}
	}}
	if s, res := call(t, h, "PUT /profile/master-password", masterBody(""), nil, masterClaims(0)); s != http.StatusConflict || res["error"] != "master_changed" {
		t.Fatalf("change from before the recovery: %d %v", s, res)
	}
	if p := profileOf(t, h); p.Slots.MasterPending != "" || p.Slots.Master != newSlot2 || len(cognito.set) != 1 {
		t.Errorf("stale change stored: %+v %v", p.Slots, cognito.set)
	}
}

// Codex (api #25): replacing the recovery key ends a recovery the old words began, MFA-proven
// token included, so it cannot set a new password afterwards. A completion that has already
// claimed its token is not cut off half done: the replacement waits (409). Fake data.
func TestReplacingTheRecoveryKeyEndsARecovery(t *testing.T) {
	const newSlot = "v1.DDDDDDDDDDDDDDDD.DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"
	const newVerifier = "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE"
	replace := `{"recoverySlot":"` + newSlot + `","verifier":"` + newVerifier + `"}`

	h, _, cognito, _ := recoveryHandler(t)
	if err := h.Store.CreateSession(context.Background(), userA, session.New("jti-here", "test", "", h.Now())); err != nil {
		t.Fatal(err)
	}
	_, res := verifyRecovery(t, h, startRecovery(t, h), rightKey)
	token := res["recoveryToken"].(string)
	if s, _ := recoveryMFA(t, h, token, rightTOTP); s != http.StatusOK {
		t.Fatalf("mfa: %d", s)
	}
	if s, res := call(t, h, "PUT /profile/recovery-key", replace, nil, masterClaims(0)); s != http.StatusOK {
		t.Fatalf("replace: %d %v", s, res)
	}
	if s, res := completeRecovery(t, h, token); s != http.StatusForbidden || res["error"] != "invalid_token" {
		t.Fatalf("token from the old words: %d %v", s, res)
	}
	if s, _ := recoveryMFA(t, h, token, rightTOTP); s != http.StatusForbidden {
		t.Fatalf("mfa with the old token: %d", s)
	}
	if p := profileOf(t, h); p.Slots.Master == newSlot2 || len(cognito.set) != 0 {
		t.Fatalf("recovered anyway: %+v %v", p.Slots, cognito.set)
	}

	h, _, cognito, _ = recoveryHandler(t)
	if err := h.Store.CreateSession(context.Background(), userA, session.New("jti-here", "test", "", h.Now())); err != nil {
		t.Fatal(err)
	}
	_, res = verifyRecovery(t, h, startRecovery(t, h), rightKey)
	token = res["recoveryToken"].(string)
	recoveryMFA(t, h, token, rightTOTP)
	cognito.fail = map[int]bool{1: true}
	if s, _ := completeRecovery(t, h, token); s != http.StatusInternalServerError {
		t.Fatalf("failing completion: %d", s)
	}
	if s, res := call(t, h, "PUT /profile/recovery-key", replace, nil, masterClaims(0)); s != http.StatusConflict || res["error"] != "recovery_in_progress" {
		t.Fatalf("replace beside a claimed completion: %d %v", s, res)
	}
	if s, res := completeRecovery(t, h, token); s != http.StatusNoContent {
		t.Fatalf("retry: %d %v", s, res)
	}
}

// Codex (api #25): a completion retried just before its token runs out keeps the account to
// itself for its whole lease: a master password change started after the token's original
// expiry, while that retry still writes, waits (409 change_in_progress). Fake data.
func TestCompletionLeaseOutlastsTheToken(t *testing.T) {
	h, _, cognito, now := recoveryHandler(t)
	if err := h.Store.CreateSession(context.Background(), userA, session.New("jti-here", "test", "", h.Now())); err != nil {
		t.Fatal(err)
	}
	_, res := verifyRecovery(t, h, startRecovery(t, h), rightKey)
	token := res["recoveryToken"].(string)
	recoveryMFA(t, h, token, rightTOTP)
	cognito.fail = map[int]bool{1: true}
	if s, _ := completeRecovery(t, h, token); s != http.StatusInternalServerError {
		t.Fatalf("failing completion: %d", s)
	}
	*now = now.Add(completionHold - 5*time.Second)
	hook := &hookPasswords{fakeCognito: cognito}
	h.Passwords = hook
	var change int
	var changeRes map[string]any
	hook.before = func() {
		*now = now.Add(10 * time.Second) // the token's first expiry has passed
		claims := masterClaims(0)
		claims["auth_time"] = strconv.FormatInt(now.Unix(), 10)
		change, changeRes = call(t, h, "PUT /profile/master-password", masterBody(""), nil, claims)
	}
	if s, res := completeRecovery(t, h, token); s != http.StatusNoContent {
		t.Fatalf("retry: %d %v", s, res)
	}
	if change != http.StatusConflict || changeRes["error"] != "change_in_progress" {
		t.Fatalf("change beside the lease: %d %v", change, changeRes)
	}
}
