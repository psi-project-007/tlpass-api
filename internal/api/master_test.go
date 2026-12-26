package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/session"
	"github.com/psi-project-007/tlpass-api/internal/store"
)

// TPASS-145 tests. Fake data only.

const (
	oldSlot  = "v1.AAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	newSlot2 = "v1.MMMMMMMMMMMMMMMM.MMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMM"
	oldHash  = "OOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOO"
	newHash  = "NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN"
	kdfJSON  = `{"type":"argon2id","memory":64,"iterations":3,"parallelism":4}`
)

// fakeCognito records the passwords set and fails the calls listed in fail (1-based). A failed
// call listed in lost was applied all the same: only its answer was lost.
type fakeCognito struct {
	set  []string
	fail map[int]bool
	lost map[int]bool
}

// holds is the Auth Hash Cognito accepts after the calls so far (oldHash before any).
func (f *fakeCognito) holds() string {
	held := oldHash
	for i, h := range f.set {
		if !f.fail[i+1] || f.lost[i+1] {
			held = h
		}
	}
	return held
}

// loginWorks: the password Cognito accepts opens the master slot or the pending slot (which
// that login then promotes), so the account keeps a working login (TPASS-145 AC2).
func loginWorks(t *testing.T, h *Handler, cognito *fakeCognito) {
	t.Helper()
	slot := map[string]string{oldHash: oldSlot, newHash: newSlot2}[cognito.holds()]
	if p := profileOf(t, h); p.Slots.Master != slot && p.Slots.MasterPending != slot {
		t.Errorf("Cognito holds %.4s…, which opens neither slot of %+v", cognito.holds(), p)
	}
}

func (f *fakeCognito) SetPassword(_ context.Context, _, hash string) error {
	f.set = append(f.set, hash)
	if f.fail[len(f.set)] {
		return errors.New("cognito unavailable")
	}
	return nil
}

// masterHandler has userA with a set-up vault (master slot oldSlot), one entry, this
// sign-in's session and two other sessions.
func masterHandler(t *testing.T) (*Handler, *fakeCognito) {
	t.Helper()
	ctx := context.Background()
	h := newHandler()
	h.TestInbox, h.FaultSwitch = true, true
	cognito := &fakeCognito{fail: map[int]bool{}, lost: map[int]bool{}}
	h.Passwords = cognito
	hash := store.EmailHash("mp@example.test")
	if err := h.Store.CreateSignup(ctx, userA, hash, "2026-12-09T09:00:00Z", store.Verification{CodeHash: "h"}); err != nil {
		t.Fatal(err)
	}
	if err := h.Store.VerifyEmail(ctx, userA, "h", 5, "2026-12-09T09:30:00Z"); err != nil {
		t.Fatal(err)
	}
	p := store.Profile{KDF: store.DefaultKDF, Slots: store.Slots{Master: oldSlot, Recovery: oldSlot},
		RecoveryVerifierHash: "r", Settings: store.DefaultSettings, CreatedAt: "2026-12-09T09:00:00Z"}
	if err := h.Store.CreateProfile(ctx, userA, hash, p); err != nil {
		t.Fatal(err)
	}
	if err := h.Store.ConfirmRecovery(ctx, userA, "2026-12-09T09:05:00Z"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"jti-here", "jti-phone", "jti-laptop"} {
		if err := h.Store.CreateSession(ctx, userA, session.New(id, "test", "", h.Now())); err != nil {
			t.Fatal(err)
		}
	}
	if s, res := call(t, h, "POST /items", `{"id":"`+itemID1+`","data":"`+blob+`","priority":"high","lastChangedAt":"2026-12-09T10:00:00Z"}`, nil, masterClaims(0)); s != http.StatusCreated {
		t.Fatalf("seed entry: %d %v", s, res)
	}
	return h, cognito
}

func masterClaims(secondsAgo int64) map[string]string {
	return map[string]string{"sub": userA, "email": "mp@example.test", "origin_jti": "jti-here",
		"auth_time": strconv.FormatInt(fixedNow.Unix()-secondsAgo, 10)}
}

func masterBody(fault string) string {
	b := `{"kdf":` + kdfJSON + `,"masterSlot":"` + newSlot2 + `","authHash":"` + newHash + `","oldAuthHash":"` + oldHash + `"`
	if fault != "" {
		b += `,"fault":"` + fault + `"`
	}
	return b + `}`
}

func profileOf(t *testing.T, h *Handler) store.Profile {
	t.Helper()
	p, err := h.Store.GetProfile(context.Background(), userA)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func liveSessions(t *testing.T, h *Handler) []string {
	t.Helper()
	all, err := h.Store.ListSessions(context.Background(), userA)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, s := range all {
		ids = append(ids, s.ID)
	}
	return ids
}

func notes(t *testing.T, h *Handler) []string {
	t.Helper()
	n, err := h.Store.GetTestNotes(context.Background(), "mp@example.test", h.Now())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// AC1: a sign-in older than 5 minutes (or none) is refused and nothing changes.
func TestMasterPasswordNeedsARecentSignIn(t *testing.T) {
	h, cognito := masterHandler(t)
	for name, claims := range map[string]map[string]string{
		"6 minutes ago": masterClaims(6 * 60),
		"no auth_time":  {"sub": userA, "email": "mp@example.test", "origin_jti": "jti-here"},
	} {
		if s, res := call(t, h, "PUT /profile/master-password", masterBody(""), nil, claims); s != http.StatusForbidden || res["error"] != "reauth_required" {
			t.Errorf("%s: %d %v", name, s, res)
		}
	}
	if s, _ := call(t, h, "PUT /profile/master-password", masterBody(""), nil, masterClaims(4*60)); s != http.StatusOK {
		t.Errorf("4 minutes ago: %d", s)
	}
	if len(cognito.set) != 1 {
		t.Errorf("refused changes reached Cognito: %v", cognito.set)
	}
}

func TestMasterPasswordRefusesBadBodies(t *testing.T) {
	h, cognito := masterHandler(t)
	bad := map[string]string{
		"empty":         `{}`,
		"bad slot":      `{"kdf":` + kdfJSON + `,"masterSlot":"x","authHash":"` + newHash + `","oldAuthHash":"` + oldHash + `"}`,
		"same hash":     `{"kdf":` + kdfJSON + `,"masterSlot":"` + newSlot2 + `","authHash":"` + oldHash + `","oldAuthHash":"` + oldHash + `"}`,
		"unknown fault": masterBody("before-cognito"),
		"extra field":   `{"kdf":` + kdfJSON + `,"masterSlot":"` + newSlot2 + `","authHash":"` + newHash + `","oldAuthHash":"` + oldHash + `","x":1}`,
	}
	for name, body := range bad {
		if s, res := call(t, h, "PUT /profile/master-password", body, nil, masterClaims(0)); s != http.StatusBadRequest || res["error"] != "invalid_master_password" {
			t.Errorf("%s: %d %v", name, s, res)
		}
	}
	stronger := `{"kdf":{"type":"argon2id","memory":64,"iterations":4,"parallelism":4},"masterSlot":"` + newSlot2 + `","authHash":"` + newHash + `","oldAuthHash":"` + oldHash + `"}`
	if s, res := call(t, h, "PUT /profile/master-password", stronger, nil, masterClaims(0)); s != http.StatusBadRequest || res["error"] != "invalid_kdf" {
		t.Errorf("other kdf: %d %v", s, res)
	}
	// The fault switch is off outside dev and local runs.
	h.FaultSwitch = false
	if s, _ := call(t, h, "PUT /profile/master-password", masterBody(FaultAfterCognito), nil, masterClaims(0)); s != http.StatusBadRequest {
		t.Errorf("fault with the switch off: %d", s)
	}
	if len(cognito.set) != 0 || profileOf(t, h).Slots.Master != oldSlot {
		t.Fatalf("a refused change changed something: %v", cognito.set)
	}
}

// AC2, AC3 (story AC3, AC4, AC5): the new slot replaces the master slot only after Cognito has
// the new Auth Hash; entries are untouched; other sessions end; the user is told.
func TestMasterPasswordChange(t *testing.T) {
	h, cognito := masterHandler(t)
	_, before := call(t, h, "GET /items", "", nil, masterClaims(0))
	s, res := call(t, h, "PUT /profile/master-password", masterBody(""), nil, masterClaims(0))
	if s != http.StatusOK || res["slots"].(map[string]any)["master"] != newSlot2 {
		t.Fatalf("change: %d %v", s, res)
	}
	if _, pending := res["slots"].(map[string]any)["masterPending"]; pending {
		t.Errorf("pending slot shown after a full change: %v", res)
	}
	p := profileOf(t, h)
	if p.Slots.Master != newSlot2 || p.Slots.MasterPending != "" || p.MasterPendingSetAt != "" || p.MasterPendingAuth != "" || p.MasterUnfinishedAuth != "" || p.Slots.Recovery != oldSlot {
		t.Errorf("profile %+v", p)
	}
	if len(cognito.set) != 1 || cognito.set[0] != newHash {
		t.Errorf("cognito %v", cognito.set)
	}
	if ids := liveSessions(t, h); len(ids) != 1 || ids[0] != "jti-here" {
		t.Errorf("sessions left %v", ids)
	}
	other := masterClaims(0)
	other["origin_jti"] = "jti-phone"
	if s, res := call(t, h, "GET /items", "", nil, other); s != http.StatusUnauthorized {
		t.Errorf("other session still works: %d %v", s, res)
	}
	if _, after := call(t, h, "GET /items", "", nil, masterClaims(0)); after["items"].([]any)[0].(map[string]any)["data"] != before["items"].([]any)[0].(map[string]any)["data"] {
		t.Errorf("entry changed: %v -> %v", before, after)
	}
	if n := notes(t, h); len(n) != 1 || n[0] != masterChangedSubject {
		t.Errorf("notes %v", n)
	}
}

// Sub-task AC2: Cognito refuses the new password: nothing changes.
func TestMasterPasswordCognitoFailureChangesNothing(t *testing.T) {
	h, cognito := masterHandler(t)
	cognito.fail[1] = true
	if s, res := call(t, h, "PUT /profile/master-password", masterBody(""), nil, masterClaims(0)); s != http.StatusInternalServerError || res["error"] != "change_failed" {
		t.Fatalf("%d %v", s, res)
	}
	p := profileOf(t, h)
	if p.Slots.Master != oldSlot || p.Slots.MasterPending != "" {
		t.Errorf("profile %+v", p)
	}
	if len(liveSessions(t, h)) != 3 || len(notes(t, h)) != 0 {
		t.Error("sessions ended or email sent after a failed change")
	}
}

// Story AC6: a failure after the Cognito step (the dev fault switch) sets Cognito back to the
// old Auth Hash, so the old password still logs in and opens the old slot.
func TestMasterPasswordFailureAfterCognitoRollsBack(t *testing.T) {
	h, cognito := masterHandler(t)
	if s, res := call(t, h, "PUT /profile/master-password", masterBody(FaultAfterCognito), nil, masterClaims(0)); s != http.StatusInternalServerError || res["error"] != "change_failed" {
		t.Fatalf("%d %v", s, res)
	}
	if len(cognito.set) != 2 || cognito.set[0] != newHash || cognito.set[1] != oldHash {
		t.Errorf("cognito %v", cognito.set)
	}
	p := profileOf(t, h)
	if p.Slots.Master != oldSlot || p.Slots.MasterPending != "" || p.MasterPendingSetAt != "" {
		t.Errorf("profile %+v", p)
	}
	if len(liveSessions(t, h)) != 3 || len(notes(t, h)) != 0 {
		t.Error("sessions ended or email sent after a failed change")
	}
}

// Sub-task AC2 and its note: when the rollback fails too, Cognito keeps the new Auth Hash and
// the pending slot is shown, so a login with the new password unwraps and promotes it. The
// promote finishes the change: other sessions end and the email goes out.
func TestMasterPasswordPendingSlotAfterAFailedRollback(t *testing.T) {
	h, cognito := masterHandler(t)
	cognito.fail[2] = true
	if s, _ := call(t, h, "PUT /profile/master-password", masterBody(FaultAfterCognito), nil, masterClaims(0)); s != http.StatusInternalServerError {
		t.Fatalf("change: %d", s)
	}
	s, res := call(t, h, "GET /profile", "", nil, masterClaims(0))
	slots := res["slots"].(map[string]any)
	if s != http.StatusOK || slots["master"] != oldSlot || slots["masterPending"] != newSlot2 {
		t.Fatalf("profile: %d %v", s, res)
	}
	if p := profileOf(t, h); p.MasterPendingAuth != pendingAuth(newHash) {
		t.Fatalf("pending slot not bound to the new Auth Hash: %+v", p)
	}
	if s, res := call(t, h, "POST /profile/master-password/promote", promoteJSON(newHash), nil, masterClaims(3600)); s != http.StatusForbidden || res["error"] != "reauth_required" {
		t.Fatalf("promote with an old sign-in: %d %v", s, res)
	}
	// While the change may still be running (under a minute), it is left to finish.
	if s, res := call(t, h, "POST /profile/master-password/promote", promoteJSON(newHash), nil, masterClaims(0)); s != http.StatusConflict || res["error"] != "change_in_progress" {
		t.Fatalf("promote of a fresh slot: %d %v", s, res)
	}
	later(h, 2*time.Minute)
	if s, res := call(t, h, "POST /profile/master-password/promote", promoteJSON(newHash), nil, masterClaims(0)); s != http.StatusOK || res["slots"].(map[string]any)["master"] != newSlot2 {
		t.Fatalf("promote: %d %v", s, res)
	}
	if last := cognito.set[len(cognito.set)-1]; last != newHash {
		t.Errorf("Cognito last set to %q, want the new Auth Hash", last)
	}
	if ids := liveSessions(t, h); len(ids) != 1 || ids[0] != "jti-here" {
		t.Errorf("sessions left after the promote %v", ids)
	}
	if n := notes(t, h); len(n) != 1 || n[0] != masterChangedSubject {
		t.Errorf("notes %v", n)
	}
	if s, res := call(t, h, "POST /profile/master-password/promote", promoteJSON(newHash), nil, masterClaims(0)); s != http.StatusConflict || res["error"] != "nothing_pending" {
		t.Errorf("second promote: %d %v", s, res)
	}
}

func promoteJSON(hash string) string { return `{"authHash":"` + hash + `"}` }

// later moves the handler's clock on; the sign-in in masterClaims stays where it was.
func later(h *Handler, d time.Duration) {
	at := h.Now().Add(d)
	h.Now = func() time.Time { return at }
}

// stoppedBeforeCognito is a change that stopped after its pending slot was stored and before
// Cognito took the new Auth Hash: Cognito still holds the old one.
func stoppedBeforeCognito(t *testing.T) (*Handler, *fakeCognito) {
	t.Helper()
	h, cognito := masterHandler(t)
	now := h.Now().UTC()
	if err := h.Store.SetPendingMaster(context.Background(), userA, newSlot2, pendingAuth(newHash), now.Format(time.RFC3339Nano), now.Add(-time.Minute).Format(time.RFC3339Nano), basisOf(t, h)); err != nil {
		t.Fatal(err)
	}
	later(h, 2*time.Minute)
	return h, cognito
}

// TPASS-145 AC2 (review of 5283d78): a recent sign-in made with the old password, after a
// change stopped before the Cognito step, must not leave a master slot that Cognito's
// password cannot open. Promoting finishes the change instead: Cognito gets the new Auth
// Hash before the slot is promoted, so the new password logs in and opens the vault.
func TestMasterPasswordPromoteBeforeCognitoTookTheNewHash(t *testing.T) {
	h, cognito := stoppedBeforeCognito(t)
	if s, res := call(t, h, "POST /profile/master-password/promote", promoteJSON(newHash), nil, masterClaims(0)); s != http.StatusOK || res["slots"].(map[string]any)["master"] != newSlot2 {
		t.Fatalf("promote: %d %v", s, res)
	}
	if len(cognito.set) != 1 || cognito.set[0] != newHash {
		t.Fatalf("Cognito updates %v, want the new Auth Hash set once before the promote", cognito.set)
	}
	if p := profileOf(t, h); p.Slots.MasterPending != "" || p.MasterPendingAuth != "" {
		t.Errorf("pending slot left: %+v", p)
	}
}

// Without the Auth Hash the stopped change gave, nothing happens: no Cognito call, no promote.
func TestMasterPasswordPromoteNeedsTheChangesAuthHash(t *testing.T) {
	h, cognito := stoppedBeforeCognito(t)
	for _, body := range []string{"", `{}`, promoteJSON(oldHash), `{"authHash":"short"}`} {
		s, res := call(t, h, "POST /profile/master-password/promote", body, nil, masterClaims(0))
		if s != http.StatusConflict && s != http.StatusBadRequest {
			t.Errorf("promote %q: %d %v", body, s, res)
		}
	}
	if p := profileOf(t, h); len(cognito.set) != 0 || p.Slots.Master != oldSlot || p.Slots.MasterPending != newSlot2 {
		t.Errorf("Cognito %v, profile %+v", cognito.set, p)
	}
	if len(liveSessions(t, h)) != 3 || len(notes(t, h)) != 0 {
		t.Error("sessions ended or email sent")
	}
}

// If Cognito refuses the new Auth Hash during the promote, the old master slot stays (the old
// password, which Cognito still holds, opens it) and the slot stays pending for a later try.
func TestMasterPasswordPromoteCognitoFailureKeepsTheOldSlot(t *testing.T) {
	h, cognito := stoppedBeforeCognito(t)
	cognito.fail[1] = true
	if s, res := call(t, h, "POST /profile/master-password/promote", promoteJSON(newHash), nil, masterClaims(0)); s != http.StatusInternalServerError {
		t.Fatalf("promote: %d %v", s, res)
	}
	if p := profileOf(t, h); p.Slots.Master != oldSlot || p.Slots.MasterPending != newSlot2 || p.MasterPendingAuth != pendingAuth(newHash) {
		t.Fatalf("profile %+v", p)
	}
	// The claim renewed the slot: a retry waits until no promote can still be running.
	if s, res := call(t, h, "POST /profile/master-password/promote", promoteJSON(newHash), nil, masterClaims(0)); s != http.StatusConflict || res["error"] != "change_in_progress" {
		t.Fatalf("retry at once: %d %v", s, res)
	}
	later(h, 2*time.Minute)
	if s, res := call(t, h, "POST /profile/master-password/promote", promoteJSON(newHash), nil, masterClaims(-120)); s != http.StatusOK || res["slots"].(map[string]any)["master"] != newSlot2 {
		t.Fatalf("retry: %d %v", s, res)
	}
}

// One change at a time: while another change's pending slot is fresh, a second change is
// refused before Cognito is called. A pending slot older than a minute is from a change that
// stopped, and a new change replaces it.
func TestMasterPasswordOneChangeAtATime(t *testing.T) {
	h, cognito := masterHandler(t)
	ctx := context.Background()
	other := "v1.QQQQQQQQQQQQQQQQ.QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
	now := h.Now().UTC()
	if err := h.Store.SetPendingMaster(ctx, userA, other, "", now.Add(-10*time.Second).Format(time.RFC3339Nano), now.Add(-time.Minute).Format(time.RFC3339Nano), basisOf(t, h)); err != nil {
		t.Fatal(err)
	}
	if s, res := call(t, h, "PUT /profile/master-password", masterBody(""), nil, masterClaims(0)); s != http.StatusConflict || res["error"] != "change_in_progress" {
		t.Fatalf("second change: %d %v", s, res)
	}
	if len(cognito.set) != 0 || profileOf(t, h).Slots.MasterPending != other {
		t.Fatalf("second change reached Cognito or replaced the slot: %v %+v", cognito.set, profileOf(t, h))
	}
	if err := h.Store.ClearPendingMaster(ctx, userA, other); err != nil {
		t.Fatal(err)
	}
	if err := h.Store.SetPendingMaster(ctx, userA, other, "", now.Add(-2*time.Minute).Format(time.RFC3339Nano), now.Add(-time.Minute).Format(time.RFC3339Nano), basisOf(t, h)); err != nil {
		t.Fatal(err)
	}
	if s, res := call(t, h, "PUT /profile/master-password", masterBody(""), nil, masterClaims(0)); s != http.StatusOK || res["slots"].(map[string]any)["master"] != newSlot2 {
		t.Fatalf("change after a stopped one: %d %v", s, res)
	}
	if p := profileOf(t, h); p.Slots.MasterPending != "" {
		t.Errorf("pending slot left: %+v", p)
	}
}

// A failure of the Cognito step clears only this change's own pending slot.
func TestMasterPasswordFailureKeepsAnotherChangesSlot(t *testing.T) {
	h, cognito := masterHandler(t)
	cognito.fail[1] = true
	if s, _ := call(t, h, "PUT /profile/master-password", masterBody(""), nil, masterClaims(0)); s != http.StatusInternalServerError {
		t.Fatalf("change: %d", s)
	}
	// The store refuses to clear or promote a slot that is not the one named.
	ctx := context.Background()
	now := h.Now().UTC()
	if err := h.Store.SetPendingMaster(ctx, userA, newSlot2, "", now.Format(time.RFC3339Nano), now.Add(-time.Minute).Format(time.RFC3339Nano), basisOf(t, h)); err != nil {
		t.Fatal(err)
	}
	if err := h.Store.ClearPendingMaster(ctx, userA, oldSlot); err != nil || profileOf(t, h).Slots.MasterPending != newSlot2 {
		t.Errorf("cleared another change's slot: %v", err)
	}
	if err := h.Store.PromotePendingMaster(ctx, userA, oldSlot); err == nil {
		t.Error("promoted another change's slot")
	}
}

// failingFinish fails every session delete and every email, to show what the change reports
// when the steps after it fail.
type failingFinish struct{ store.Store }

func (failingFinish) DeleteSession(context.Context, string, string) error {
	return errors.New("table unavailable")
}

func (failingFinish) PutTestNote(context.Context, string, string, time.Time) error {
	return errors.New("table unavailable")
}

// The change stands when ending other sessions or sending the email fails after retries: the
// answer is still 200 with the new profile, and "incomplete" names what did not happen.
func TestMasterPasswordReportsIncompleteSteps(t *testing.T) {
	h, _ := masterHandler(t)
	h.Store = failingFinish{h.Store}
	s, res := call(t, h, "PUT /profile/master-password", masterBody(""), nil, masterClaims(0))
	if s != http.StatusOK || res["slots"].(map[string]any)["master"] != newSlot2 {
		t.Fatalf("change: %d %v", s, res)
	}
	inc, _ := res["incomplete"].([]any)
	if len(inc) != 2 || inc[0] != "sessions" || inc[1] != "email" {
		t.Errorf("incomplete %v", res["incomplete"])
	}
}

// promotedFirst is a store where a login with the new password promotes the pending slot
// between the Cognito step and this change's own promote.
type promotedFirst struct{ store.Store }

func (p promotedFirst) PromotePendingMaster(ctx context.Context, user, slot string) error {
	if err := p.Store.PromotePendingMaster(ctx, user, ""); err != nil {
		return err
	}
	return p.Store.PromotePendingMaster(ctx, user, slot)
}

// The change still succeeds, and Cognito keeps the new password, when a login promoted its
// slot first.
func TestMasterPasswordSlotPromotedByALogin(t *testing.T) {
	h, cognito := masterHandler(t)
	h.Store = promotedFirst{h.Store}
	if s, res := call(t, h, "PUT /profile/master-password", masterBody(""), nil, masterClaims(0)); s != http.StatusOK || res["slots"].(map[string]any)["master"] != newSlot2 {
		t.Fatalf("change: %d %v", s, res)
	}
	if len(cognito.set) != 1 {
		t.Errorf("Cognito rolled back: %v", cognito.set)
	}
}

// basisOf is the profile a change started now would be checked against.
func basisOf(t *testing.T, h *Handler) store.MasterBasis {
	t.Helper()
	p := profileOf(t, h)
	return store.MasterBasis{KDF: p.KDF, Master: p.Slots.Master}
}

// lostPromote applies the promote but answers with an error, as when its answer is lost.
// With readFails, every profile read after that fails too.
type lostPromote struct {
	store.Store
	readFails bool
	promoted  *bool
}

func (l lostPromote) PromotePendingMaster(ctx context.Context, user, slot string) error {
	if err := l.Store.PromotePendingMaster(ctx, user, slot); err != nil {
		return err
	}
	*l.promoted = true
	return errors.New("connection reset")
}

func (l lostPromote) GetProfile(ctx context.Context, user string) (store.Profile, error) {
	if l.readFails && *l.promoted {
		return store.Profile{}, errors.New("table unavailable")
	}
	return l.Store.GetProfile(ctx, user)
}

// TPASS-145 AC2 (review of 2e861f1): a remote write whose answer is lost. Every outcome keeps
// a password that Cognito accepts and that opens a slot.
func TestMasterPasswordLostAnswers(t *testing.T) {
	t.Run("Cognito took the new hash, answer lost, rollback works", func(t *testing.T) {
		h, cognito := masterHandler(t)
		cognito.fail[1], cognito.lost[1] = true, true
		if s, _ := call(t, h, "PUT /profile/master-password", masterBody(""), nil, masterClaims(0)); s != http.StatusInternalServerError {
			t.Fatalf("change: %d", s)
		}
		if cognito.holds() != oldHash || profileOf(t, h).Slots.MasterPending != "" {
			t.Errorf("Cognito %v, profile %+v", cognito.set, profileOf(t, h))
		}
		loginWorks(t, h, cognito)
	})
	t.Run("Cognito took the new hash, answer lost, rollback fails", func(t *testing.T) {
		h, cognito := masterHandler(t)
		cognito.fail[1], cognito.lost[1], cognito.fail[2] = true, true, true
		call(t, h, "PUT /profile/master-password", masterBody(""), nil, masterClaims(0))
		if p := profileOf(t, h); p.Slots.Master != oldSlot || p.Slots.MasterPending != newSlot2 {
			t.Fatalf("pending slot not kept: %+v", p)
		}
		loginWorks(t, h, cognito)
	})
	t.Run("Cognito refused, rollback answer lost", func(t *testing.T) {
		h, cognito := masterHandler(t)
		cognito.fail[1], cognito.fail[2], cognito.lost[2] = true, true, true
		call(t, h, "PUT /profile/master-password", masterBody(""), nil, masterClaims(0))
		loginWorks(t, h, cognito)
	})
	for _, readFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("promote applied, answer lost, profile read fails %v", readFails), func(t *testing.T) {
			h, cognito := masterHandler(t)
			base, promoted := h.Store, false
			h.Store = lostPromote{base, readFails, &promoted}
			s, res := call(t, h, "PUT /profile/master-password", masterBody(""), nil, masterClaims(0))
			if !readFails && (s != http.StatusOK || res["slots"].(map[string]any)["master"] != newSlot2) {
				t.Fatalf("change: %d %v", s, res)
			}
			if readFails && s != http.StatusInternalServerError {
				t.Fatalf("change: %d %v", s, res)
			}
			if len(cognito.set) != 1 || cognito.holds() != newHash {
				t.Errorf("Cognito rolled back over an applied promote: %v", cognito.set)
			}
			h.Store = base
			loginWorks(t, h, cognito)
		})
	}
}

// TPASS-145 AC3 (review of cdd9b33): the promote is applied but its answer is lost and the
// profile cannot be read, so the change answers 500 before ending the other sessions or
// sending the email. The profile marks the change unfinished, and a promote with the new
// Auth Hash (the portal's next step, or the next login) finishes it.
func TestMasterPasswordFinishAfterALostPromote(t *testing.T) {
	h, cognito := masterHandler(t)
	base, promoted := h.Store, false
	h.Store = lostPromote{base, true, &promoted}
	if s, _ := call(t, h, "PUT /profile/master-password", masterBody(""), nil, masterClaims(0)); s != http.StatusInternalServerError {
		t.Fatalf("change: %d", s)
	}
	h.Store = base
	loginWorks(t, h, cognito)
	if len(liveSessions(t, h)) != 3 || len(notes(t, h)) != 0 {
		t.Fatal("finished without an answer")
	}
	if s, res := call(t, h, "GET /profile", "", nil, masterClaims(0)); s != http.StatusOK || res["masterChangeUnfinished"] != true {
		t.Fatalf("profile: %d %v", s, res)
	}
	// Only the change's own Auth Hash finishes it, and only from a recent sign-in.
	if s, res := call(t, h, "POST /profile/master-password/promote", promoteJSON(oldHash), nil, masterClaims(0)); s != http.StatusConflict || res["error"] != "nothing_pending" {
		t.Fatalf("finish with the old hash: %d %v", s, res)
	}
	if s, _ := call(t, h, "POST /profile/master-password/promote", promoteJSON(newHash), nil, masterClaims(3600)); s != http.StatusForbidden {
		t.Fatalf("finish with an old sign-in: %d", s)
	}
	if len(liveSessions(t, h)) != 3 {
		t.Fatal("sessions ended by a refused finish")
	}
	s, res := call(t, h, "POST /profile/master-password/promote", promoteJSON(newHash), nil, masterClaims(0))
	if s != http.StatusOK || res["slots"].(map[string]any)["master"] != newSlot2 || res["masterChangeUnfinished"] != nil {
		t.Fatalf("finish: %d %v", s, res)
	}
	if ids := liveSessions(t, h); len(ids) != 1 || ids[0] != "jti-here" {
		t.Errorf("sessions left %v", ids)
	}
	if n := notes(t, h); len(n) != 1 || n[0] != masterChangedSubject {
		t.Errorf("notes %v", n)
	}
	if len(cognito.set) != 1 {
		t.Errorf("Cognito %v", cognito.set)
	}
	if s, res := call(t, h, "POST /profile/master-password/promote", promoteJSON(newHash), nil, masterClaims(0)); s != http.StatusConflict {
		t.Errorf("second finish: %d %v", s, res)
	}
}

// A finish that could not end the sessions or send the email keeps the mark, so it runs again.
func TestMasterPasswordUnfinishedUntilBothStepsAreDone(t *testing.T) {
	h, _ := masterHandler(t)
	base := h.Store
	h.Store = failingFinish{base}
	if s, res := call(t, h, "PUT /profile/master-password", masterBody(""), nil, masterClaims(0)); s != http.StatusOK || res["masterChangeUnfinished"] != true {
		t.Fatalf("change: %d %v", s, res)
	}
	h.Store = base
	if s, res := call(t, h, "POST /profile/master-password/promote", promoteJSON(newHash), nil, masterClaims(0)); s != http.StatusOK || res["incomplete"] != nil || res["masterChangeUnfinished"] != nil {
		t.Fatalf("finish: %d %v", s, res)
	}
	if ids := liveSessions(t, h); len(ids) != 1 {
		t.Errorf("sessions left %v", ids)
	}
	if p := profileOf(t, h); p.MasterUnfinishedAuth != "" {
		t.Errorf("mark left: %+v", p)
	}
}
