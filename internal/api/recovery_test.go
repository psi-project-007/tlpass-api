package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"sync"
	"testing"

	"github.com/psi-project-007/tlpass-api/internal/store"
)

// sentMail records what the handler sends.
type sentMail struct {
	mu   sync.Mutex
	sent []string
}

func (m *sentMail) Send(_ context.Context, to, subject, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, to+": "+subject)
	return nil
}

// unconfirmedHandler has a set-up, email-verified vault for userA whose recovery key is not confirmed.
func unconfirmedHandler(t *testing.T) *Handler {
	t.Helper()
	h := newHandler()
	ctx := context.Background()
	hash := store.EmailHash("demo@example.test")
	if err := h.Store.CreateSignup(ctx, userA, hash, "2026-12-09T09:00:00Z", store.Verification{CodeHash: "h"}); err != nil {
		t.Fatal(err)
	}
	if err := h.Store.VerifyEmail(ctx, userA, "h", 5, "2026-12-09T09:30:00Z"); err != nil {
		t.Fatal(err)
	}
	p := store.Profile{KDF: store.DefaultKDF, Slots: store.Slots{Master: slot, Recovery: slot}, RecoveryVerifierHash: verifierHash(verif), Settings: store.DefaultSettings, CreatedAt: "2026-12-09T09:00:00Z"}
	if err := h.Store.CreateProfile(ctx, userA, hash, p); err != nil {
		t.Fatal(err)
	}
	return h
}

// TPASS-217 AC2: every vault route answers 403 recovery_unconfirmed until the recovery key is
// confirmed, and changes nothing; the profile routes stay open so the portal can finish setup.
func TestVaultRoutesWaitForTheRecoveryKey(t *testing.T) {
	h := unconfirmedHandler(t)
	create := `{"id":"` + itemID1 + `","data":"` + blob + `","priority":"high","lastChangedAt":"2026-12-09T10:00:00Z"}`
	path := map[string]string{"id": itemID1}
	for _, c := range []struct {
		route, body string
		path        map[string]string
	}{
		{"GET /items", "", nil},
		{"GET /items?since=2026-12-09T00:00:00Z", "", nil},
		{"POST /items", create, nil},
		{"PUT /items/{id}", itemJSON(1), path},
		{"POST /items/{id}/trash", "", path},
		{"POST /items/{id}/restore", "", path},
		{"DELETE /items/{id}", "", path},
		{"DELETE /items/trash", "", nil},
	} {
		if s, body := call(t, h, c.route, c.body, c.path, userClaims); s != http.StatusForbidden || body["error"] != "recovery_unconfirmed" {
			t.Errorf("%s: %d %v", c.route, s, body)
		}
	}
	if items, _ := h.Store.ListItems(context.Background(), userA); len(items) != 0 {
		t.Fatalf("stored while unconfirmed: %v", items)
	}
	if s, body := call(t, h, "GET /profile", "", nil, userClaims); s != http.StatusOK || body["recoveryKeyRequired"] != true {
		t.Fatalf("profile: %d %v", s, body)
	}
	if s, _ := call(t, h, "POST /profile/recovery-confirmed", confirmJSON(verif), nil, userClaims); s != http.StatusNoContent {
		t.Fatalf("confirm: %d", s)
	}
	if s, body := call(t, h, "POST /items", create, nil, userClaims); s != http.StatusCreated {
		t.Fatalf("after confirmation: %d %v", s, body)
	}
	if s, _ := call(t, h, "GET /items", "", nil, userClaims); s != http.StatusOK {
		t.Fatalf("list after confirmation: %d", s)
	}
}

// TPASS-230: PUT /profile/recovery-key needs a sign-in in the last 5 minutes, replaces the
// slot and verifier in one write, makes the vault wait for the new words, and sends an email.
func TestReplaceRecoveryKey(t *testing.T) {
	h := unconfirmedHandler(t)
	mail := &sentMail{}
	h.Mail = mail
	if s, _ := call(t, h, "POST /profile/recovery-confirmed", confirmJSON(verif), nil, userClaims); s != http.StatusNoContent {
		t.Fatalf("confirm: %d", s)
	}
	const newSlot = "v1.DDDDDDDDDDDDDDDD.DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"
	const newVerifier = "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE"
	body := `{"recoverySlot":"` + newSlot + `","verifier":"` + newVerifier + `"}`
	claimsAt := func(secondsAgo int64) map[string]string {
		return map[string]string{"sub": userA, "email": "demo@example.test", "auth_time": strconv.FormatInt(fixedNow.Unix()-secondsAgo, 10)}
	}

	// AC1: no auth_time, or a sign-in more than 5 minutes ago, is refused and changes nothing.
	for name, claims := range map[string]map[string]string{
		"no auth_time": {"sub": userA, "email": "demo@example.test"},
		"6 minutes":    claimsAt(6 * 60),
		"garbage":      {"sub": userA, "auth_time": "soon"},
	} {
		if s, res := call(t, h, "PUT /profile/recovery-key", body, nil, claims); s != http.StatusForbidden || res["error"] != "reauth_required" {
			t.Errorf("%s: %d %v", name, s, res)
		}
	}
	if p, _ := h.Store.GetProfile(context.Background(), userA); p.Slots.Recovery != slot || p.RecoveryConfirmedAt == "" {
		t.Fatalf("changed by a refused call: %+v", p)
	}

	// A fresh token without an email claim cannot skip the change email.
	if s, res := call(t, h, "PUT /profile/recovery-key", body, nil, map[string]string{"sub": userA, "auth_time": strconv.FormatInt(fixedNow.Unix(), 10)}); s != http.StatusBadRequest || res["error"] != "id_token_required" {
		t.Errorf("no email: %d %v", s, res)
	}
	if p, _ := h.Store.GetProfile(context.Background(), userA); p.Slots.Recovery != slot {
		t.Fatalf("changed without an email claim: %+v", p)
	}

	// Bad bodies.
	for _, bad := range []string{`{}`, `{"recoverySlot":"plain","verifier":"` + newVerifier + `"}`, `{"recoverySlot":"` + newSlot + `","verifier":"short"}`, `{"recoverySlot":"` + newSlot + `","verifier":"` + newVerifier + `","extra":1}`} {
		if s, _ := call(t, h, "PUT /profile/recovery-key", bad, nil, claimsAt(60)); s != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, s)
		}
	}

	// AC2 and AC3: a fresh sign-in replaces slot and verifier hash, clears the confirmation and sends one email.
	s, res := call(t, h, "PUT /profile/recovery-key", body, nil, claimsAt(4*60))
	if s != http.StatusOK || res["recoveryKeyRequired"] != true {
		t.Fatalf("replace: %d %v", s, res)
	}
	p, _ := h.Store.GetProfile(context.Background(), userA)
	sum := sha256.Sum256([]byte(newVerifier))
	if p.Slots.Recovery != newSlot || p.RecoveryVerifierHash != hex.EncodeToString(sum[:]) || p.RecoveryConfirmedAt != "" || p.Slots.Master != slot {
		t.Fatalf("stored: %+v", p)
	}
	if _, ok := res["recoveryVerifier"]; ok {
		t.Errorf("the response shows the verifier: %v", res)
	}
	if len(mail.sent) != 1 || mail.sent[0] != "demo@example.test: "+recoveryChangedSubject {
		t.Errorf("mail: %v", mail.sent)
	}
	if s, res := call(t, h, "GET /items", "", nil, userClaims); s != http.StatusForbidden || res["error"] != "recovery_unconfirmed" {
		t.Errorf("vault before the new words are checked: %d %v", s, res)
	}

	// No vault: 404.
	if s, _ := call(t, newHandler(), "PUT /profile/recovery-key", body, nil, claimsAt(0)); s != http.StatusNotFound {
		t.Errorf("no profile: %d", s)
	}
}

func confirmJSON(v string) string { return `{"verifier":"` + v + `"}` }

func verifierHash(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// TPASS-217 AC2, TPASS-230 AC2 (DEC-039): a confirmation names the words it checked. A late
// confirmation from a key that a newer key replaced cannot open the vault routes; only the
// current words' confirmation does.
func TestStaleRecoveryConfirmationKeepsTheGate(t *testing.T) {
	h := unconfirmedHandler(t)
	claims := map[string]string{"sub": userA, "email": "demo@example.test", "auth_time": strconv.FormatInt(fixedNow.Unix(), 10)}
	const (
		verifierA = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		verifierB = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
		slotA     = "v1.AAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		slotB     = "v1.BBBBBBBBBBBBBBBB.BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	)
	for _, k := range []struct{ slot, verifier string }{{slotA, verifierA}, {slotB, verifierB}} {
		if s, res := call(t, h, "PUT /profile/recovery-key", `{"recoverySlot":"`+k.slot+`","verifier":"`+k.verifier+`"}`, nil, claims); s != http.StatusOK {
			t.Fatalf("replace: %d %v", s, res)
		}
	}
	if s, _ := call(t, h, "GET /items", "", nil, userClaims); s != http.StatusForbidden {
		t.Fatalf("vault open before confirmation: %d", s)
	}
	// Flow A's confirmation arrives late; a confirmation that names no words (the portal from
	// before TLP-040) cannot confirm a replaced key either; malformed bodies are refused.
	for _, stale := range []string{confirmJSON(verifierA), ""} {
		if s, res := call(t, h, "POST /profile/recovery-confirmed", stale, nil, userClaims); s != http.StatusConflict || res["error"] != "recovery_key_replaced" {
			t.Errorf("stale confirmation %q: %d %v", stale, s, res)
		}
	}
	for _, bad := range []string{`{}`, `{"verifier":"short"}`, `{"verifier":"` + verifierB + `","extra":1}`} {
		if s, _ := call(t, h, "POST /profile/recovery-confirmed", bad, nil, userClaims); s != http.StatusBadRequest {
			t.Errorf("confirm %q: %d", bad, s)
		}
	}
	if s, res := call(t, h, "GET /items", "", nil, userClaims); s != http.StatusForbidden || res["error"] != "recovery_unconfirmed" {
		t.Fatalf("a stale confirmation opened the vault: %d %v", s, res)
	}
	if p, _ := h.Store.GetProfile(context.Background(), userA); p.RecoveryConfirmedAt != "" || p.Slots.Recovery != slotB {
		t.Fatalf("profile %+v", p)
	}
	// The current key's confirmation opens it.
	if s, _ := call(t, h, "POST /profile/recovery-confirmed", confirmJSON(verifierB), nil, userClaims); s != http.StatusNoContent {
		t.Fatalf("confirm B: %d", s)
	}
	if s, _ := call(t, h, "GET /items", "", nil, userClaims); s != http.StatusOK {
		t.Fatalf("vault after confirming B: %d", s)
	}
}

// The deployed portal from before TLP-040 confirms its sign-up key with an empty body; that
// still works while the account never had a new key, and only with the key it set up.
func TestSignupConfirmationWithoutAVerifier(t *testing.T) {
	h := unconfirmedHandler(t)
	if s, _ := call(t, h, "POST /profile/recovery-confirmed", "", nil, userClaims); s != http.StatusNoContent {
		t.Fatalf("confirm: %d", s)
	}
	if s, _ := call(t, h, "GET /items", "", nil, userClaims); s != http.StatusOK {
		t.Fatalf("vault after confirming: %d", s)
	}
	if s, res := call(t, h, "POST /profile/recovery-confirmed", confirmJSON("DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"), nil, userClaims); s != http.StatusConflict {
		t.Errorf("other words: %d %v", s, res)
	}
}
