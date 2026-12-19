package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/api"
	"github.com/psi-project-007/tlpass-api/internal/reset"
)

// localMFA stands in for Cognito in the lost MFA device paths (TLP-008). The offline login
// keeps its accounts in the browser, so it registers each Auth Hash here after sign-up
// (POST /local/register), and asks at each sign-in whether its TOTP device was turned off
// (POST /local/mfa), which makes it set up a new one.
type localMFA struct {
	mu       sync.Mutex
	hashes   map[string]string // user id -> Auth Hash
	emails   map[string]string // user id -> email
	disabled map[string]bool
	secrets  map[string]string // user id -> base32 TOTP secret of the offline authenticator
	inner    localPasswords
}

// ProveMFA stands in for Cognito's temporary password and TOTP challenge in 'forgot master
// password' (TLP-038): the registered Auth Hash is replaced by a random one, then the code is
// checked against the authenticator secret the offline login registered.
func (m *localMFA) ProveMFA(_ context.Context, user, code string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	secret := m.secrets[user]
	if secret == "" || m.disabled[user] {
		return false, api.ErrNoMFADevice
	}
	temp := make([]byte, 32)
	if _, err := rand.Read(temp); err != nil {
		return false, err
	}
	m.hashes[user] = base64.RawURLEncoding.EncodeToString(temp)
	return totpMatches(secret, code, time.Now()), nil
}

// totpMatches is RFC 6238 (SHA-1, 30 s, 6 digits) with one step of drift, like the portal's
// offline login and Cognito.
func totpMatches(secret, code string, now time.Time) bool {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(secret))
	if err != nil || len(code) != 6 {
		return false
	}
	step := now.Unix() / 30
	for _, counter := range []int64{step - 1, step, step + 1} {
		var msg [8]byte
		binary.BigEndian.PutUint64(msg[:], uint64(counter))
		mac := hmac.New(sha1.New, key)
		mac.Write(msg[:])
		sum := mac.Sum(nil)
		off := sum[len(sum)-1] & 15
		value := (binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff) % 1_000_000
		if fmt.Sprintf("%06d", value) == code {
			return true
		}
	}
	return false
}

func (m *localMFA) CheckPassword(_ context.Context, user, authHash string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hashes[user] != "" && m.hashes[user] == authHash && !m.disabled[user], nil
}

func (m *localMFA) DisableMFA(_ context.Context, user string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.disabled[user] = true
	return nil
}

func (m *localMFA) Email(_ context.Context, user string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.emails[user], nil
}

// SetPassword keeps the registered Auth Hash in step with a master password change (TLP-007).
func (m *localMFA) SetPassword(ctx context.Context, user, authHash string) error {
	m.mu.Lock()
	if m.hashes[user] != "" {
		m.hashes[user] = authHash
	}
	m.mu.Unlock()
	return m.inner.SetPassword(ctx, user, authHash)
}

// DeleteUser forgets a deleted account (TLP-011); the portal drops its own copy.
func (m *localMFA) DeleteUser(_ context.Context, user string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.hashes, user)
	delete(m.emails, user)
	delete(m.disabled, user)
	delete(m.secrets, user)
	return nil
}

// localTimers runs reset timers in this process.
type localTimers struct {
	mu     sync.Mutex
	h      *api.Handler
	timers map[string]*time.Timer
}

func (t *localTimers) Create(_ context.Context, name string, at time.Time, input []byte) error {
	var ev reset.Event
	if err := json.Unmarshal(input, &ev); err != nil || ev.Reset == nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.timers[name] = time.AfterFunc(time.Until(at), func() {
		if err := t.h.CompleteReset(context.Background(), *ev.Reset); err != nil {
			log.Printf("reset %s: %v", name, err)
		}
	})
	return nil
}

func (t *localTimers) Delete(_ context.Context, name string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if timer := t.timers[name]; timer != nil {
		timer.Stop()
		delete(t.timers, name)
	}
	return nil
}

// addMFAReset turns on POST /mfa/reset and the cancel routes. TLPASS_RESET_WAIT sets the wait
// (default 20s, so the offline e2e can watch a timed reset complete).
func addMFAReset(h *api.Handler, origin string) {
	wait := 20 * time.Second
	if d, err := time.ParseDuration(os.Getenv("TLPASS_RESET_WAIT")); err == nil && d > 0 {
		wait = d
	}
	mfa := &localMFA{hashes: map[string]string{}, emails: map[string]string{}, disabled: map[string]bool{}, secrets: map[string]string{}}
	h.MFA, h.Passwords, h.PortalURL, h.Users, h.Recovery = mfa, mfa, origin, mfa, mfa
	h.Resets = &reset.Pending{Store: h.Store, Now: h.Now, Wait: wait,
		Timers: &localTimers{h: h, timers: map[string]*time.Timer{}}}

	cors := func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Headers", "content-type")
		w.Header().Set("Access-Control-Allow-Methods", "POST")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return false
		}
		return true
	}
	// POST /local/register {email, authHash, secret?}: the offline sign-up's Cognito password, and the
	// authenticator secret once a TOTP setup is done.
	http.HandleFunc("/local/register", func(w http.ResponseWriter, r *http.Request) {
		if !cors(w, r) {
			return
		}
		var body struct {
			Email    string `json:"email"`
			AuthHash string `json:"authHash"`
			// Secret is the authenticator secret, sent once a TOTP setup is done (TLP-038).
			Secret string `json:"secret,omitempty"`
		}
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&body) != nil || body.Email == "" || body.AuthHash == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		user := localUser(body.Email)
		mfa.mu.Lock()
		mfa.hashes[user], mfa.emails[user] = body.AuthHash, body.Email
		if body.Secret != "" {
			mfa.secrets[user] = body.Secret
		}
		mfa.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	// POST /local/mfa {email} answers {"reset": true} once after the TOTP device was turned
	// off, so the offline login asks to set up a new one.
	http.HandleFunc("/local/mfa", func(w http.ResponseWriter, r *http.Request) {
		if !cors(w, r) {
			return
		}
		var body struct {
			Email string `json:"email"`
		}
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&body) != nil || body.Email == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		user := localUser(body.Email)
		mfa.mu.Lock()
		was := mfa.disabled[user]
		delete(mfa.disabled, user)
		mfa.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"reset": was})
	})
}
