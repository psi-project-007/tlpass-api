package store

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Memory is an in-memory Store for tests and local runs.
type Memory struct {
	mu        sync.Mutex
	prelogins map[string]KDF
	signups   map[string]string // user id -> email hash of a sign-up without a vault yet
	profiles  map[string]Profile
	resets    map[string]bool // user id + "/" + id of an applied wrong-unlock reset
	items     map[string]map[string]Item
	sessions  map[string]Session           // user id + "/" + session id
	gone      map[string]map[string]string // user id -> item id -> updatedAt of its permanent delete
	verify    map[string]memVerify
	testCodes map[string]testCode
	testNotes map[string][]testNote
	logins    map[string]LoginLockout
	signins   map[string]signinEntry
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{
		prelogins: map[string]KDF{},
		signups:   map[string]string{},
		profiles:  map[string]Profile{},
		resets:    map[string]bool{},
		items:     map[string]map[string]Item{},
		sessions:  map[string]Session{},
		gone:      map[string]map[string]string{},
		verify:    map[string]memVerify{},
		testCodes: map[string]testCode{},
		testNotes: map[string][]testNote{},
		logins:    map[string]LoginLockout{},
		signins:   map[string]signinEntry{},
	}
}

func (m *Memory) GetPrelogin(_ context.Context, emailHash string) (KDF, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.prelogins[emailHash]
	if !ok {
		return KDF{}, ErrNotFound
	}
	return k, nil
}

func (m *Memory) GetProfile(_ context.Context, userID string) (Profile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[userID]
	if !ok {
		return Profile{}, ErrNotFound
	}
	return p, nil
}

func (m *Memory) CreateSignup(_ context.Context, userID, emailHash, createdAt string, v Verification) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.profiles[userID]; ok {
		return ErrExists
	}
	if _, ok := m.signups[userID]; ok {
		return ErrExists
	}
	m.signups[userID] = emailHash
	m.verify[userID] = memVerify{v: v, createdAt: createdAt, emailHash: emailHash}
	if all, ok := memFences.Load(m); ok {
		all.(*sync.Map).Delete(userID) // a new account under this id (see fence.go)
	}
	return nil
}

// Signup reports whether a sign-up record without a vault exists, for tests.
func (m *Memory) Signup(userID string) (emailHash string, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	emailHash, ok = m.signups[userID]
	return emailHash, ok
}

func (m *Memory) CreateProfile(_ context.Context, userID, emailHash string, p Profile) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.profiles[userID]; ok {
		return ErrExists
	}
	// Only on a live sign-up record that still owns the email (TPASS-128).
	r, ok := m.verify[userID]
	if !ok || r.cleanupAt != "" || r.emailHash != emailHash {
		return ErrNotFound
	}
	delete(m.signups, userID)
	p.EmailVerifiedAt = m.verify[userID].verifiedAt
	m.profiles[userID] = p
	m.prelogins[emailHash] = p.KDF
	return nil
}

func (m *Memory) ConfirmRecovery(_ context.Context, userID, at string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[userID]
	if !ok {
		return ErrNotFound
	}
	p.RecoveryConfirmedAt = at
	m.profiles[userID] = p
	return nil
}

func (m *Memory) ConfirmRecoveryKey(_ context.Context, userID, verifierHash, at string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[userID]
	if !ok || p.Slots.Recovery == "" {
		return ErrNotFound
	}
	if (verifierHash == "" && p.RecoveryReplaced) || (verifierHash != "" && p.RecoveryVerifierHash != verifierHash) {
		return ErrConflict
	}
	p.RecoveryConfirmedAt = at
	m.profiles[userID] = p
	return nil
}

func (m *Memory) ReplaceRecovery(_ context.Context, userID, slot, verifierHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[userID]
	if !ok {
		return ErrNotFound
	}
	if r, ok := m.recoveries().Load(userID); ok && r.(Recovery).CompletingHash != "" {
		return ErrExists
	}
	m.recoveries().Delete(userID)
	p.Slots.Recovery = slot
	p.RecoveryVerifierHash = verifierHash
	p.RecoveryConfirmedAt = ""
	p.RecoveryReplaced = true
	m.profiles[userID] = p
	return nil
}

func (m *Memory) UpdateSettings(_ context.Context, userID string, s Settings) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[userID]
	if !ok {
		return ErrNotFound
	}
	p.Settings = s
	m.profiles[userID] = p
	return nil
}

func (m *Memory) AddWrongUnlock(_ context.Context, userID, attempt string, since *string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[userID]
	if !ok {
		return 0, ErrNotFound
	}
	if slices.Contains(p.Lockout.WrongUnlockIDs, attempt) {
		return p.Lockout.WrongUnlock, nil
	}
	if since != nil && *since != p.Lockout.LastReset {
		return p.Lockout.WrongUnlock, ErrStaleReset
	}
	p.Lockout.WrongUnlock++
	p.Lockout.WrongUnlockIDs = append(slices.Clone(p.Lockout.WrongUnlockIDs), attempt)
	m.profiles[userID] = p
	return p.Lockout.WrongUnlock, nil
}

func (m *Memory) ResetWrongUnlock(_ context.Context, userID, reset string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.signInsFenced(userID, at) {
		return ErrClosed
	}
	if m.resets[userID+"/"+reset] {
		return nil
	}
	m.resets[userID+"/"+reset] = true
	if p, ok := m.profiles[userID]; ok {
		p.Lockout.WrongUnlock, p.Lockout.WrongUnlockIDs, p.Lockout.LastReset = 0, nil, reset
		m.profiles[userID] = p
	}
	return nil
}

// sameGeneration: gen is nil (not checked) or the profile's last reset.
func sameGeneration(p Profile, gen *string) bool {
	return gen == nil || *gen == p.Lockout.LastReset
}

func (m *Memory) ClearWrongUnlocksFrom(_ context.Context, userID string, seen int, gen *string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok := m.profiles[userID]; ok && p.Lockout.WrongUnlock >= seen && sameGeneration(p, gen) {
		p.Lockout.WrongUnlock, p.Lockout.WrongUnlockIDs = 0, nil
		m.profiles[userID] = p
	}
	return nil
}

func (m *Memory) EndWrongUnlocks(_ context.Context, userID, sessionID string, gen *string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[userID]
	_, live := m.sessions[userID+"/"+sessionID]
	if !ok || !live {
		return ErrNotFound
	}
	if sameGeneration(p, gen) {
		p.Lockout.WrongUnlock, p.Lockout.WrongUnlockIDs = 0, nil
		m.profiles[userID] = p
	}
	delete(m.sessions, userID+"/"+sessionID)
	return nil
}

func (m *Memory) ListItems(_ context.Context, userID string) ([]Item, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Item{}
	for _, it := range m.items[userID] {
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Memory) ListItemsPage(ctx context.Context, userID, after string, limit int) ([]Item, string, error) {
	all, _ := m.ListItems(ctx, userID)
	out := []Item{}
	for _, it := range all {
		if it.ID > after {
			out = append(out, it)
		}
	}
	if len(out) > limit {
		return out[:limit], out[limit-1].ID, nil
	}
	return out, "", nil
}

func (m *Memory) ListItemsSince(ctx context.Context, userID, since string, after *SincePos, limit int) ([]Item, *SincePos, error) {
	r, err := sinceRangesFor(since)
	if err != nil {
		return nil, nil, err
	}
	type record struct {
		sk string
		it Item
	}
	all, _ := m.ListItems(ctx, userID)
	recs := make([]record, 0, len(all))
	for _, it := range all {
		recs = append(recs, record{itemPrefix + it.ID, it})
	}
	m.mu.Lock()
	for id, at := range m.gone[userID] {
		recs = append(recs, record{gonePrefix + id, Item{ID: id, UpdatedAt: at, Gone: true}})
	}
	m.mu.Unlock()
	// The order of LSI1: updatedAt, then SK.
	sort.Slice(recs, func(i, j int) bool {
		if recs[i].it.UpdatedAt != recs[j].it.UpdatedAt {
			return recs[i].it.UpdatedAt < recs[j].it.UpdatedAt
		}
		return recs[i].sk < recs[j].sk
	})
	out := []Item{}
	lastSK := ""
	for _, rec := range recs {
		u := rec.it.UpdatedAt
		if !r.has(u) {
			continue
		}
		if after != nil && (u < after.UpdatedAt || u == after.UpdatedAt && rec.sk <= after.SK) {
			continue
		}
		if len(out) == limit {
			return out, &SincePos{UpdatedAt: out[len(out)-1].UpdatedAt, SK: lastSK}, nil
		}
		out = append(out, rec.it)
		lastSK = rec.sk
	}
	return out, nil, nil
}

func (m *Memory) GetItem(_ context.Context, userID, itemID string) (Item, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	it, ok := m.items[userID][itemID]
	if !ok {
		return Item{}, ErrNotFound
	}
	return it, nil
}

func (m *Memory) CreateItem(_ context.Context, userID string, it Item) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fenced(userID, time.Now()) {
		return ErrClosed
	}
	if m.items[userID] == nil {
		m.items[userID] = map[string]Item{}
	}
	if _, ok := m.items[userID][it.ID]; ok {
		return ErrExists
	}
	m.items[userID][it.ID] = it
	return nil
}

func (m *Memory) CreateItems(ctx context.Context, userID string, items []Item) (saved []Item, existing []string, err error) {
	for _, it := range items {
		switch err := m.CreateItem(ctx, userID, it); {
		case errors.Is(err, ErrExists):
			existing = append(existing, it.ID)
		case err != nil:
			return saved, existing, err
		default:
			saved = append(saved, it)
		}
	}
	return saved, existing, nil
}

func (m *Memory) UpdateItem(_ context.Context, userID string, it Item) (Item, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.items[userID][it.ID]
	if !ok {
		return Item{}, ErrNotFound
	}
	if cur.Version != it.Version-1 {
		return cur, ErrConflict
	}
	m.items[userID][it.ID] = it
	return it, nil
}

func (m *Memory) DeleteItem(_ context.Context, userID, itemID, at string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.items[userID][itemID]
	if !ok || cur.DeletedAt == "" || m.fenced(userID, time.Now()) {
		return ErrNotFound
	}
	delete(m.items[userID], itemID)
	if m.gone[userID] == nil {
		m.gone[userID] = map[string]string{}
	}
	m.gone[userID][itemID] = at
	return nil
}

func (m *Memory) CreateSession(_ context.Context, userID string, s Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := userID + "/" + s.ID
	if _, ok := m.sessions[k]; ok {
		return ErrExists
	}
	if m.signInsFenced(userID, time.Now()) {
		return ErrClosed
	}
	m.sessions[k] = s
	return nil
}

func (m *Memory) GetSession(_ context.Context, userID, sessionID string) (Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[userID+"/"+sessionID]
	if !ok {
		return Session{}, ErrNotFound
	}
	return s, nil
}

func (m *Memory) ListSessions(_ context.Context, userID string) ([]Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Session{}
	for k, s := range m.sessions {
		if id, ok := strings.CutPrefix(k, userID+"/"); ok {
			s.ID = id
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Memory) TouchSession(_ context.Context, userID, sessionID, at string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := userID + "/" + sessionID
	s, ok := m.sessions[k]
	if !ok {
		return ErrNotFound
	}
	s.LastActiveAt = at
	m.sessions[k] = s
	return nil
}

func (m *Memory) DeleteSession(_ context.Context, userID, sessionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, userID+"/"+sessionID)
	return nil
}
