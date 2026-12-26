// Package store keeps profiles and encrypted entries in the TLPass DynamoDB table.
// It never sees plaintext: data, slots and the recovery verifier hash are opaque strings.
package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

var (
	// ErrNotFound means the record does not exist (or is not in the state the call needs).
	ErrNotFound = errors.New("not found")
	// ErrExists means a record that must be new already exists.
	ErrExists = errors.New("already exists")
)

// KDF is the key derivation settings shape shared with tlpass-crypto (DEC-019).
type KDF struct {
	Type        string `json:"type" dynamodbav:"type"`
	Memory      int    `json:"memory" dynamodbav:"memory"`
	Iterations  int    `json:"iterations" dynamodbav:"iterations"`
	Parallelism int    `json:"parallelism" dynamodbav:"parallelism"`
}

// DefaultKDF is the minimum tlpass-crypto accepts; unknown emails get it from /prelogin.
var DefaultKDF = KDF{Type: "argon2id", Memory: 64, Iterations: 3, Parallelism: 4}

// Slots are the Vault Key wrapped under each method.
type Slots struct {
	Master   string `json:"master" dynamodbav:"master"`
	Recovery string `json:"recovery" dynamodbav:"recovery"`
	// MasterPending is the Vault Key wrapped under a new master password while a change is
	// on its way (TLP-007); it replaces Master once Cognito has the new Auth Hash.
	MasterPending string `json:"-" dynamodbav:"masterPending,omitempty"`
}

// Settings are the per-account portal settings (TLP-015, TLP-017).
type Settings struct {
	AutoLockMinutes int  `json:"autoLockMinutes" dynamodbav:"autoLockMinutes"`
	LockOnSleep     bool `json:"lockOnSleep" dynamodbav:"lockOnSleep"`
}

// DefaultSettings apply to a new profile.
var DefaultSettings = Settings{AutoLockMinutes: 5, LockOnSleep: true}

// Profile is the one record per user (SK = PROFILE).
type Profile struct {
	KDF                  KDF      `dynamodbav:"kdf"`
	Slots                Slots    `dynamodbav:"slots"`
	RecoveryVerifierHash string   `dynamodbav:"recoveryVerifier"`
	Settings             Settings `dynamodbav:"settings"`
	EmailVerifiedAt      string   `dynamodbav:"emailVerifiedAt,omitempty"`
	RecoveryConfirmedAt  string   `dynamodbav:"recoveryConfirmedAt,omitempty"`
	// RecoveryReplaced is set by the first new recovery key (TLP-040). From then on every
	// confirmation must name its words (ConfirmRecoveryKey).
	RecoveryReplaced bool    `dynamodbav:"recoveryReplaced,omitempty"`
	CreatedAt        string  `dynamodbav:"createdAt"`
	Lockout          Lockout `dynamodbav:"lockout,omitempty"`
	// MasterPendingSetAt is when the pending master slot was stored; a change that started
	// more than a minute before is treated as stopped half-way (TLP-007).
	MasterPendingSetAt string `dynamodbav:"masterPendingSetAt,omitempty"`
	// MasterPendingAuth is the SHA-256 (hex) of the Auth Hash the pending change gives
	// Cognito, so finishing a stopped change sets that same password (TLP-007).
	MasterPendingAuth string `dynamodbav:"masterPendingAuth,omitempty"`
	// MasterUnfinishedAuth is set by the promote, from MasterPendingAuth, in the same write:
	// the new slot is master, but the other sessions may not have ended and the email may not
	// have gone out. FinishMasterChange removes it once both are done (TLP-007 AC3).
	MasterUnfinishedAuth string `dynamodbav:"masterUnfinishedAuth,omitempty"`
	// ResetState holds the MFA and recovery reset fields (TLP-008), see reset.go.
	ResetState
}

// Lockout holds the server-side attempt counters on the profile, so reloading the page
// cannot reset them (TLP-018).
type Lockout struct {
	// WrongUnlock counts wrong master passwords on the unlock screen in a row.
	WrongUnlock int `dynamodbav:"wrongUnlock"`
	// WrongUnlockIDs are the attempt ids already counted since the last reset, so a report
	// sent again (its answer was lost) is not counted twice. At most MaxWrongUnlocks long.
	WrongUnlockIDs []string `dynamodbav:"wrongUnlockIds,omitempty"`
	// LastReset is the id of the last reset applied (ResetWrongUnlock). A portal names the last
	// reset it knows with each failure, so a failure sent before a newer reset is not counted
	// against the allowance that reset started.
	LastReset string `dynamodbav:"lastReset,omitempty"`
}

// ErrStaleReset: a wrong-unlock report names a reset other than the last one applied, so it
// was not counted (AddWrongUnlock).
var ErrStaleReset = errors.New("stale reset")

// Item is one encrypted entry (SK = ITEM#<id>). Only the dates, priority and version are plain.
type Item struct {
	ID            string `json:"id" dynamodbav:"-"`
	Data          string `json:"data" dynamodbav:"data"`
	Priority      string `json:"priority" dynamodbav:"priority"`
	LastChangedAt string `json:"lastChangedAt" dynamodbav:"lastChangedAt"`
	DeletedAt     string `json:"deletedAt,omitempty" dynamodbav:"deletedAt,omitempty"`
	PurgeAt       string `json:"purgeAt,omitempty" dynamodbav:"purgeAt,omitempty"`
	Version       int    `json:"version" dynamodbav:"version"`
	UpdatedAt     string `json:"updatedAt" dynamodbav:"updatedAt"`
	// Gone marks a permanent delete in a sync answer (GET /items?since=): only id and
	// updatedAt are set. It comes from the GONE#<id> record DeleteItem leaves (TLP-033).
	Gone bool `json:"gone,omitempty" dynamodbav:"-"`
}

// Session is one sign-in (SK = SESSION#<origin_jti>), recorded by POST /sessions (TLP-009).
// The record going away ends the session: every authenticated route checks for it.
type Session struct {
	ID           string `json:"id" dynamodbav:"-"`
	Device       string `json:"device" dynamodbav:"device"`
	Browser      string `json:"browser" dynamodbav:"browser"`
	Location     string `json:"location" dynamodbav:"location"`
	CreatedAt    string `json:"createdAt" dynamodbav:"createdAt"`
	LastActiveAt string `json:"lastActiveAt" dynamodbav:"lastActiveAt"`
	ExpiresAt    string `json:"expiresAt" dynamodbav:"expiresAt"`
	TTL          int64  `json:"-" dynamodbav:"ttl"`
}

// Store is what the API handlers need. The DynamoDB implementation is Dynamo; tests use Memory.
// TimeLayout is the layout of an item's updatedAt: UTC with microseconds and a fixed width,
// so two saves in the same second differ and string order is time order (TPASS-212).
const TimeLayout = "2006-01-02T15:04:05.000000Z"

// SincePos is where a ListItemsSince page stopped: the updatedAt and sort key of its last
// record read.
type SincePos struct {
	UpdatedAt string `json:"u"`
	SK        string `json:"k"`
}

type Store interface {
	MasterStore
	ResetStore
	DeviceStore
	AccountStore
	RecoveryStore
	StartOverStore
	GetPrelogin(ctx context.Context, emailHash string) (KDF, error)
	// GetProfile returns ErrNotFound until the vault is set up, even when the sign-up record exists.
	GetProfile(ctx context.Context, userID string) (Profile, error)
	// CreateSignup writes the unverified profile (GSI1PK = UNVERIFIED) and the prelogin record
	// with the user id, at Cognito sign-up (TLP-001); ErrExists if a profile exists.
	// It also stores the first email code (TLP-002).
	CreateSignup(ctx context.Context, userID, emailHash, createdAt string, v Verification) error
	// CreateProfile sets up the vault on the profile and copies the KDF settings to the
	// prelogin record (TLP-037); ErrExists if the vault is already set up, ErrNotFound when
	// there is no sign-up record or the cleanup has claimed it (TPASS-128). It never sets
	// emailVerifiedAt: only VerifyEmail does (TLP-002). p.EmailVerifiedAt is ignored.
	CreateProfile(ctx context.Context, userID, emailHash string, p Profile) error
	ConfirmRecovery(ctx context.Context, userID, at string) error
	// ConfirmRecoveryKey sets recoveryConfirmedAt only while the stored verifier hash is still
	// verifierHash: a confirmation of words that a later new key replaced is ErrConflict
	// (TLP-040). verifierHash "" is a portal from before TLP-040 confirming the sign-up key: it
	// is accepted only while no new key was ever made (ErrConflict after). ErrNotFound unless
	// the vault is set up.
	ConfirmRecoveryKey(ctx context.Context, userID, verifierHash, at string) error
	// ReplaceRecovery sets a new recovery slot and verifier hash in one write and removes
	// recoveryConfirmedAt (TLP-040); ErrNotFound unless the vault is set up. The same write
	// deletes the RECOVERY record, so a recovery token the old words got stops working
	// (TLP-038); ErrExists, with nothing changed, while a recovery completion has claimed it.
	ReplaceRecovery(ctx context.Context, userID, slot, verifierHash string) error
	// UpdateSettings replaces the settings map on a set-up profile (TLP-015); ErrNotFound otherwise.
	UpdateSettings(ctx context.Context, userID string, s Settings) error

	ListItems(ctx context.Context, userID string) ([]Item, error)
	// ListItemsPage returns up to limit items after the item id `after` ("" for the first page),
	// in id order, and the id to continue after ("" on the last page).
	ListItemsPage(ctx context.Context, userID, after string, limit int) ([]Item, string, error)
	// ListItemsSince returns up to limit items, Trash included, whose updatedAt is strictly
	// after since (TimeLayout), oldest change first, for sync (TLP-033). Whole-second updatedAt
	// values from before TimeLayout compare by time too. after continues a page (nil for the
	// first); next is nil on the last page.
	ListItemsSince(ctx context.Context, userID, since string, after *SincePos, limit int) (items []Item, next *SincePos, err error)
	GetItem(ctx context.Context, userID, itemID string) (Item, error)
	// CreateItem stores a new item at version 1; ErrExists if the id is taken.
	CreateItem(ctx context.Context, userID string, it Item) error
	// CreateItems stores up to 25 new items at version 1 (CSV import, TPASS-210), create-only like
	// CreateItem. Ids already stored are left untouched and returned in existing. On an error, saved lists the items
	// written before it, so the caller can report them.
	CreateItems(ctx context.Context, userID string, items []Item) (saved []Item, existing []string, err error)
	// UpdateItem replaces the item only if its stored version is it.Version-1.
	// On a version mismatch it returns ErrConflict and the stored item.
	UpdateItem(ctx context.Context, userID string, it Item) (Item, error)
	// DeleteItem deletes an item that is in Trash and leaves a GONE#<id> record stamped at, so
	// sync tells other sessions (it expires after GoneTTL); ErrNotFound if not in Trash.
	DeleteItem(ctx context.Context, userID, itemID, at string) error

	// AddWrongUnlock adds one to lockout.wrongUnlock on a set-up profile for a new attempt id
	// and returns the new count (TLP-018). An id already counted since the last reset changes
	// nothing and returns the current count. ErrNotFound if the vault is not set up. With since
	// (the last reset the portal knows, "" for none), ErrStaleReset and nothing counted when
	// that is not lockout.lastReset: the failure came before a reset the server has applied.
	AddWrongUnlock(ctx context.Context, userID, attempt string, since *string) (int, error)
	// ResetWrongUnlock sets lockout.wrongUnlock to 0 for a right master password, named by its
	// reset id. A reset id already applied changes nothing, so a reset sent again because its
	// answer was lost cannot clear failures counted after it. The id is kept until
	// at + UnlockResetTTL. A profile without a count gets one at 0 with the reset as its
	// lastReset.
	ResetWrongUnlock(ctx context.Context, userID, reset string, at time.Time) error
	// EndWrongUnlocks resets the count and deletes the session together, all or nothing:
	// the 5th wrong unlock (TLP-018). ErrNotFound, with nothing changed, when the session is
	// already gone (another request ended it) or there is no profile. With gen (the reset
	// generation the 5th failure was counted in, "" for none) the count is reset only while
	// lockout.lastReset is still gen; otherwise the session is deleted alone, so failures
	// counted after a newer right password stay.
	EndWrongUnlocks(ctx context.Context, userID, sessionID string, gen *string) error
	// ClearWrongUnlocksFrom sets the count to 0 only while it is still at least seen, the
	// count a request saw when its session turned out to be ended already. A count that was
	// reset since and has grown again from other sessions' failures stays, and so does one in
	// a reset generation other than gen (when given).
	ClearWrongUnlocksFrom(ctx context.Context, userID string, seen int, gen *string) error

	// CreateSession stores a new session; ErrExists if that session id is already recorded.
	CreateSession(ctx context.Context, userID string, s Session) error
	// GetSession reads one session record; ErrNotFound once it has been deleted.
	GetSession(ctx context.Context, userID, sessionID string) (Session, error)
	// TouchSession sets lastActiveAt; ErrNotFound if the session is gone.
	TouchSession(ctx context.Context, userID, sessionID, at string) error
	// ListSessions returns every session record of the user (SK begins_with SESSION#),
	// expired ones included: DynamoDB TTL deletes them late (TLP-009).
	ListSessions(ctx context.Context, userID string) ([]Session, error)
	// DeleteSession deletes a session record, which ends that sign-in on every route (TLP-006).
	// Deleting one that is already gone is not an error.
	DeleteSession(ctx context.Context, userID, sessionID string) error

	VerifyStore
	LoginStore
	SigninStore
}

// ErrConflict means another device saved a newer version first (TLP-028).
var ErrConflict = errors.New("version conflict")

// ErrFiring: the pending reset's timer has fired and its steps are running; it can no longer
// be cancelled.
var ErrFiring = errors.New("reset firing")

// EmailHash is the prelogin key: SHA-256 of the trimmed, lowercased email, hex encoded.
func EmailHash(email string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(email))))
	return hex.EncodeToString(sum[:])
}
