package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/cognito"
	"github.com/psi-project-007/tlpass-api/internal/reset"
	"github.com/psi-project-007/tlpass-api/internal/store"
	"github.com/psi-project-007/tlpass-api/internal/verify"
)

// RecoveryAdmin proves the TOTP code during 'forgot master password' (TLP-038): in AWS
// cognito.Recovery, in cmd/local a stand-in for the offline login.
type RecoveryAdmin interface {
	// ProveMFA sets a random temporary password and answers the TOTP challenge of a sign-in
	// with it. A wrong code is false with no error; a user without a TOTP device gives
	// ErrNoMFADevice.
	ProveMFA(ctx context.Context, userID, code string) (bool, error)
}

// ErrNoMFADevice: the account has no TOTP device, so the MFA step cannot be proven.
var ErrNoMFADevice = cognito.ErrNoMFA

const (
	// recoveryCodeTTL is how long the emailed code works; recoveryTokenTTL how long the token
	// from POST /recovery/verify does (TPASS-221 AC2).
	recoveryCodeTTL  = 15 * time.Minute
	recoveryTokenTTL = 15 * time.Minute
	// recoveryResendGap: at most one code a minute per account.
	recoveryResendGap = time.Minute
	// maxRecoveryTries wrong email codes, or wrong MFA codes, end that code or token.
	maxRecoveryTries = 5

	recoveryCodeSubject = "Your TLPass recovery code"
	recoveryDoneSubject = "Your TLPass account was recovered"
)

// recoveryStart is POST /recovery/start {email} (TLP-038, TPASS-221 AC1). It always answers
// 202, so it never shows whether an account exists. Only a set-up account gets a code, at
// most one a minute; a new code replaces the old attempt and any token it gave.
func (h *Handler) recoveryStart(ctx context.Context, req request) response {
	var body struct {
		Email string `json:"email"`
	}
	if !decode(req, &body) || !strings.Contains(body.Email, "@") || len(body.Email) > 254 {
		return errorResponse(http.StatusBadRequest, "invalid_request")
	}
	accepted := response{StatusCode: http.StatusAccepted, Headers: headers}
	if err := h.sendRecoveryCode(ctx, strings.TrimSpace(body.Email)); err != nil {
		// A failure must not tell the caller anything the 202 would not.
		slog.ErrorContext(ctx, "recovery code not sent", "error", err)
	}
	return accepted
}

func (h *Handler) sendRecoveryCode(ctx context.Context, email string) error {
	emailHash := EmailHash(email)
	user, err := h.Store.FindUser(ctx, emailHash)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	p, err := h.Store.GetProfile(ctx, user)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	prev, err := h.Store.GetRecovery(ctx, user)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	now := h.Now().UTC()
	// A set-up vault, or an emptied one whose start-over waits to be finished (TLP-042).
	if p.Slots.Master == "" && !startOverReady(prev, now) {
		return nil
	}
	if sent, err := time.Parse(time.RFC3339, prev.SentAt); err == nil && now.Sub(sent) < recoveryResendGap {
		return nil
	}
	if completionClaimed(prev, now) {
		// A completion already changed the master slot or password and keeps its token to
		// finish; a new code must not replace it (the retry would then fail half done).
		return nil
	}
	if mfaClaimLive(prev, now) {
		// A /recovery/mfa request is proving MFA now and may still give Cognito a temporary
		// password; replacing its record would let a second attempt run beside it.
		return nil
	}
	code, err := verify.NewCode()
	if err != nil {
		return err
	}
	next := store.Recovery{
		EmailHash: emailHash, CodeHash: verify.Hash(code), SentAt: now.Format(time.RFC3339),
		CodeExpiresAt: now.Add(recoveryCodeTTL).Format(time.RFC3339), TTL: store.RecoveryTTL(now),
		StartOverReadyUntil: prev.StartOverReadyUntil, EmptyingUntil: prev.EmptyingUntil,
	}
	if prev.StartOverReadyUntil != "" {
		// Keep the record until the ready start-over runs out.
		if until, err := time.Parse(time.RFC3339, prev.StartOverReadyUntil); err == nil {
			next.TTL = until.Unix()
		}
	}
	if err := h.Store.PutRecovery(ctx, user, prev.Version, next); err != nil {
		return err
	}
	if verify.IsTestAddress(email) {
		if !h.TestInbox {
			return nil
		}
		return h.Store.PutTestCode(ctx, email, code, h.Now())
	}
	if h.Mail == nil {
		return nil
	}
	return h.Mail.Send(ctx, email, recoveryCodeSubject, "Your TLPass recovery code is "+code+
		". It works for 15 minutes. If you did not ask to recover your account, ignore this email: nothing changes without your recovery key and authenticator.")
}

// recoveryVerify is POST /recovery/verify {email, code, verifier} (TPASS-221 AC2, AC3). The
// email code comes first: a wrong one, or an unknown email, is 400 invalid_code (410
// code_expired, 429 code_locked after 5 wrong). Then the recovery key verifier, compared as
// SHA-256 in constant time: a wrong one is 403 wrong_recovery_key and counts towards the
// shared recovery key block (5 in a row: 429 recovery_blocked for an hour, one email). A
// right one uses up the code and returns a random token, valid 15 minutes, stored only as a
// hash. No answer here holds any slot.
func (h *Handler) recoveryVerify(ctx context.Context, req request) response {
	var body struct {
		Email    string `json:"email"`
		Code     string `json:"code"`
		Verifier string `json:"verifier"`
	}
	if !decode(req, &body) || !validEmail(body.Email) || !codeFormat.MatchString(body.Code) || !verifier.MatchString(body.Verifier) {
		return errorResponse(http.StatusBadRequest, "invalid_request")
	}
	email := strings.TrimSpace(body.Email)
	invalid := errorResponse(http.StatusBadRequest, "invalid_code")
	user, r, res := h.checkRecoveryCode(ctx, email, body.Code)
	if res != nil {
		return *res
	}
	now := h.Now().UTC()

	p, err := h.Store.GetProfile(ctx, user)
	if errors.Is(err, store.ErrNotFound) {
		return invalid
	}
	if err != nil {
		return internal(err)
	}
	if p.RecoveryBlocked(now) {
		return errorResponse(http.StatusTooManyRequests, "recovery_blocked")
	}
	sum := sha256.Sum256([]byte(body.Verifier))
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(p.RecoveryVerifierHash)) != 1 {
		blocked, err := h.Store.AddRecoveryFailure(ctx, user, now)
		if err != nil {
			return internal(err)
		}
		if blocked {
			h.tell(ctx, email, recoveryBlockedSubj, "Someone typed a wrong recovery key for your TLPass account 5 times. "+
				"The recovery key cannot be used for the next hour. If this was not you, change your master password.")
			return errorResponse(http.StatusTooManyRequests, "recovery_blocked")
		}
		return errorResponse(http.StatusForbidden, "wrong_recovery_key")
	}
	if err := h.Store.ResetRecoveryFailures(ctx, user); err != nil {
		return internal(err)
	}
	// After the wait of a recovery without the authenticator (TLP-039), the email code and
	// the recovery key are enough: the token counts as MFA-proven and the slot comes now.
	waited := p.PendingReset.ReadyRecovery(now)
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return internal(err)
	}
	token := base64.RawURLEncoding.EncodeToString(secret)
	next := store.Recovery{
		EmailHash: r.EmailHash, SentAt: r.SentAt, TokenHash: verify.Hash(token),
		TokenExpiresAt: now.Add(recoveryTokenTTL).Format(time.RFC3339), TTL: store.RecoveryTTL(now), MFAProven: waited,
	}
	if err := h.Store.PutRecovery(ctx, user, r.Version, next); errors.Is(err, store.ErrConflict) {
		// Another request used or replaced this code first.
		return invalid
	} else if err != nil {
		return internal(err)
	}
	if waited {
		return jsonResponse(http.StatusOK, map[string]any{
			"recoveryToken": user + "." + token, "waited": true,
			"kdf": p.KDF, "slots": map[string]string{"recovery": p.Slots.Recovery},
		})
	}
	return jsonResponse(http.StatusOK, map[string]string{"recoveryToken": user + "." + token})
}

// countWrongCode adds one wrong try to the code r holds and returns the count. Parallel wrong
// tries each count: a versioned write that loses is sent again on the record as it is now, as
// long as that record still holds the same code (a new code or a used one has nothing to count).
func (h *Handler) countWrongCode(ctx context.Context, user string, r store.Recovery) (int, error) {
	code := r.CodeHash
	for try := 0; try < 10; try++ {
		next := r
		next.CodeAttempts++
		err := h.Store.PutRecovery(ctx, user, r.Version, next)
		if err == nil {
			return next.CodeAttempts, nil
		}
		if !errors.Is(err, store.ErrConflict) {
			return 0, err
		}
		if r, err = h.Store.GetRecovery(ctx, user); errors.Is(err, store.ErrNotFound) {
			return 0, nil
		} else if err != nil {
			return 0, err
		}
		if r.CodeHash != code {
			return r.CodeAttempts, nil
		}
	}
	return 0, errors.New("wrong recovery code not counted: too many parallel writes")
}

// recoveryAttempt finds the attempt a recovery token belongs to. Anything but a live token
// that matches the stored hash is 403 invalid_token.
func (h *Handler) recoveryAttempt(ctx context.Context, token string) (string, store.Recovery, *response) {
	invalid := errorResponse(http.StatusForbidden, "invalid_token")
	user, secret, ok := strings.Cut(token, ".")
	if !ok || user == "" || !verifier.MatchString(secret) {
		return "", store.Recovery{}, &invalid
	}
	r, err := h.Store.GetRecovery(ctx, user)
	if errors.Is(err, store.ErrNotFound) {
		return "", store.Recovery{}, &invalid
	}
	if err != nil {
		res := internal(err)
		return "", store.Recovery{}, &res
	}
	exp, err := time.Parse(time.RFC3339, r.TokenExpiresAt)
	if r.TokenHash == "" || err != nil || !h.Now().Before(exp) ||
		subtle.ConstantTimeCompare([]byte(verify.Hash(secret)), []byte(r.TokenHash)) != 1 {
		return "", store.Recovery{}, &invalid
	}
	return user, r, nil
}

// recoveryMFA is POST /recovery/mfa {recoveryToken, code} (TPASS-222). Only after the TOTP code
// is proven does it return the recovery slot and the KDF settings; the token is then marked
// MFA-proven. A wrong code is 400 invalid_mfa_code and reveals nothing; the 5th wrong code
// ends the token (429 mfa_locked). Proving the code sets a random temporary Cognito password,
// so the forgotten master password stops working from here on.
func (h *Handler) recoveryMFA(ctx context.Context, req request) response {
	var body struct {
		RecoveryToken string `json:"recoveryToken"`
		Code          string `json:"code"`
	}
	if !decode(req, &body) || !codeFormat.MatchString(body.Code) || len(body.RecoveryToken) > 200 {
		return errorResponse(http.StatusBadRequest, "invalid_request")
	}
	if h.Recovery == nil {
		return errorResponse(http.StatusNotImplemented, "not_available")
	}
	user, r, res := h.recoveryAttempt(ctx, body.RecoveryToken)
	if res != nil {
		return *res
	}
	if r.StartOver {
		// A start-over token only sets the new master password (TLP-042).
		return errorResponse(http.StatusForbidden, "invalid_token")
	}
	if !r.MFAProven {
		if r.MFAAttempts >= maxRecoveryTries {
			return errorResponse(http.StatusTooManyRequests, "mfa_locked")
		}
		// ProveMFA gives Cognito a temporary password, which a later step cannot undo. So one
		// request at a time claims the attempt first (counted up front, with a short lease): a
		// parallel or delayed one is refused before it touches Cognito, and none can run once
		// MFA is proven and completion may have set the real password.
		now := h.Now().UTC()
		if mfaClaimLive(r, now) {
			return errorResponse(http.StatusConflict, "mfa_in_progress")
		}
		claimed := r
		claimed.MFAAttempts++
		claimed.MFAClaimUntil = now.Add(mfaClaimLease).Format(time.RFC3339)
		if err := h.Store.PutRecovery(ctx, user, r.Version, claimed); errors.Is(err, store.ErrConflict) {
			return errorResponse(http.StatusConflict, "mfa_in_progress")
		} else if err != nil {
			return internal(err)
		}
		claimed.Version = r.Version + 1
		ok, err := h.Recovery.ProveMFA(ctx, user, body.Code)
		next := claimed
		next.MFAClaimUntil = ""
		if ok || err != nil {
			next.MFAAttempts = r.MFAAttempts // only a wrong code counts
		}
		next.MFAProven = ok && err == nil
		if perr := h.Store.PutRecovery(ctx, user, claimed.Version, next); errors.Is(perr, store.ErrConflict) {
			return errorResponse(http.StatusForbidden, "invalid_token")
		} else if perr != nil {
			return internal(perr)
		}
		if errors.Is(err, ErrNoMFADevice) {
			return errorResponse(http.StatusConflict, "no_mfa_device")
		}
		if err != nil {
			return internal(err)
		}
		if !ok {
			if next.MFAAttempts >= maxRecoveryTries {
				return errorResponse(http.StatusTooManyRequests, "mfa_locked")
			}
			return errorResponse(http.StatusBadRequest, "invalid_mfa_code")
		}
	}
	p, err := h.Store.GetProfile(ctx, user)
	if err != nil {
		return internal(err)
	}
	return jsonResponse(http.StatusOK, map[string]any{
		"kdf":   p.KDF,
		"slots": map[string]string{"recovery": p.Slots.Recovery},
	})
}

// recoveryComplete is POST /recovery/complete {recoveryToken, kdf, masterSlot, authHash}
// (TPASS-223): needs an MFA-proven token. The new master slot and KDF are stored first and
// recoveryConfirmedAt removed (the vault then asks for a new recovery key, TLP-040); then
// Cognito gets the new Auth Hash. A failure up to here leaves the token, so the same request
// can be sent again. Then the token is used up, every session ends and the email says what
// happened, with a 'This wasn't me' link to the security page. 204; the portal then signs in
// as usual.
func (h *Handler) recoveryComplete(ctx context.Context, req request) response {
	var body struct {
		RecoveryToken string    `json:"recoveryToken"`
		KDF           store.KDF `json:"kdf"`
		MasterSlot    string    `json:"masterSlot"`
		AuthHash      string    `json:"authHash"`
	}
	if !decode(req, &body) || len(body.RecoveryToken) > 200 || !authHash.MatchString(body.AuthHash) {
		return errorResponse(http.StatusBadRequest, "invalid_request")
	}
	if h.Recovery == nil || h.Passwords == nil || h.MFA == nil {
		return errorResponse(http.StatusNotImplemented, "not_available")
	}
	user, r, res := h.recoveryAttempt(ctx, body.RecoveryToken)
	if res != nil {
		return *res
	}
	if r.StartOver {
		return h.completeStartOver(ctx, body.RecoveryToken, user, r, body.AuthHash)
	}
	if !validKDF(body.KDF) || !envelope.MatchString(body.MasterSlot) {
		return errorResponse(http.StatusBadRequest, "invalid_request")
	}
	if !r.MFAProven {
		return errorResponse(http.StatusForbidden, "mfa_required")
	}
	kdf, _ := json.Marshal(body.KDF)
	r, res = h.claimCompletion(ctx, body.RecoveryToken, r, verify.Hash(string(kdf)+"|"+body.MasterSlot+"|"+body.AuthHash))
	if res != nil {
		return *res
	}
	// Every step from here can run again: a failure answers 500, gives the lease back and keeps
	// the claimed token, so the same request finishes the job, sessions and email included.
	// A master password change that is still running (its pending slot is under changeStale
	// old) could write or roll back Cognito after this; the claim keeps the token, so the same
	// request is sent again once that change has finished or gone stale.
	fail := func(res response) response {
		h.releaseCompletion(ctx, user, r)
		return res
	}
	err := h.Store.SetRecoveredMaster(ctx, user, r.EmailHash, store.RecoveredMaster{
		KDF: body.KDF, MasterSlot: body.MasterSlot, StaleBefore: h.Now().UTC().Add(-changeStale).Format(time.RFC3339Nano)})
	if errors.Is(err, store.ErrExists) {
		return fail(errorResponse(http.StatusConflict, "change_in_progress"))
	}
	if err != nil {
		return fail(internal(err))
	}
	if err := h.Passwords.SetPassword(ctx, user, body.AuthHash); err != nil {
		return fail(internal(err))
	}
	// A recovery reset without the authenticator is finished now (TLP-039). A ready one lets
	// /recovery/verify skip MFA, so its removal is a required step: a failure answers 500 and
	// the same request runs again.
	if res := h.endRecoveryReset(ctx, user); res != nil {
		return fail(*res)
	}
	if err := h.finishRecovery(ctx, user); err != nil {
		return fail(internal(err))
	}
	// This request holds the lease, so the record is still at the version it wrote.
	if err := h.Store.DeleteRecovery(ctx, user, r.Version); err != nil {
		return fail(internal(err))
	}
	return response{StatusCode: http.StatusNoContent, Headers: headers}
}

// completionLease bounds one /recovery/complete request's lease, like mfaClaimLease: longer
// than the API Lambda's 10 second limit, so a lease outlives the request that holds it.
const completionLease = mfaClaimLease

// releaseCompletion gives the lease back after a failed completion, so a retry need not wait
// for it to run out. The claim (CompletingHash) stays.
func (h *Handler) releaseCompletion(ctx context.Context, user string, r store.Recovery) {
	next := r
	next.CompletingUntil = ""
	if err := h.Store.PutRecovery(ctx, user, r.Version, next); err != nil {
		slog.ErrorContext(ctx, "recovery completion lease not given back", "error", err)
	}
}

// completionHold keeps a claimed recovery's token for retries of its completion.
const completionHold = time.Hour

// claimCompletion binds the token to the first completion payload (its hash) and takes the
// completion lease, in one versioned write, before anything changes. Only that payload may
// go on later (a retry); a different one gets 409 recovery_in_progress, so the master slot
// and the Cognito password always come from the same new password. While another request
// holds the lease, a copy of the same payload gets 409 recovery_in_progress too: one writer
// at a time, so none can use the token up while another still writes.
func (h *Handler) claimCompletion(ctx context.Context, token string, r store.Recovery, payload string) (store.Recovery, *response) {
	user, _, _ := strings.Cut(token, ".")
	for try := 0; try < 3; try++ {
		now := h.Now().UTC()
		next := r
		if r.CompletingHash != "" {
			if subtle.ConstantTimeCompare([]byte(r.CompletingHash), []byte(payload)) != 1 || leaseLive(r.CompletingUntil, now) {
				res := errorResponse(http.StatusConflict, "recovery_in_progress")
				return r, &res
			}
		} else {
			next.CompletingHash = payload
			next.TokenExpiresAt = now.Add(completionHold).Format(time.RFC3339)
			next.TTL = max(r.TTL, store.RecoveryTTL(now.Add(completionHold)))
		}
		next.CompletingUntil = now.Add(completionLease).Format(time.RFC3339)
		// The token stays valid at least as long as the lease, so everything that waits for a
		// claimed completion (a master password change, a new code) waits for this writer too.
		if exp, err := time.Parse(time.RFC3339, next.TokenExpiresAt); err != nil || exp.Before(now.Add(completionLease)) {
			next.TokenExpiresAt = next.CompletingUntil
		}
		err := h.Store.PutRecovery(ctx, user, r.Version, next)
		if err == nil {
			next.Version = r.Version + 1
			return next, nil
		}
		if !errors.Is(err, store.ErrConflict) {
			res := internal(err)
			return r, &res
		}
		// Someone else wrote first: read the record again, through the same token checks.
		var res *response
		if _, r, res = h.recoveryAttempt(ctx, token); res != nil {
			return r, res
		}
	}
	res := errorResponse(http.StatusConflict, "recovery_in_progress")
	return r, &res
}

// finishRecovery ends every session (old sign-ins must not outlive a recovery a thief may have
// done) and sends the alert. Sessions are tried 3 times; a failure is returned.
func (h *Handler) finishRecovery(ctx context.Context, user string) error {
	var err error
	for try := 0; try < 3; try++ {
		if err = h.deleteOtherSessions(ctx, user, ""); err == nil {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("sessions not ended after a recovery: %w", err)
	}
	email, err := h.MFA.Email(ctx, user)
	if err != nil || email == "" {
		slog.ErrorContext(ctx, "recovery email has no address", "error", err)
		return nil
	}
	link := h.PortalURL + "/settings/sessions"
	text := "Your TLPass account was recovered with its recovery key at " + h.now() + " (UTC), and a new master " +
		"password was set. Every device was logged out. This wasn't me: " + link +
		" (if this was not you, someone has your recovery key and authenticator; contact support at once)."
	if err := h.notifyLink(ctx, email, recoveryDoneSubject, text, link); err != nil {
		if err := h.notifyLink(ctx, email, recoveryDoneSubject, text, link); err != nil {
			slog.ErrorContext(ctx, "recovery email not sent", "error", err)
		}
	}
	return nil
}

// checkRecoveryCode checks the emailed code of a recovery attempt: an unknown email, no code or
// a wrong one is 400 invalid_code, an expired one 410 code_expired, and after 5 wrong ones 429
// code_locked. A wrong code is counted, parallel ones too (countWrongCode).
func (h *Handler) checkRecoveryCode(ctx context.Context, email, code string) (string, store.Recovery, *response) {
	fail := func(r response) (string, store.Recovery, *response) { return "", store.Recovery{}, &r }
	invalid := errorResponse(http.StatusBadRequest, "invalid_code")
	user, err := h.Store.FindUser(ctx, EmailHash(email))
	if errors.Is(err, store.ErrNotFound) {
		return fail(invalid)
	}
	if err != nil {
		return fail(internal(err))
	}
	r, err := h.Store.GetRecovery(ctx, user)
	if errors.Is(err, store.ErrNotFound) || (err == nil && r.CodeHash == "") {
		return fail(invalid)
	}
	if err != nil {
		return fail(internal(err))
	}
	now := h.Now().UTC()
	if r.CodeAttempts >= maxRecoveryTries {
		return fail(errorResponse(http.StatusTooManyRequests, "code_locked"))
	}
	if exp, err := time.Parse(time.RFC3339, r.CodeExpiresAt); err != nil || !now.Before(exp) {
		return fail(errorResponse(http.StatusGone, "code_expired"))
	}
	if subtle.ConstantTimeCompare([]byte(verify.Hash(code)), []byte(r.CodeHash)) != 1 {
		attempts, err := h.countWrongCode(ctx, user, r)
		if err != nil {
			return fail(internal(err))
		}
		if attempts >= maxRecoveryTries {
			return fail(errorResponse(http.StatusTooManyRequests, "code_locked"))
		}
		return fail(invalid)
	}

	return user, r, nil
}

// endRecoveryReset removes a recovery reset (TLP-039) once the recovery is complete: a ready
// one is cleared, a waiting one is cancelled with its timer.
func (h *Handler) endRecoveryReset(ctx context.Context, user string) *response {
	p, err := h.Store.GetProfile(ctx, user)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		res := internal(err)
		return &res
	}
	r := p.PendingReset
	if r == nil || r.Type != reset.TypeRecovery {
		return nil
	}
	// A firing reset is removed too: its ready step then finds it gone (the completion has
	// already replaced what that reset was waiting to let in).
	if r.Ready || r.Firing || h.Resets == nil {
		err = h.Store.ClearPendingReset(ctx, user, r.ScheduleName)
	} else {
		err = h.Resets.Cancel(ctx, user, *r)
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		res := internal(fmt.Errorf("recovery reset not ended: %w", err))
		return &res
	}
	return nil
}

// mfaClaimLease bounds one /recovery/mfa request's claim: longer than the API Lambda's 10
// second limit, so a claim outlives the request that holds it.
const mfaClaimLease = 30 * time.Second

// completionClaimed: a /recovery/complete has claimed this record's token (CompletingHash) and
// the token is still valid, so the completion can still be retried.
func completionClaimed(r store.Recovery, now time.Time) bool { return r.CompletionClaimed(now) }

// mfaClaimLive: a /recovery/mfa request holds this record's MFA claim (mfaClaimLease) now.
func mfaClaimLive(r store.Recovery, now time.Time) bool { return leaseLive(r.MFAClaimUntil, now) }

// leaseLive: a lease that runs until this time (RFC 3339) has not run out yet.
func leaseLive(until string, now time.Time) bool {
	t, err := time.Parse(time.RFC3339, until)
	return err == nil && now.Before(t)
}
