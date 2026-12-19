package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/store"
	"github.com/psi-project-007/tlpass-api/internal/verify"
)

// TLP-010: a login from a device the account has not used before sends one email.

const newDeviceSubject = "New login to your TLPass account"

// deviceID is the random id the portal keeps in the browser: a UUID.
var deviceID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// noticeNewDevice runs after POST /sessions created a new sign-in. The body may name the
// browser's device id ({"deviceId": uuid}); only its SHA-256 is stored, as DEVICE#<hash>. A
// device seen for the first time sends the alert, except at sign-up: before the vault is set
// up, the device is recorded as the account's first one, silently (TPASS-157). A failure here
// never fails the login; it is logged.
func (h *Handler) noticeNewDevice(ctx context.Context, req request, user string, rec store.Session) {
	var body struct {
		DeviceID string `json:"deviceId"`
	}
	if json.Unmarshal([]byte(req.Body), &body) != nil || !deviceID.MatchString(body.DeviceID) {
		return
	}
	sum := sha256.Sum256([]byte(strings.ToLower(body.DeviceID)))
	fresh, err := h.Store.AddDevice(ctx, user, hex.EncodeToString(sum[:]), h.now())
	if errors.Is(err, store.ErrClosed) {
		return // the account is being deleted
	}
	if err != nil {
		slog.ErrorContext(ctx, "device not recorded", "error", err)
		return
	}
	if !fresh {
		return
	}
	if _, err := h.Store.GetProfile(ctx, user); errors.Is(err, store.ErrNotFound) {
		return // sign-up: the first device
	} else if err != nil {
		slog.ErrorContext(ctx, "new device alert: profile not read", "error", err)
	}
	email := claim(req, "email")
	if email == "" {
		return
	}
	if err := h.notifyText(ctx, email, newDeviceSubject, h.newDeviceText(rec)); err != nil {
		slog.ErrorContext(ctx, "new device alert not sent", "error", err)
	}
}

// newDeviceText is the alert: device, browser, approximate location, time (UTC) and the link
// to the Sessions page, where that session can be ended. Never anything from the vault.
func (h *Handler) newDeviceText(rec store.Session) string {
	at, err := time.Parse(time.RFC3339, rec.CreatedAt)
	when := rec.CreatedAt
	if err == nil {
		when = at.UTC().Format("2 January 2006, 15:04 UTC")
	}
	or := func(v, unknown string) string {
		if v == "" {
			return unknown
		}
		return v
	}
	return "Your TLPass account was just accessed from a device it has not used before.\n\n" +
		"Device: " + or(rec.Device, "Unknown device") + "\n" +
		"Browser: " + or(rec.Browser, "Unknown browser") + "\n" +
		"Location (approximate): " + or(rec.Location, "Unknown") + "\n" +
		"Time: " + when + "\n\n" +
		"If this was not you, end that session at once and change your master password:\n" +
		strings.TrimSuffix(h.PortalURL, "/") + "/settings/sessions\n"
}

// notifyText is notify that keeps the whole text in the test inbox (after the subject and a
// blank line), so the e2e tests can read the fields and the link.
func (h *Handler) notifyText(ctx context.Context, email, subject, text string) error {
	if verify.IsTestAddress(email) {
		if !h.TestInbox {
			return nil
		}
		return h.Store.PutTestNote(ctx, email, subject+"\n\n"+text, h.Now())
	}
	return h.notify(ctx, email, subject, text)
}
