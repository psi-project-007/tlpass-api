package api

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/store"
)

// maxData caps one encrypted entry (name, URL, username, password, notes) at 16 KB (TPASS-180).
const maxData = 16 * 1024

// trashDays is how long an entry stays in Trash before DynamoDB TTL purges it (TLP-029).
const trashDays = 30

// The browser makes the item id, because it is part of the entry's additional data.
var itemID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

var priorities = map[string]bool{"high": true, "medium": true, "low": true}

type itemBody struct {
	ID            string `json:"id"`
	Data          string `json:"data"`
	Priority      string `json:"priority"`
	LastChangedAt string `json:"lastChangedAt"`
	Version       int    `json:"version"`
}

func (b itemBody) valid() bool {
	_, err := time.Parse(time.RFC3339, b.LastChangedAt)
	return len(b.Data) <= maxData && envelope.MatchString(b.Data) && priorities[b.Priority] && err == nil
}

// pageSize caps one GET /items page; DynamoDB also stops a page at 1 MB (TPASS-186).
const pageSize = 500

// listItems returns one page of the caller's items. nextToken is opaque to the client
// (base64url of the last item id); it is present while more items remain.
func (h *Handler) listItems(ctx context.Context, req request, user string) response {
	after := ""
	if token := req.QueryStringParameters["nextToken"]; token != "" {
		raw, err := base64.RawURLEncoding.DecodeString(token)
		if err != nil || !itemID.Match(raw) {
			return errorResponse(http.StatusBadRequest, "invalid_token")
		}
		after = string(raw)
	}
	limit := h.PageSize
	if limit <= 0 {
		limit = pageSize
	}
	items, next, err := h.Store.ListItemsPage(ctx, user, after, limit)
	if err != nil {
		return internal(err)
	}
	body := map[string]any{"items": items}
	if next != "" {
		body["nextToken"] = base64.RawURLEncoding.EncodeToString([]byte(next))
	}
	return jsonResponse(http.StatusOK, body)
}

// requireVerified refuses entry writes until the email is verified (TLP-002 guard,
// TPASS-180 AC3): 403 email_unverified while the profile is missing or has no
// emailVerifiedAt. It returns nil when the write may go ahead.
func (h *Handler) requireVerified(ctx context.Context, user string) *response {
	p, err := h.profile(ctx, user)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		res := internal(err)
		return &res
	}
	if err != nil || p.EmailVerifiedAt == "" {
		res := errorResponse(http.StatusForbidden, "email_unverified")
		return &res
	}
	return nil
}

type profileKey struct{}

type profileRead struct {
	p   store.Profile
	err error
}

// profile reads the caller's profile once per request: route checks and the write guard share it.
func (h *Handler) profile(ctx context.Context, user string) (store.Profile, error) {
	if r, ok := ctx.Value(profileKey{}).(profileRead); ok {
		return r.p, r.err
	}
	return h.Store.GetProfile(ctx, user)
}

// requireConfirmedVault guards the vault routes (TPASS-217 AC2): 403 recovery_unconfirmed
// until the recovery key is confirmed, after the first setup and again after a new key is made
// (TLP-040) until its words are checked. A write by an unverified account keeps getting
// email_unverified first (TPASS-180 AC3). It returns the context carrying the profile it read,
// so the write guard does not read it again.
func (h *Handler) requireConfirmedVault(ctx context.Context, user string, write bool) (context.Context, *response) {
	p, err := h.Store.GetProfile(ctx, user)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		res := internal(err)
		return ctx, &res
	}
	ctx = context.WithValue(ctx, profileKey{}, profileRead{p, err})
	if write {
		if res := h.requireVerified(ctx, user); res != nil {
			return ctx, res
		}
	}
	if err != nil || p.RecoveryConfirmedAt == "" {
		res := errorResponse(http.StatusForbidden, "recovery_unconfirmed")
		return ctx, &res
	}
	return ctx, nil
}

func (h *Handler) createItem(ctx context.Context, req request, user string) response {
	var body itemBody
	if !decode(req, &body) || !itemID.MatchString(body.ID) || !body.valid() {
		return errorResponse(http.StatusBadRequest, "invalid_item")
	}
	if res := h.requireVerified(ctx, user); res != nil {
		return *res
	}
	it := store.Item{
		ID: body.ID, Data: body.Data, Priority: body.Priority, LastChangedAt: body.LastChangedAt,
		Version: 1, UpdatedAt: h.now(),
	}
	err := h.Store.CreateItem(ctx, user, it)
	if errors.Is(err, store.ErrExists) {
		return errorResponse(http.StatusConflict, "item_exists")
	}
	if err != nil {
		return internal(err)
	}
	return jsonResponse(http.StatusCreated, it)
}

// save writes it as the next version after `from`, or answers 409 with the stored copy (TLP-028).
func (h *Handler) save(ctx context.Context, user string, it store.Item, from int) response {
	it.Version = from + 1
	it.UpdatedAt = h.now()
	saved, err := h.Store.UpdateItem(ctx, user, it)
	switch {
	case errors.Is(err, store.ErrConflict):
		return jsonResponse(http.StatusConflict, map[string]any{"error": "version_conflict", "item": saved})
	case errors.Is(err, store.ErrNotFound):
		return errorResponse(http.StatusNotFound, "not_found")
	case err != nil:
		return internal(err)
	}
	return jsonResponse(http.StatusOK, saved)
}

func (h *Handler) updateItem(ctx context.Context, req request, user string) response {
	id := req.PathParameters["id"]
	var body itemBody
	if !decode(req, &body) || !itemID.MatchString(id) || (body.ID != "" && body.ID != id) ||
		body.Version < 1 || !body.valid() {
		return errorResponse(http.StatusBadRequest, "invalid_item")
	}
	if res := h.requireVerified(ctx, user); res != nil {
		return *res
	}
	cur, err := h.Store.GetItem(ctx, user, id)
	if errors.Is(err, store.ErrNotFound) {
		return errorResponse(http.StatusNotFound, "not_found")
	}
	if err != nil {
		return internal(err)
	}
	cur.Data, cur.Priority, cur.LastChangedAt = body.Data, body.Priority, body.LastChangedAt
	return h.save(ctx, user, cur, body.Version)
}

// moveTrash moves an item into or out of Trash. It works on the stored version,
// because only plain fields change and the encrypted data is untouched.
func (h *Handler) moveTrash(ctx context.Context, req request, user string, toTrash bool) response {
	id := req.PathParameters["id"]
	if !itemID.MatchString(id) {
		return errorResponse(http.StatusBadRequest, "invalid_item")
	}
	if res := h.requireVerified(ctx, user); res != nil {
		return *res
	}
	cur, err := h.Store.GetItem(ctx, user, id)
	if errors.Is(err, store.ErrNotFound) {
		return errorResponse(http.StatusNotFound, "not_found")
	}
	if err != nil {
		return internal(err)
	}
	if toTrash {
		now := h.Now().UTC()
		cur.DeletedAt = now.Format(time.RFC3339)
		cur.PurgeAt = now.AddDate(0, 0, trashDays).Format(time.RFC3339)
	} else {
		cur.DeletedAt, cur.PurgeAt = "", ""
	}
	return h.save(ctx, user, cur, cur.Version)
}

func (h *Handler) trashItem(ctx context.Context, req request, user string) response {
	return h.moveTrash(ctx, req, user, true)
}

func (h *Handler) restoreItem(ctx context.Context, req request, user string) response {
	return h.moveTrash(ctx, req, user, false)
}

func (h *Handler) deleteItem(ctx context.Context, req request, user string) response {
	id := req.PathParameters["id"]
	if !itemID.MatchString(id) {
		return errorResponse(http.StatusBadRequest, "invalid_item")
	}
	if res := h.requireVerified(ctx, user); res != nil {
		return *res
	}
	err := h.Store.DeleteItem(ctx, user, id)
	if errors.Is(err, store.ErrNotFound) {
		return errorResponse(http.StatusNotFound, "not_in_trash")
	}
	if err != nil {
		return internal(err)
	}
	return response{StatusCode: http.StatusNoContent, Headers: headers}
}

func (h *Handler) emptyTrash(ctx context.Context, _ request, user string) response {
	if res := h.requireVerified(ctx, user); res != nil {
		return *res
	}
	items, err := h.Store.ListItems(ctx, user)
	if err != nil {
		return internal(err)
	}
	for _, it := range items {
		if it.DeletedAt == "" {
			continue
		}
		if err := h.Store.DeleteItem(ctx, user, it.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return internal(err)
		}
	}
	return response{StatusCode: http.StatusNoContent, Headers: headers}
}
