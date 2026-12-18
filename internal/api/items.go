package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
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
	p, err := h.Store.GetProfile(ctx, user)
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

// maxBatch caps one CSV import call: POST /items with {"items": [...]} (TLP-031, TPASS-210).
const maxBatch = 25

func (h *Handler) createItem(ctx context.Context, req request, user string) response {
	var probe map[string]json.RawMessage
	if json.Unmarshal([]byte(req.Body), &probe) == nil {
		if _, ok := probe["items"]; ok {
			return h.createItems(ctx, req, user)
		}
	}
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

// createItems saves up to 25 new entries in one call, for CSV import (TPASS-210). The store
// writes them in one create-only transaction, so ids that are already stored are never
// overwritten and are reported under "existing". When the write fails, the answer is
// 500 batch_incomplete and lists whatever was saved (none, as the write is all or nothing).
func (h *Handler) createItems(ctx context.Context, req request, user string) response {
	var body struct {
		Items []itemBody `json:"items"`
	}
	if !decode(req, &body) || len(body.Items) == 0 || len(body.Items) > maxBatch {
		return errorResponse(http.StatusBadRequest, "invalid_batch")
	}
	seen := make(map[string]bool, len(body.Items))
	items := make([]store.Item, len(body.Items))
	now := h.now()
	for i, b := range body.Items {
		if !itemID.MatchString(b.ID) || !b.valid() || seen[b.ID] {
			return errorResponse(http.StatusBadRequest, "invalid_item")
		}
		seen[b.ID] = true
		items[i] = store.Item{
			ID: b.ID, Data: b.Data, Priority: b.Priority, LastChangedAt: b.LastChangedAt,
			Version: 1, UpdatedAt: now,
		}
	}
	if res := h.requireVerified(ctx, user); res != nil {
		return *res
	}
	saved, existing, err := h.Store.CreateItems(ctx, user, items)
	if saved == nil {
		saved = []store.Item{}
	}
	if existing == nil {
		existing = []string{}
	}
	if err != nil {
		slog.Error("batch create failed", "saved", len(saved), "err", err)
		return jsonResponse(http.StatusInternalServerError, map[string]any{"error": "batch_incomplete", "items": saved, "existing": existing})
	}
	return jsonResponse(http.StatusCreated, map[string]any{"items": saved, "existing": existing})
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
