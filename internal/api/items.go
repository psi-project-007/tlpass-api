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

// listItems returns one page of the caller's items. nextToken is opaque to the client; it is
// present while more items remain. The last page has cursor, the since for the client's first
// sync poll (TLP-033): the server clock less syncSettle, taken before the first page was read
// and carried in the token. A change saved while later pages are read can be on a page already
// read, so a cursor from the newest item seen could pass it; this one cannot.
func (h *Handler) listItems(ctx context.Context, req request, user string) response {
	if _, ok := req.QueryStringParameters["since"]; ok {
		return h.listItemsSince(ctx, req, user)
	}
	var tok pageToken
	if token := req.QueryStringParameters["nextToken"]; token != "" {
		raw, err := base64.RawURLEncoding.DecodeString(token)
		if err != nil || json.Unmarshal(raw, &tok) != nil || !itemID.MatchString(tok.After) || tok.Watermark == "" {
			return errorResponse(http.StatusBadRequest, "invalid_token")
		}
	} else {
		tok.Watermark = h.Now().Add(-syncSettle).UTC().Format(store.TimeLayout)
	}
	limit := h.PageSize
	if limit <= 0 {
		limit = pageSize
	}
	items, next, err := h.Store.ListItemsPage(ctx, user, tok.After, limit)
	if err != nil {
		return internal(err)
	}
	body := map[string]any{"items": items}
	if next != "" {
		b, _ := json.Marshal(pageToken{After: next, Watermark: tok.Watermark})
		body["nextToken"] = base64.RawURLEncoding.EncodeToString(b)
	} else {
		body["cursor"] = tok.Watermark
	}
	return jsonResponse(http.StatusOK, body)
}

// pageToken is a full-read page token: the last item id read, and the watermark set before
// the first page.
type pageToken struct {
	After     string `json:"after"`
	Watermark string `json:"watermark"`
}

// sincePageSize caps the records one sync page reads: 100 entries of at most 16 KB stay well
// under Lambda's 6 MB response limit.
const sincePageSize = 100

// itemWriteTimeout bounds an entry write, retries included, from the moment it is stamped: a
// write that has not finished by then is abandoned and answered 500, so the browser saves
// again with a new stamp.
const itemWriteTimeout = time.Second

// syncSettle is how far behind the server clock a sync cursor stays. A save stamps updatedAt
// before its write lands, so one stamped a moment before a poll can land after it. Every write
// lands within itemWriteTimeout of its stamp or not at all, so a cursor no later than
// now - syncSettle still finds it on the next poll; the rest of the margin covers DynamoDB
// finishing a request sent just before the deadline and clock differences between Lambdas.
// A poll more than syncSettle after the last save reads nothing (TPASS-212 AC3).
const syncSettle = 5 * time.Second

// writeEntry runs an entry write under itemWriteTimeout.
func writeEntry[T any](ctx context.Context, write func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(ctx, itemWriteTimeout)
	defer cancel()
	return write(ctx)
}

// listItemsSince answers GET /items?since=<cursor> for sync (TLP-033): the entries changed
// strictly after since, Trash included, oldest change first. While more remain the answer has
// nextToken, and the client asks again with the same since; the last page has cursor, the
// since for the next poll. since is a cursor or updatedAt from the server, never the device
// clock. An entry saved within syncSettle of a poll can come again on the next poll; clients
// merge by version.
func (h *Handler) listItemsSince(ctx context.Context, req request, user string) response {
	raw := req.QueryStringParameters["since"]
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return errorResponse(http.StatusBadRequest, "invalid_since")
	}
	since := t.UTC().Format(store.TimeLayout)
	var tok sinceToken
	if token := req.QueryStringParameters["nextToken"]; token != "" {
		b, err := base64.RawURLEncoding.DecodeString(token)
		if err != nil || json.Unmarshal(b, &tok) != nil || tok.UpdatedAt == "" || tok.Watermark == "" {
			return errorResponse(http.StatusBadRequest, "invalid_token")
		}
	} else {
		// Set once, before the first page is read, and carried through the pages: a save that
		// lands while later pages are read can sort before their position, so the final cursor
		// must not pass what was safe when the reading began.
		tok.Watermark = h.Now().Add(-syncSettle).UTC().Format(store.TimeLayout)
	}
	var after *store.SincePos
	if tok.UpdatedAt != "" {
		after = &tok.SincePos
	}
	items, next, err := h.Store.ListItemsSince(ctx, user, since, after, sincePageSize)
	if err != nil {
		return internal(err)
	}
	body := map[string]any{"items": items}
	if next != nil {
		b, _ := json.Marshal(sinceToken{SincePos: *next, Watermark: tok.Watermark})
		body["nextToken"] = base64.RawURLEncoding.EncodeToString(b)
		return jsonResponse(http.StatusOK, body)
	}
	// The newest change seen over all pages: this page is in updatedAt order and starts after
	// the page token.
	// Compared and returned in TimeLayout: a whole-second updatedAt from before it becomes the
	// same time in TimeLayout, which the next poll's ranges treat by time.
	seen := since
	if after != nil {
		seen = asLayout(after.UpdatedAt, seen)
	}
	if n := len(items); n > 0 {
		if u := asLayout(items[n-1].UpdatedAt, seen); u > seen {
			seen = u
		}
	}
	cursor := tok.Watermark
	if seen < cursor {
		cursor = seen
	}
	if cursor < since {
		cursor = since
	}
	body["cursor"] = cursor
	return jsonResponse(http.StatusOK, body)
}

// asLayout is an updatedAt in store.TimeLayout, or fallback if it does not parse.
func asLayout(u, fallback string) string {
	t, err := time.Parse(time.RFC3339Nano, u)
	if err != nil {
		return fallback
	}
	return t.UTC().Format(store.TimeLayout)
}

// sinceToken is a sync page token: where the last page stopped, and the watermark set before
// the first page.
type sinceToken struct {
	store.SincePos
	Watermark string `json:"w"`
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
		Version: 1, UpdatedAt: h.stamp(),
	}
	_, err := writeEntry(ctx, func(ctx context.Context) (struct{}, error) {
		return struct{}{}, h.Store.CreateItem(ctx, user, it)
	})
	if errors.Is(err, store.ErrExists) {
		return errorResponse(http.StatusConflict, "item_exists")
	}
	if errors.Is(err, store.ErrClosed) {
		// The account is being deleted or emptied (TLP-011, TLP-042).
		return errorResponse(http.StatusGone, "account_closed")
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
	// One stamp for the batch, in the sync layout, and one write deadline, like a single save
	// (TLP-033): a cursor never passes a batch still on its way.
	now := h.stamp()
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
	type result struct {
		saved    []store.Item
		existing []string
	}
	res, err := writeEntry(ctx, func(ctx context.Context) (result, error) {
		saved, existing, err := h.Store.CreateItems(ctx, user, items)
		return result{saved, existing}, err
	})
	saved, existing := res.saved, res.existing
	if saved == nil {
		saved = []store.Item{}
	}
	if existing == nil {
		existing = []string{}
	}
	if errors.Is(err, store.ErrClosed) {
		return errorResponse(http.StatusGone, "account_closed")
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
	it.UpdatedAt = h.stamp()
	saved, err := writeEntry(ctx, func(ctx context.Context) (store.Item, error) {
		return h.Store.UpdateItem(ctx, user, it)
	})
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
	err := h.deleteEntry(ctx, user, id)
	if errors.Is(err, store.ErrNotFound) {
		return errorResponse(http.StatusNotFound, "not_in_trash")
	}
	if err != nil {
		return internal(err)
	}
	return response{StatusCode: http.StatusNoContent, Headers: headers}
}

// deleteEntry deletes an entry in Trash for good. The record it leaves for sync is stamped
// now and written under the same deadline as saves, so it cannot land behind a sync cursor.
func (h *Handler) deleteEntry(ctx context.Context, user, id string) error {
	at := h.stamp()
	_, err := writeEntry(ctx, func(ctx context.Context) (struct{}, error) {
		return struct{}{}, h.Store.DeleteItem(ctx, user, id, at)
	})
	return err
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
		if err := h.deleteEntry(ctx, user, it.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return internal(err)
		}
	}
	return response{StatusCode: http.StatusNoContent, Headers: headers}
}
