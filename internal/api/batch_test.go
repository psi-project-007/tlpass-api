package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/psi-project-007/tlpass-api/internal/store"
)

func batchJSON(ids ...string) string {
	items := make([]map[string]any, len(ids))
	for i, id := range ids {
		items[i] = map[string]any{"id": id, "data": blob, "priority": "low", "lastChangedAt": "2026-12-09T10:00:00Z"}
	}
	b, _ := json.Marshal(map[string]any{"items": items})
	return string(b)
}

func fakeIDs(n int) []string {
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1)
	}
	return ids
}

// TPASS-210: POST /items takes up to 25 entries; sending a batch again keeps what was saved.
func TestCreateItemsBatch(t *testing.T) {
	h := newVerifiedHandler(t)
	ids := fakeIDs(25)

	s, body := call(t, h, "POST /items", batchJSON(ids[:10]...), nil, userClaims)
	if s != http.StatusCreated || len(body["items"].([]any)) != 10 || len(body["existing"].([]any)) != 0 {
		t.Fatalf("first batch: %d %v", s, body)
	}
	first := body["items"].([]any)[0].(map[string]any)
	if first["version"] != 1.0 || first["updatedAt"] != "2026-12-09T12:00:00.000000Z" || first["data"] != blob {
		t.Errorf("saved item: %v", first)
	}

	// A re-run after a stop: the first 10 are reported as existing, the other 15 are saved.
	s, body = call(t, h, "POST /items", batchJSON(ids...), nil, userClaims)
	if s != http.StatusCreated || len(body["items"].([]any)) != 15 || len(body["existing"].([]any)) != 10 {
		t.Fatalf("second batch: %d %v", s, body)
	}
	_, body = call(t, h, "GET /items", "", nil, userClaims)
	if n := len(body["items"].([]any)); n != 25 {
		t.Errorf("stored items: %d", n)
	}
}

func TestCreateItemsBatchRules(t *testing.T) {
	h := newVerifiedHandler(t)
	ids := fakeIDs(26)
	oneBad := `{"items":[` + itemJSON(0) + `,{"id":"` + ids[0] + `","data":"plaintext","priority":"low","lastChangedAt":"2026-12-09T10:00:00Z"}]}`
	bad := map[string]string{
		"empty":        `{"items":[]}`,
		"26 entries":   batchJSON(ids...),
		"repeated id":  batchJSON(ids[0], ids[0]),
		"one invalid":  oneBad,
		"extra field":  `{"items":[],"folder":"x"}`,
		"not an array": `{"items":{}}`,
	}
	for name, b := range bad {
		if s, _ := call(t, h, "POST /items", b, nil, userClaims); s != http.StatusBadRequest {
			t.Errorf("%s: %d", name, s)
		}
	}
	// Nothing from a refused batch is stored.
	_, body := call(t, h, "GET /items", "", nil, userClaims)
	if n := len(body["items"].([]any)); n != 0 {
		t.Errorf("stored after refused batches: %d", n)
	}
	// The single-entry form still works next to the batch form.
	if s, _ := call(t, h, "POST /items", itemJSON(0), nil, userClaims); s != http.StatusCreated {
		t.Errorf("single create: %d", s)
	}
}

func TestCreateItemsBatchNeedsVerifiedEmail(t *testing.T) {
	h := newHandler()
	ctx := context.Background()
	hash := store.EmailHash("demo@example.test")
	if err := h.Store.CreateSignup(ctx, userA, hash, "2026-12-09T09:00:00Z", store.Verification{CodeHash: "h"}); err != nil {
		t.Fatal(err)
	}
	if err := h.Store.CreateProfile(ctx, userA, hash, store.Profile{CreatedAt: "2026-12-09T09:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	// Recovery confirmed, so the vault gate (TLP-040) lets GET /items through.
	if err := h.Store.ConfirmRecovery(ctx, userA, "2026-12-09T09:05:00Z"); err != nil {
		t.Fatal(err)
	}
	s, body := call(t, h, "POST /items", batchJSON(fakeIDs(3)...), nil, userClaims)
	if s != http.StatusForbidden || body["error"] != "email_unverified" {
		t.Fatalf("unverified batch: %d %v", s, body)
	}
	_, body = call(t, h, "GET /items", "", nil, userClaims)
	if n := len(body["items"].([]any)); n != 0 {
		t.Errorf("stored items: %d", n)
	}
}

// partialStore saves the first `keep` entries of the call numbered `failOn`, then fails,
// like a batch write that stops part way.
type partialStore struct {
	*store.Memory
	call, failOn, keep int
}

func (p *partialStore) CreateItems(ctx context.Context, user string, items []store.Item) ([]store.Item, []string, error) {
	p.call++
	if p.call != p.failOn {
		return p.Memory.CreateItems(ctx, user, items)
	}
	saved, existing, err := p.Memory.CreateItems(ctx, user, items[:p.keep])
	if err != nil {
		return saved, existing, err
	}
	return saved, existing, errors.New("throttled")
}

// TPASS-210 AC1/AC3: a batch that fails part way answers 500 batch_incomplete and still lists
// the entries it saved, so the browser counts 13 of 30 (10 + 3), not 10.
func TestCreateItemsBatchReportsWhatWasSavedOnFailure(t *testing.T) {
	h := newVerifiedHandler(t)
	ps := &partialStore{Memory: h.Store.(*store.Memory), failOn: 2, keep: 3}
	h.Store = ps
	ids := fakeIDs(30)

	if s, body := call(t, h, "POST /items", batchJSON(ids[:10]...), nil, userClaims); s != http.StatusCreated || len(body["items"].([]any)) != 10 {
		t.Fatalf("batch one: %d %v", s, body)
	}
	s, body := call(t, h, "POST /items", batchJSON(ids[10:20]...), nil, userClaims)
	if s != http.StatusInternalServerError || body["error"] != "batch_incomplete" || len(body["items"].([]any)) != 3 {
		t.Fatalf("batch two: %d %v", s, body)
	}
	saved := body["items"].([]any)
	if saved[0].(map[string]any)["id"] != ids[10] || saved[2].(map[string]any)["id"] != ids[12] {
		t.Errorf("reported %v", saved)
	}
	_, body = call(t, h, "GET /items", "", nil, userClaims)
	if n := len(body["items"].([]any)); n != 13 {
		t.Errorf("stored items: %d", n)
	}
}
