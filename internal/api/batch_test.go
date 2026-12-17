package api

import (
	"context"
	"encoding/json"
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
	if first["version"] != 1.0 || first["updatedAt"] != "2026-12-09T12:00:00Z" || first["data"] != blob {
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
	s, body := call(t, h, "POST /items", batchJSON(fakeIDs(3)...), nil, userClaims)
	if s != http.StatusForbidden || body["error"] != "email_unverified" {
		t.Fatalf("unverified batch: %d %v", s, body)
	}
	_, body = call(t, h, "GET /items", "", nil, userClaims)
	if n := len(body["items"].([]any)); n != 0 {
		t.Errorf("stored items: %d", n)
	}
}
