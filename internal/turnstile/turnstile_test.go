package turnstile

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Cloudflare's published test secrets: one always passes, one always fails.
const (
	passSecret = "1x0000000000000000000000000000000AA"
	failSecret = "2x0000000000000000000000000000000AA"
)

// fakeCloudflare answers like siteverify for the two test secrets.
func fakeCloudflare(t *testing.T, reads *int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.ParseForm() != nil || r.PostForm.Get("response") == "" {
			t.Errorf("request %s %v", r.Method, r.PostForm)
		}
		*reads++
		w.Header().Set("Content-Type", "application/json")
		if r.PostForm.Get("secret") == passSecret {
			_, _ = w.Write([]byte(`{"success":true,"error-codes":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":false,"error-codes":["invalid-input-response"]}`))
	}))
}

func TestVerify(t *testing.T) {
	calls, secretReads := 0, 0
	srv := fakeCloudflare(t, &calls)
	defer srv.Close()
	secret := func(s string) func(context.Context) (string, error) {
		return func(context.Context) (string, error) { secretReads++; return s, nil }
	}
	ctx := context.Background()

	pass := &Verifier{Secret: secret(passSecret), URL: srv.URL}
	for i := 0; i < 2; i++ {
		if ok, err := pass.Verify(ctx, "XXXX.DUMMY.TOKEN.XXXX"); err != nil || !ok {
			t.Fatalf("pass secret: %v %v", ok, err)
		}
	}
	if secretReads != 1 {
		t.Errorf("secret read %d times, want once", secretReads)
	}
	fail := &Verifier{Secret: secret(failSecret), URL: srv.URL}
	if ok, err := fail.Verify(ctx, "XXXX.DUMMY.TOKEN.XXXX"); err != nil || ok {
		t.Fatalf("fail secret: %v %v", ok, err)
	}
	// No token never reaches Cloudflare.
	before := calls
	if ok, _ := pass.Verify(ctx, ""); ok || calls != before {
		t.Error("empty token")
	}
	broken := &Verifier{Secret: func(context.Context) (string, error) { return "", errors.New("no parameter") }, URL: srv.URL}
	if ok, err := broken.Verify(ctx, "t"); ok || err == nil {
		t.Errorf("missing secret: %v %v", ok, err)
	}
}
