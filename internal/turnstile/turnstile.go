// Package turnstile checks Cloudflare Turnstile tokens, the human check shown on the login
// screen during and after a sign-in lock (TLP-005). The secret key is read once from SSM
// Parameter Store, never from the environment or code.
package turnstile

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Endpoint is Cloudflare's token check.
const Endpoint = "https://challenges.cloudflare.com/turnstile/v0/siteverify"

// Verifier checks tokens against Cloudflare with the secret key from Secret.
type Verifier struct {
	Secret func(ctx context.Context) (string, error)
	Client *http.Client
	URL    string // Endpoint when empty; tests point it at a fake server

	mu     sync.Mutex
	secret string
}

func (v *Verifier) key(ctx context.Context) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.secret != "" {
		return v.secret, nil
	}
	s, err := v.Secret(ctx)
	if err != nil {
		return "", fmt.Errorf("turnstile secret: %w", err)
	}
	v.secret = s
	return s, nil
}

// Verify reports whether Cloudflare accepts the token. Each token passes once.
func (v *Verifier) Verify(ctx context.Context, token string) (bool, error) {
	if token == "" {
		return false, nil
	}
	secret, err := v.key(ctx)
	if err != nil {
		return false, err
	}
	endpoint := v.URL
	if endpoint == "" {
		endpoint = Endpoint
	}
	form := url.Values{"secret": {secret}, "response": {token}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := v.Client
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	res, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return false, fmt.Errorf("turnstile: status %d", res.StatusCode)
	}
	var out struct {
		Success bool `json:"success"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return false, err
	}
	return out.Success, nil
}
