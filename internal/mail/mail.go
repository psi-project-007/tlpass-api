// Package mail sends email through the Brevo transactional API (DEC-002, TPASS-125).
// The API key is read once from SSM Parameter Store, never from the environment or code.
package mail

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// Endpoint is Brevo's transactional email API.
const Endpoint = "https://api.brevo.com/v3/smtp/email"

// KeySource returns the Brevo API key, for example from an SSM SecureString.
type KeySource func(ctx context.Context) (string, error)

// Brevo sends email through Brevo. From is the verified sender address.
type Brevo struct {
	Key      KeySource
	From     string
	FromName string
	Client   *http.Client
	URL      string // Endpoint when empty; tests point it at a fake server

	mu  sync.Mutex
	key string
}

func (b *Brevo) apiKey(ctx context.Context) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.key != "" {
		return b.key, nil
	}
	k, err := b.Key(ctx)
	if err != nil {
		return "", fmt.Errorf("brevo key: %w", err)
	}
	b.key = k
	return k, nil
}

type address struct {
	Email string `json:"email"`
	Name  string `json:"name,omitempty"`
}

// Send sends one plain-text email. The address and text are never logged.
func (b *Brevo) Send(ctx context.Context, to, subject, text string) error {
	key, err := b.apiKey(ctx)
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{
		"sender":      address{Email: b.From, Name: b.FromName},
		"to":          []address{{Email: to}},
		"subject":     subject,
		"textContent": text,
	})
	if err != nil {
		return err
	}
	url := b.URL
	if url == "" {
		url = Endpoint
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("api-key", key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := b.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	if res.StatusCode >= 300 {
		return fmt.Errorf("brevo answered %d", res.StatusCode)
	}
	return nil
}

// Discard drops every email. Local runs and tests use it.
type Discard struct{}

func (Discard) Send(context.Context, string, string, string) error { return nil }
