package mail

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBrevoSendsWithKeyAndReadsItOnce(t *testing.T) {
	var got map[string]any
	var keys []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keys = append(keys, r.Header.Get("api-key"))
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	reads := 0
	b := &Brevo{URL: srv.URL, From: "no-reply@example.test", FromName: "TLPass",
		Key: func(context.Context) (string, error) { reads++; return "fake-key", nil }}
	for i := 0; i < 2; i++ {
		if err := b.Send(context.Background(), "user@example.test", "Subject", "Body 123456"); err != nil {
			t.Fatal(err)
		}
	}
	if reads != 1 || keys[0] != "fake-key" || keys[1] != "fake-key" {
		t.Fatalf("key reads %d, headers %v", reads, keys)
	}
	to := got["to"].([]any)[0].(map[string]any)["email"]
	if to != "user@example.test" || got["subject"] != "Subject" || got["textContent"] != "Body 123456" {
		t.Fatalf("body %v", got)
	}
}

func TestBrevoReportsFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	b := &Brevo{URL: srv.URL, Key: func(context.Context) (string, error) { return "k", nil }}
	if err := b.Send(context.Background(), "a@example.test", "s", "t"); err == nil {
		t.Fatal("a 401 was not an error")
	}
	b = &Brevo{URL: srv.URL, Key: func(context.Context) (string, error) { return "", errors.New("no key") }}
	if err := b.Send(context.Background(), "a@example.test", "s", "t"); err == nil {
		t.Fatal("a missing key was not an error")
	}
}
