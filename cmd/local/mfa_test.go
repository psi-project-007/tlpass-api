package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/api"
)

// RFC 6238 appendix B (SHA-1): at T=59 s the 8-digit code is 94287082, so 6 digits are 287082.
func TestTotpMatches(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // "12345678901234567890"
	at := time.Unix(59, 0)
	if !totpMatches(secret, "287082", at) || !totpMatches(secret, "287082", at.Add(30*time.Second)) {
		t.Fatal("the RFC code (and one step of drift) must match")
	}
	if totpMatches(secret, "287082", at.Add(90*time.Second)) || totpMatches(secret, "287083", at) {
		t.Fatal("a far or wrong code matched")
	}
}

// The offline stand-in for TLP-038 needs a registered authenticator, and replaces the Auth Hash.
func TestLocalProveMFA(t *testing.T) {
	m := &localMFA{hashes: map[string]string{"u": "old"}, emails: map[string]string{}, disabled: map[string]bool{}, secrets: map[string]string{}}
	if _, err := m.ProveMFA(context.Background(), "u", "000000"); !errors.Is(err, api.ErrNoMFADevice) {
		t.Fatalf("no authenticator: %v", err)
	}
	m.secrets["u"] = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if ok, err := m.ProveMFA(context.Background(), "u", "000000"); ok || err != nil || m.hashes["u"] == "old" {
		t.Fatalf("wrong code: %v %v, hash %q", ok, err, m.hashes["u"])
	}
}
