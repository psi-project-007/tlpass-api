package session

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/store"
)

func TestParseUserAgent(t *testing.T) {
	cases := []struct{ ua, device, browser string }{
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "Mac", "Chrome"},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0", "Windows", "Edge"},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0", "Windows", "Firefox"},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", "iPhone", "Safari"},
		{"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36", "Android", "Chrome"},
		{"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 OPR/115.0.0.0", "Linux", "Opera"},
		{"", "Unknown", "Unknown"},
	}
	for _, c := range cases {
		d, b := ParseUserAgent(c.ua)
		if d != c.device || b != c.browser {
			t.Errorf("%q: got %s/%s, want %s/%s", c.ua, d, b, c.device, c.browser)
		}
	}
}

func TestLocation(t *testing.T) {
	cases := []struct {
		h    map[string]string
		want string
	}{
		{map[string]string{"cf-ipcity": "Cairo", "cf-ipcountry": "EG"}, "Cairo, EG"},
		{map[string]string{"CF-IPCountry": "DE"}, "DE"},
		{map[string]string{"cf-ipcountry": "XX"}, ""},
		{nil, ""},
	}
	for _, c := range cases {
		if got := Location(c.h); got != c.want {
			t.Errorf("%v: %q, want %q", c.h, got, c.want)
		}
	}
}

func TestCheck(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	s := store.NewMemory()
	if err := Check(ctx, s, now, "u1", "j1"); !errors.Is(err, ErrEnded) {
		t.Errorf("missing record: %v", err)
	}
	if err := Check(ctx, s, now, "u1", ""); !errors.Is(err, ErrEnded) {
		t.Errorf("empty id: %v", err)
	}
	if err := s.CreateSession(ctx, "u1", New("j1", "", "", now)); err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, s, now.Add(time.Hour), "u1", "j1"); err != nil {
		t.Errorf("live: %v", err)
	}
	if err := Check(ctx, s, now.Add(Lifetime), "u1", "j1"); !errors.Is(err, ErrEnded) {
		t.Errorf("expired: %v", err)
	}
	_ = s.DeleteSession(context.Background(), "u1", "j1")
	if err := Check(ctx, s, now.Add(time.Hour), "u1", "j1"); !errors.Is(err, ErrEnded) {
		t.Errorf("ended: %v", err)
	}
}
