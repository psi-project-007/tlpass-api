package api

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-lambda-go/events"
	"github.com/psi-project-007/tlpass-api/internal/store"
)

// TPASS-156, TPASS-157 tests. Fake data only.

const (
	deviceOne = "6f1c2d3e-4a5b-4c6d-8e7f-901234567890"
	deviceTwo = "0a1b2c3d-4e5f-4a6b-9c7d-8e9f0a1b2c3d"
	devEmail  = "device@example.test"
)

func deviceHandler(t *testing.T, vault bool) *Handler {
	t.Helper()
	h := newHandler()
	h.TestInbox, h.PortalURL = true, "https://portal.example.test"
	ctx := context.Background()
	hash := store.EmailHash(devEmail)
	if err := h.Store.CreateSignup(ctx, userA, hash, "2026-12-09T09:00:00Z", store.Verification{CodeHash: "h"}); err != nil {
		t.Fatal(err)
	}
	if vault {
		p := store.Profile{KDF: store.DefaultKDF, Slots: store.Slots{Master: oldSlot, Recovery: oldSlot},
			RecoveryVerifierHash: "r", Settings: store.DefaultSettings, CreatedAt: "2026-12-09T09:00:00Z"}
		if err := h.Store.CreateProfile(ctx, userA, hash, p); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func startSessionAs(t *testing.T, h *Handler, jti, body string) {
	t.Helper()
	claims := map[string]string{"sub": userA, "email": devEmail, "origin_jti": jti}
	headers := map[string]string{"user-agent": chromeMac, "CF-IPCity": "Cairo", "CF-IPCountry": "EG"}
	req := events.APIGatewayV2HTTPRequest{RouteKey: "POST /sessions", Body: body, Headers: headers}
	req.RequestContext.Authorizer = &events.APIGatewayV2HTTPRequestContextAuthorizerDescription{
		JWT: &events.APIGatewayV2HTTPRequestContextAuthorizerJWTDescription{Claims: claims},
	}
	res, err := h.Handle(context.Background(), req)
	if err != nil || res.StatusCode != http.StatusCreated {
		t.Fatalf("POST /sessions: %v %d %s", err, res.StatusCode, res.Body)
	}
}

func deviceNotes(t *testing.T, h *Handler) []string {
	t.Helper()
	n, err := h.Store.GetTestNotes(context.Background(), devEmail, h.Now())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Story AC1-AC4, TPASS-156 AC1-AC3: a new device sends one alert with device, browser,
// approximate location, time and the Sessions link; the same device again sends nothing.
func TestNewDeviceAlert(t *testing.T) {
	h := deviceHandler(t, true)
	startSessionAs(t, h, "jti-1", `{"deviceId":"`+deviceOne+`"}`)
	n := deviceNotes(t, h)
	if len(n) != 1 {
		t.Fatalf("notes %v", n)
	}
	for _, want := range []string{newDeviceSubject, "Device: Mac", "Browser: Chrome", "Location (approximate): Cairo, EG",
		"Time: 9 December 2026, 12:00 UTC", "https://portal.example.test/settings/sessions"} {
		if !strings.Contains(n[0], want) {
			t.Errorf("alert lacks %q:\n%s", want, n[0])
		}
	}
	startSessionAs(t, h, "jti-2", `{"deviceId":"`+strings.ToUpper(deviceOne)+`"}`)
	if len(deviceNotes(t, h)) != 1 {
		t.Error("a known device sent another alert")
	}
	startSessionAs(t, h, "jti-3", `{"deviceId":"`+deviceTwo+`"}`)
	if len(deviceNotes(t, h)) != 2 {
		t.Error("a second new device sent no alert")
	}
}

// TPASS-157 AC2: the sign-in at sign-up (no vault yet) records the first device silently.
func TestFirstDeviceAtSignUpIsSilent(t *testing.T) {
	h := deviceHandler(t, false)
	startSessionAs(t, h, "jti-1", `{"deviceId":"`+deviceOne+`"}`)
	if n := deviceNotes(t, h); len(n) != 0 {
		t.Fatalf("alert at sign-up: %v", n)
	}
	p := store.Profile{KDF: store.DefaultKDF, Slots: store.Slots{Master: oldSlot, Recovery: oldSlot},
		RecoveryVerifierHash: "r", Settings: store.DefaultSettings, CreatedAt: "2026-12-09T09:00:00Z"}
	if err := h.Store.CreateProfile(context.Background(), userA, store.EmailHash(devEmail), p); err != nil {
		t.Fatal(err)
	}
	startSessionAs(t, h, "jti-2", `{"deviceId":"`+deviceOne+`"}`)
	if n := deviceNotes(t, h); len(n) != 0 {
		t.Fatalf("alert for the sign-up device: %v", n)
	}
}

// No device id, or one that is not a UUID, records nothing and sends nothing; the login works.
func TestNoDeviceIDNoAlert(t *testing.T) {
	h := deviceHandler(t, true)
	startSessionAs(t, h, "jti-1", "")
	startSessionAs(t, h, "jti-2", `{"deviceId":"not-a-uuid"}`)
	if n := deviceNotes(t, h); len(n) != 0 {
		t.Fatalf("notes %v", n)
	}
}
