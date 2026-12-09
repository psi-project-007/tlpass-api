package triggers

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/psi-project-007/tlpass-api/internal/store"
)

func handler() (*Handler, *store.Memory) {
	mem := store.NewMemory()
	return &Handler{Store: mem, Now: func() time.Time { return time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC) }}, mem
}

const signUp = `{"triggerSource":"PreSignUp_SignUp","userName":"0b5c3a52-1d7e-4c55-9a1f-1f6d2a3b4c5d",` +
	`"request":{"userAttributes":{"email":"A@Example.test "}},"response":{}}`

func TestPreSignUpConfirmsWithoutVerifying(t *testing.T) {
	h, _ := handler()
	out, err := h.Handle(context.Background(), json.RawMessage(signUp))
	if err != nil {
		t.Fatal(err)
	}
	var ev struct {
		Response struct {
			AutoConfirmUser bool `json:"autoConfirmUser"`
			AutoVerifyEmail bool `json:"autoVerifyEmail"`
		} `json:"response"`
	}
	if err := json.Unmarshal(out, &ev); err != nil {
		t.Fatal(err)
	}
	if !ev.Response.AutoConfirmUser || ev.Response.AutoVerifyEmail {
		t.Errorf("response %s", out)
	}
}

func TestPreSignUpWritesTheSignupRecord(t *testing.T) {
	h, mem := handler()
	if _, err := h.Handle(context.Background(), json.RawMessage(signUp)); err != nil {
		t.Fatal(err)
	}
	hash, ok := mem.Signup("0b5c3a52-1d7e-4c55-9a1f-1f6d2a3b4c5d")
	if !ok || hash != store.EmailHash("a@example.test") {
		t.Errorf("sign-up record %q %v", hash, ok)
	}
	// A second sign-up for the same user id fails, so Cognito refuses it.
	if _, err := h.Handle(context.Background(), json.RawMessage(signUp)); err == nil {
		t.Error("expected an error for a second sign-up record")
	}
}

func TestAdminCreateUserIsRefused(t *testing.T) {
	h, _ := handler()
	if _, err := h.Handle(context.Background(), json.RawMessage(`{"triggerSource":"PreSignUp_AdminCreateUser"}`)); err == nil {
		t.Error("expected an error")
	}
}

func TestAuthenticationTriggersPassThrough(t *testing.T) {
	h, _ := handler()
	in := `{"triggerSource":"PreAuthentication_Authentication","response":{}}`
	out, err := h.Handle(context.Background(), json.RawMessage(in))
	if err != nil || string(out) != in {
		t.Errorf("out %s err %v", out, err)
	}
}
