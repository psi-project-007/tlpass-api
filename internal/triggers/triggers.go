// Package triggers handles the Cognito pre-signup, pre-authentication and
// post-authentication triggers. One Lambda serves all three (DEC-025).
package triggers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/aws/aws-lambda-go/events"
	"github.com/psi-project-007/tlpass-api/internal/store"
)

// Handler answers the triggers. Store receives the sign-up records.
type Handler struct {
	Store store.Store
	Now   func() time.Time
}

// Handle answers every trigger with the event it received, changed only where the trigger needs it.
// Login lockout (TLP-005) will count failures in the authentication triggers; for now they pass through.
// Nothing here logs the email address (TPASS-122).
func (h *Handler) Handle(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var head struct {
		TriggerSource string `json:"triggerSource"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return nil, err
	}

	switch head.TriggerSource {
	case "PreSignUp_SignUp":
		return h.preSignUp(ctx, raw)
	case "PreSignUp_AdminCreateUser", "PreSignUp_ExternalProvider":
		return nil, fmt.Errorf("sign-up source %s is not allowed", head.TriggerSource)
	default:
		return raw, nil
	}
}

// preSignUp confirms the user so Cognito sends no email, and writes the unverified profile
// and the prelogin record (TLP-001). The email stays unverified until TLP-002 verifies it.
func (h *Handler) preSignUp(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var ev events.CognitoEventUserPoolsPreSignup
	if err := json.Unmarshal(raw, &ev); err != nil {
		return nil, err
	}
	email := ev.Request.UserAttributes["email"]
	if email == "" || ev.UserName == "" {
		return nil, errors.New("sign-up without an email or user name")
	}
	now := h.Now().UTC().Format(time.RFC3339)
	if err := h.Store.CreateSignup(ctx, ev.UserName, store.EmailHash(email), now); err != nil {
		return nil, fmt.Errorf("sign-up record: %w", err)
	}
	ev.Response.AutoConfirmUser = true
	ev.Response.AutoVerifyEmail = false
	return json.Marshal(ev)
}
