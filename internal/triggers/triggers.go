// Package triggers handles the Cognito pre-signup, pre-authentication and
// post-authentication triggers. One Lambda serves all three (DEC-025).
package triggers

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/aws/aws-lambda-go/events"
)

// Handle answers every trigger with the event it received, changed only where the trigger needs it.
// Login lockout (TLP-005) will count failures in the authentication triggers; for now they pass through.
func Handle(_ context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var head struct {
		TriggerSource string `json:"triggerSource"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return nil, err
	}

	switch head.TriggerSource {
	case "PreSignUp_SignUp":
		var ev events.CognitoEventUserPoolsPreSignup
		if err := json.Unmarshal(raw, &ev); err != nil {
			return nil, err
		}
		// Cognito sends no email: the user is confirmed here and the email is verified
		// by TLPass itself (TLP-002, deferred for the demo by DEC-024).
		ev.Response.AutoConfirmUser = true
		ev.Response.AutoVerifyEmail = true
		return json.Marshal(ev)
	case "PreSignUp_AdminCreateUser", "PreSignUp_ExternalProvider":
		return nil, fmt.Errorf("sign-up source %s is not allowed", head.TriggerSource)
	default:
		return raw, nil
	}
}
