package triggers

import (
	"context"
	"encoding/json"
	"testing"
)

func TestPreSignUpConfirmsAndVerifies(t *testing.T) {
	in := `{"triggerSource":"PreSignUp_SignUp","userName":"u","request":{"userAttributes":{"email":"a@example.test"}},"response":{}}`
	out, err := Handle(context.Background(), json.RawMessage(in))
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
	if !ev.Response.AutoConfirmUser || !ev.Response.AutoVerifyEmail {
		t.Errorf("response %s", out)
	}
}

func TestAdminCreateUserIsRefused(t *testing.T) {
	if _, err := Handle(context.Background(), json.RawMessage(`{"triggerSource":"PreSignUp_AdminCreateUser"}`)); err == nil {
		t.Error("expected an error")
	}
}

func TestAuthenticationTriggersPassThrough(t *testing.T) {
	in := `{"triggerSource":"PreAuthentication_Authentication","response":{}}`
	out, err := Handle(context.Background(), json.RawMessage(in))
	if err != nil || string(out) != in {
		t.Errorf("out %s err %v", out, err)
	}
}
