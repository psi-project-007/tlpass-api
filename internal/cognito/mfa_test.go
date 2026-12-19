package cognito

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	cip "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
)

type fakeMFA struct {
	auth   *cip.AdminInitiateAuthInput
	pref   *cip.AdminSetUserMFAPreferenceInput
	answer *cip.AdminInitiateAuthOutput
	err    error
}

func (f *fakeMFA) AdminInitiateAuth(_ context.Context, in *cip.AdminInitiateAuthInput, _ ...func(*cip.Options)) (*cip.AdminInitiateAuthOutput, error) {
	f.auth = in
	return f.answer, f.err
}

func (f *fakeMFA) AdminSetUserMFAPreference(_ context.Context, in *cip.AdminSetUserMFAPreferenceInput, _ ...func(*cip.Options)) (*cip.AdminSetUserMFAPreferenceOutput, error) {
	f.pref = in
	return &cip.AdminSetUserMFAPreferenceOutput{}, nil
}

func (f *fakeMFA) AdminGetUser(context.Context, *cip.AdminGetUserInput, ...func(*cip.Options)) (*cip.AdminGetUserOutput, error) {
	return &cip.AdminGetUserOutput{UserAttributes: []types.AttributeType{
		{Name: aws.String("sub"), Value: aws.String("u")}, {Name: aws.String("email"), Value: aws.String("a@example.test")},
	}}, nil
}

// TPASS-148: only a TOTP challenge proves the password; wrong passwords, unknown users and a
// refused sign-in are a plain false. The TOTP device is turned off for the user.
func TestMFA(t *testing.T) {
	ctx := context.Background()
	f := &fakeMFA{answer: &cip.AdminInitiateAuthOutput{ChallengeName: types.ChallengeNameTypeSoftwareTokenMfa}}
	m := &MFA{Client: f, PoolID: "eu-central-1_FAKE", ClientID: "server"}
	if ok, err := m.CheckPassword(ctx, "u1", "hash"); !ok || err != nil {
		t.Fatalf("right password: %v %v", ok, err)
	}
	if f.auth.AuthFlow != types.AuthFlowTypeAdminUserPasswordAuth || aws.ToString(f.auth.ClientId) != "server" ||
		f.auth.AuthParameters["USERNAME"] != "u1" || f.auth.AuthParameters["PASSWORD"] != "hash" {
		t.Fatalf("auth input %+v", f.auth)
	}
	f.answer = &cip.AdminInitiateAuthOutput{ChallengeName: types.ChallengeNameTypeMfaSetup}
	if ok, _ := m.CheckPassword(ctx, "u1", "hash"); ok {
		t.Fatal("MFA_SETUP must not count")
	}
	for _, err := range []error{&types.NotAuthorizedException{}, &types.UserNotFoundException{}, &types.UserLambdaValidationException{}} {
		f.answer, f.err = nil, err
		if ok, got := m.CheckPassword(ctx, "u1", "hash"); ok || got != nil {
			t.Fatalf("%T: %v %v", err, ok, got)
		}
	}
	if err := m.DisableMFA(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	if s := f.pref.SoftwareTokenMfaSettings; s == nil || s.Enabled || s.PreferredMfa || aws.ToString(f.pref.Username) != "u1" {
		t.Fatalf("preference %+v", f.pref)
	}
	if email, err := m.Email(ctx, "u1"); email != "a@example.test" || err != nil {
		t.Fatalf("email %q %v", email, err)
	}
}
