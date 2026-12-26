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
	del    *cip.AdminDeleteSoftwareTokenInput
	delErr error
	answer *cip.AdminInitiateAuthOutput
	err    error
}

func (f *fakeMFA) AdminInitiateAuth(_ context.Context, in *cip.AdminInitiateAuthInput, _ ...func(*cip.Options)) (*cip.AdminInitiateAuthOutput, error) {
	f.auth = in
	return f.answer, f.err
}

func (f *fakeMFA) AdminDeleteSoftwareToken(_ context.Context, in *cip.AdminDeleteSoftwareTokenInput, _ ...func(*cip.Options)) (*cip.AdminDeleteSoftwareTokenOutput, error) {
	f.del = in
	return &cip.AdminDeleteSoftwareTokenOutput{}, f.delErr
}

func (f *fakeMFA) AdminGetUser(context.Context, *cip.AdminGetUserInput, ...func(*cip.Options)) (*cip.AdminGetUserOutput, error) {
	return &cip.AdminGetUserOutput{UserAttributes: []types.AttributeType{
		{Name: aws.String("sub"), Value: aws.String("u")}, {Name: aws.String("email"), Value: aws.String("a@example.test")},
	}}, nil
}

// TPASS-148: only a TOTP challenge proves the password; wrong passwords, unknown users and a
// refused sign-in are a plain false. The user's TOTP device is deleted, not just turned off:
// an MFA-required pool keeps asking for a registered device's codes. A device already gone
// (a retried completion) is done; other errors are returned.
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
	if f.del == nil || aws.ToString(f.del.Username) != "u1" || aws.ToString(f.del.UserPoolId) != "eu-central-1_FAKE" {
		t.Fatalf("delete input %+v", f.del)
	}
	f.delErr = &types.SoftwareTokenMFANotFoundException{}
	if err := m.DisableMFA(ctx, "u1"); err != nil {
		t.Fatalf("device already gone: %v", err)
	}
	f.delErr = &types.InternalErrorException{}
	if err := m.DisableMFA(ctx, "u1"); err == nil {
		t.Fatal("a Cognito failure must be returned")
	}
	if email, err := m.Email(ctx, "u1"); email != "a@example.test" || err != nil {
		t.Fatalf("email %q %v", email, err)
	}
}
