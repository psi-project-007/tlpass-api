package cognito

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	cip "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
)

type fakeRecovery struct {
	set       *cip.AdminSetUserPasswordInput
	auth      *cip.AdminInitiateAuthInput
	respond   *cip.AdminRespondToAuthChallengeInput
	challenge types.ChallengeNameType
	answerErr error
}

func (f *fakeRecovery) AdminSetUserPassword(_ context.Context, in *cip.AdminSetUserPasswordInput, _ ...func(*cip.Options)) (*cip.AdminSetUserPasswordOutput, error) {
	f.set = in
	return &cip.AdminSetUserPasswordOutput{}, nil
}

func (f *fakeRecovery) AdminInitiateAuth(_ context.Context, in *cip.AdminInitiateAuthInput, _ ...func(*cip.Options)) (*cip.AdminInitiateAuthOutput, error) {
	f.auth = in
	return &cip.AdminInitiateAuthOutput{ChallengeName: f.challenge, Session: aws.String("cognito-session")}, nil
}

func (f *fakeRecovery) AdminRespondToAuthChallenge(_ context.Context, in *cip.AdminRespondToAuthChallengeInput, _ ...func(*cip.Options)) (*cip.AdminRespondToAuthChallengeOutput, error) {
	f.respond = in
	return &cip.AdminRespondToAuthChallengeOutput{}, f.answerErr
}

// TPASS-222: a random 32-byte temporary password, signed in with at once, and the TOTP code
// answered in that sign-in's challenge. A wrong code is a plain false; no TOTP device is ErrNoMFA.
func TestRecoveryProveMFA(t *testing.T) {
	ctx := context.Background()
	f := &fakeRecovery{challenge: types.ChallengeNameTypeSoftwareTokenMfa}
	r := &Recovery{Client: f, PoolID: "eu-central-1_FAKE", ClientID: "server"}
	ok, err := r.ProveMFA(ctx, "u1", "123456")
	if !ok || err != nil {
		t.Fatalf("right code: %v %v", ok, err)
	}
	temp := aws.ToString(f.set.Password)
	if len(temp) != 43 || !f.set.Permanent || aws.ToString(f.set.Username) != "u1" {
		t.Fatalf("temporary password input %+v", f.set)
	}
	if f.auth.AuthParameters["PASSWORD"] != temp || f.auth.AuthFlow != types.AuthFlowTypeAdminUserPasswordAuth ||
		aws.ToString(f.auth.ClientId) != "server" {
		t.Fatalf("sign-in input %+v", f.auth)
	}
	if f.respond.ChallengeName != types.ChallengeNameTypeSoftwareTokenMfa || aws.ToString(f.respond.Session) != "cognito-session" ||
		f.respond.ChallengeResponses["SOFTWARE_TOKEN_MFA_CODE"] != "123456" || f.respond.ChallengeResponses["USERNAME"] != "u1" {
		t.Fatalf("challenge answer %+v", f.respond)
	}

	if _, _ = r.ProveMFA(ctx, "u1", "123456"); aws.ToString(f.set.Password) == temp {
		t.Fatal("each try needs a new random password")
	}

	for _, e := range []error{&types.CodeMismatchException{}, &types.ExpiredCodeException{}, &types.NotAuthorizedException{}} {
		f.answerErr = e
		if ok, err := r.ProveMFA(ctx, "u1", "000000"); ok || err != nil {
			t.Fatalf("%T: %v %v", e, ok, err)
		}
	}
	f.answerErr = errors.New("throttled")
	if ok, err := r.ProveMFA(ctx, "u1", "000000"); ok || err == nil {
		t.Fatalf("other errors stay errors: %v %v", ok, err)
	}

	f.answerErr, f.challenge = nil, types.ChallengeNameTypeMfaSetup
	if _, err := r.ProveMFA(ctx, "u1", "123456"); !errors.Is(err, ErrNoMFA) {
		t.Fatalf("no TOTP device: %v", err)
	}
}
