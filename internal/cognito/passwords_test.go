package cognito

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
)

type fakeAdmin struct {
	in *cognitoidentityprovider.AdminSetUserPasswordInput
}

func (f *fakeAdmin) AdminSetUserPassword(_ context.Context, in *cognitoidentityprovider.AdminSetUserPasswordInput, _ ...func(*cognitoidentityprovider.Options)) (*cognitoidentityprovider.AdminSetUserPasswordOutput, error) {
	f.in = in
	return &cognitoidentityprovider.AdminSetUserPasswordOutput{}, nil
}

// TPASS-145: the new Auth Hash is set as a permanent password on the pool, for the token's sub.
func TestSetPassword(t *testing.T) {
	f := &fakeAdmin{}
	p := &Passwords{Client: f, PoolID: "eu-central-1_FAKE"}
	if err := p.SetPassword(context.Background(), "11111111-aaaa-4aaa-8aaa-111111111111", "NNNN"); err != nil {
		t.Fatal(err)
	}
	if aws.ToString(f.in.UserPoolId) != "eu-central-1_FAKE" || aws.ToString(f.in.Username) != "11111111-aaaa-4aaa-8aaa-111111111111" ||
		aws.ToString(f.in.Password) != "NNNN" || !f.in.Permanent {
		t.Fatalf("input %+v", f.in)
	}
}
