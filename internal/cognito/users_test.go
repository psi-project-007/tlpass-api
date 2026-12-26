package cognito

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	cip "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
)

type fakeUsers struct {
	in  *cip.AdminDeleteUserInput
	err error
}

func (f *fakeUsers) AdminDeleteUser(_ context.Context, in *cip.AdminDeleteUserInput, _ ...func(*cip.Options)) (*cip.AdminDeleteUserOutput, error) {
	f.in = in
	return &cip.AdminDeleteUserOutput{}, f.err
}

// TPASS-158: the token's sub is deleted from the pool; a user already gone is not an error.
func TestDeleteUser(t *testing.T) {
	f := &fakeUsers{}
	u := &Users{Client: f, PoolID: "eu-central-1_FAKE"}
	if err := u.DeleteUser(context.Background(), "11111111-aaaa-4aaa-8aaa-111111111111"); err != nil {
		t.Fatal(err)
	}
	if aws.ToString(f.in.UserPoolId) != "eu-central-1_FAKE" || aws.ToString(f.in.Username) != "11111111-aaaa-4aaa-8aaa-111111111111" {
		t.Fatalf("input %+v", f.in)
	}
	f.err = &types.UserNotFoundException{}
	if err := u.DeleteUser(context.Background(), "x"); err != nil {
		t.Fatalf("already gone: %v", err)
	}
	f.err = &types.InternalErrorException{}
	if err := u.DeleteUser(context.Background(), "x"); err == nil {
		t.Fatal("a Cognito failure must be returned")
	}
}
