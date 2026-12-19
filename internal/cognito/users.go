package cognito

import (
	"context"
	"errors"

	"github.com/aws/aws-sdk-go-v2/aws"
	cip "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
)

// UsersAPI is the part of the Cognito client Users uses.
type UsersAPI interface {
	AdminDeleteUser(context.Context, *cip.AdminDeleteUserInput, ...func(*cip.Options)) (*cip.AdminDeleteUserOutput, error)
}

// Users deletes the Cognito user of a deleted account (TLP-011).
type Users struct {
	Client UsersAPI
	PoolID string
}

// DeleteUser removes the user; one already gone counts as done, so a retry finishes the job.
func (u *Users) DeleteUser(ctx context.Context, userID string) error {
	_, err := u.Client.AdminDeleteUser(ctx, &cip.AdminDeleteUserInput{UserPoolId: aws.String(u.PoolID), Username: aws.String(userID)})
	var notFound *types.UserNotFoundException
	if errors.As(err, &notFound) {
		return nil
	}
	return err
}
