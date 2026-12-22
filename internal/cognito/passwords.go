// Package cognito holds the API's one call to the Cognito user pool: setting a user's password
// during a master password change (TLP-007).
package cognito

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
)

// AdminAPI is the part of the Cognito client Passwords uses.
type AdminAPI interface {
	AdminSetUserPassword(context.Context, *cognitoidentityprovider.AdminSetUserPasswordInput, ...func(*cognitoidentityprovider.Options)) (*cognitoidentityprovider.AdminSetUserPasswordOutput, error)
}

// Passwords sets the password (the Auth Hash) of a user in one pool. The user id is the
// Cognito username (the sub), as in the API's tokens.
type Passwords struct {
	Client AdminAPI
	PoolID string
}

// SetPassword sets a permanent password, so no reset is asked for at the next sign-in.
func (p *Passwords) SetPassword(ctx context.Context, userID, authHash string) error {
	_, err := p.Client.AdminSetUserPassword(ctx, &cognitoidentityprovider.AdminSetUserPasswordInput{
		UserPoolId: aws.String(p.PoolID),
		Username:   aws.String(userID),
		Password:   aws.String(authHash),
		Permanent:  true,
	})
	return err
}
