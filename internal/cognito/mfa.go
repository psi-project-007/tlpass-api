package cognito

import (
	"context"
	"errors"

	"github.com/aws/aws-sdk-go-v2/aws"
	cip "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
)

// MFAAPI is the part of the Cognito client MFA uses.
type MFAAPI interface {
	AdminInitiateAuth(context.Context, *cip.AdminInitiateAuthInput, ...func(*cip.Options)) (*cip.AdminInitiateAuthOutput, error)
	AdminDeleteSoftwareToken(context.Context, *cip.AdminDeleteSoftwareTokenInput, ...func(*cip.Options)) (*cip.AdminDeleteSoftwareTokenOutput, error)
	AdminGetUser(context.Context, *cip.AdminGetUserInput, ...func(*cip.Options)) (*cip.AdminGetUserOutput, error)
}

// MFA proves a password and removes a user's TOTP device, for a lost MFA device (TLP-008).
// ClientID is the server-side app client, the only one with ADMIN_USER_PASSWORD_AUTH; it has
// no secret and is never given to the portal.
type MFA struct {
	Client   MFAAPI
	PoolID   string
	ClientID string
}

// CheckPassword signs in with ADMIN_USER_PASSWORD_AUTH. Cognito asks for the TOTP code only
// after the password is right, so a SOFTWARE_TOKEN_MFA challenge proves the password; the
// half-done sign-in is dropped. A wrong password, an unknown user or a refused sign-in (the
// pre-authentication trigger's lock) is false with no error.
func (m *MFA) CheckPassword(ctx context.Context, userID, authHash string) (bool, error) {
	out, err := m.Client.AdminInitiateAuth(ctx, &cip.AdminInitiateAuthInput{
		UserPoolId:     aws.String(m.PoolID),
		ClientId:       aws.String(m.ClientID),
		AuthFlow:       types.AuthFlowTypeAdminUserPasswordAuth,
		AuthParameters: map[string]string{"USERNAME": userID, "PASSWORD": authHash},
	})
	var notAuthorized *types.NotAuthorizedException
	var notFound *types.UserNotFoundException
	var refused *types.UserLambdaValidationException
	if errors.As(err, &notAuthorized) || errors.As(err, &notFound) || errors.As(err, &refused) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return out.ChallengeName == types.ChallengeNameTypeSoftwareTokenMfa, nil
}

// DisableMFA deletes the user's TOTP device, so codes from the old device stop working and
// the next sign-in asks to set up a new one (the pool requires MFA). Turning the device's
// preference off is not enough: an MFA-required pool still asks for, and accepts, the codes
// of a registered device (seen on dev, TPASS-148). A device already gone counts as done, so a
// retried completion succeeds.
func (m *MFA) DisableMFA(ctx context.Context, userID string) error {
	_, err := m.Client.AdminDeleteSoftwareToken(ctx, &cip.AdminDeleteSoftwareTokenInput{
		UserPoolId: aws.String(m.PoolID),
		Username:   aws.String(userID),
	})
	var gone *types.SoftwareTokenMFANotFoundException
	if errors.As(err, &gone) {
		return nil
	}
	return err
}

// Email is the user's address in the pool, for the email when a timed reset completes.
func (m *MFA) Email(ctx context.Context, userID string) (string, error) {
	out, err := m.Client.AdminGetUser(ctx, &cip.AdminGetUserInput{UserPoolId: aws.String(m.PoolID), Username: aws.String(userID)})
	if err != nil {
		return "", err
	}
	for _, a := range out.UserAttributes {
		if aws.ToString(a.Name) == "email" {
			return aws.ToString(a.Value), nil
		}
	}
	return "", errors.New("cognito: user has no email")
}
