package cognito

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"

	"github.com/aws/aws-sdk-go-v2/aws"
	cip "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
)

// RecoveryAPI is the part of the Cognito client Recovery uses.
type RecoveryAPI interface {
	AdminSetUserPassword(context.Context, *cip.AdminSetUserPasswordInput, ...func(*cip.Options)) (*cip.AdminSetUserPasswordOutput, error)
	AdminInitiateAuth(context.Context, *cip.AdminInitiateAuthInput, ...func(*cip.Options)) (*cip.AdminInitiateAuthOutput, error)
	AdminRespondToAuthChallenge(context.Context, *cip.AdminRespondToAuthChallengeInput, ...func(*cip.Options)) (*cip.AdminRespondToAuthChallengeOutput, error)
}

// ErrNoMFA means the user has no TOTP device to prove, so recovery cannot go on.
var ErrNoMFA = errors.New("cognito: no TOTP device")

// Recovery proves a TOTP code during 'forgot master password' (TLP-038, TPASS-222). Cognito
// checks a TOTP code only inside a sign-in, and the master password is the thing forgotten, so
// the user gets a random temporary password first. ClientID is the server-side app client
// (ADMIN_USER_PASSWORD_AUTH, no secret, never given to the portal).
type Recovery struct {
	Client   RecoveryAPI
	PoolID   string
	ClientID string
}

// ProveMFA sets a random temporary password (32 random bytes, never logged or returned), signs
// in with it and answers the SOFTWARE_TOKEN_MFA challenge with code. A wrong or expired code is
// false with no error. The tokens of that sign-in are dropped: they have no session record, so
// no API route accepts them. Only an earlier recovery step calls this, after the email code
// and the recovery key are proven.
func (r *Recovery) ProveMFA(ctx context.Context, userID, code string) (bool, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return false, err
	}
	// The same form as an Auth Hash (43 base64url characters), so it meets the pool's password
	// policy the same way.
	temp := base64.RawURLEncoding.EncodeToString(secret)
	if _, err := r.Client.AdminSetUserPassword(ctx, &cip.AdminSetUserPasswordInput{
		UserPoolId: aws.String(r.PoolID), Username: aws.String(userID), Password: aws.String(temp), Permanent: true,
	}); err != nil {
		return false, err
	}
	out, err := r.Client.AdminInitiateAuth(ctx, &cip.AdminInitiateAuthInput{
		UserPoolId:     aws.String(r.PoolID),
		ClientId:       aws.String(r.ClientID),
		AuthFlow:       types.AuthFlowTypeAdminUserPasswordAuth,
		AuthParameters: map[string]string{"USERNAME": userID, "PASSWORD": temp},
	})
	if err != nil {
		return false, err
	}
	if out.ChallengeName != types.ChallengeNameTypeSoftwareTokenMfa {
		return false, ErrNoMFA
	}
	_, err = r.Client.AdminRespondToAuthChallenge(ctx, &cip.AdminRespondToAuthChallengeInput{
		UserPoolId:    aws.String(r.PoolID),
		ClientId:      aws.String(r.ClientID),
		ChallengeName: types.ChallengeNameTypeSoftwareTokenMfa,
		Session:       out.Session,
		ChallengeResponses: map[string]string{
			"USERNAME":                userID,
			"SOFTWARE_TOKEN_MFA_CODE": code,
		},
	})
	var mismatch *types.CodeMismatchException
	var expired *types.ExpiredCodeException
	var notAuthorized *types.NotAuthorizedException
	if errors.As(err, &mismatch) || errors.As(err, &expired) || errors.As(err, &notAuthorized) {
		return false, nil
	}
	return err == nil, err
}
