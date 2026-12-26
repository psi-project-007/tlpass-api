// Command triggers handles the Cognito user pool triggers and the daily cleanup of
// unverified accounts.
package main

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	cip "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/psi-project-007/tlpass-api/internal/mail"
	"github.com/psi-project-007/tlpass-api/internal/store"
	"github.com/psi-project-007/tlpass-api/internal/triggers"
	"github.com/psi-project-007/tlpass-api/internal/turnstile"
)

// cognitoUsers deletes users from the pool named by USER_POOL_ID.
type cognitoUsers struct {
	client *cip.Client
	pool   string
}

func (c cognitoUsers) DeleteUser(ctx context.Context, name string) error {
	_, err := c.client.AdminDeleteUser(ctx, &cip.AdminDeleteUserInput{UserPoolId: aws.String(c.pool), Username: aws.String(name)})
	var gone *types.UserNotFoundException
	if errors.As(err, &gone) {
		return nil // deleted earlier; the records still go
	}
	return err
}

func main() {
	cfg, err := config.LoadDefaultConfig(context.Background())
	if err != nil {
		panic(err)
	}
	params := ssm.NewFromConfig(cfg)
	h := &triggers.Handler{
		Store: &store.Dynamo{DB: dynamodb.NewFromConfig(cfg), Table: os.Getenv("TABLE_NAME")},
		Now:   time.Now,
		Mail:  mail.FromEnv(params, os.Getenv("BREVO_KEY_PARAM"), os.Getenv("MAIL_FROM")),
		// Dev only (TPASS-125): without it, codes for .test addresses are dropped.
		TestInbox: os.Getenv("TEST_MAILBOX") == "on",
	}
	// The pool id cannot be set on the function attached to the pool as its trigger (the
	// pool depends on it), so the stack runs the cleanup as a second function from this
	// binary with USER_POOL_ID set. Without it the cleanup refuses to run.
	if pool := os.Getenv("USER_POOL_ID"); pool != "" {
		h.Users = cognitoUsers{client: cip.NewFromConfig(cfg), pool: pool}
	}
	// The Turnstile secret key (TLP-005). Without it every sign-in after a lock is refused.
	if param := os.Getenv("TURNSTILE_SECRET_PARAM"); param != "" {
		h.HumanCheck = &turnstile.Verifier{Secret: mail.SSMKey(params, param)}
	}
	lambda.Start(h.Handle)
}
