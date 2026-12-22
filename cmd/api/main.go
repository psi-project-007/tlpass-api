// Command api is the Lambda behind every TLPass HTTP API route.
package main

import (
	"context"
	"os"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/psi-project-007/tlpass-api/internal/api"
	"github.com/psi-project-007/tlpass-api/internal/cognito"
	"github.com/psi-project-007/tlpass-api/internal/mail"
	"github.com/psi-project-007/tlpass-api/internal/store"
)

func main() {
	cfg, err := config.LoadDefaultConfig(context.Background())
	if err != nil {
		panic(err)
	}
	h := &api.Handler{
		Store: &store.Dynamo{DB: dynamodb.NewFromConfig(cfg), Table: os.Getenv("TABLE_NAME")},
		Now:   time.Now,
		// BREVO_KEY_PARAM names the SSM SecureString with the Brevo key (TPASS-125).
		Mail: mail.FromEnv(ssm.NewFromConfig(cfg), os.Getenv("BREVO_KEY_PARAM"), os.Getenv("MAIL_FROM")),
		// Only the dev stack sets TEST_MAILBOX=on (GET /test-inbox for .test addresses).
		TestInbox: os.Getenv("TEST_MAILBOX") == "on",
		// The dev-only fault switch of the master password change test (TPASS-147); it needs
		// the dev test inbox too, so it can never be on in production.
		FaultSwitch: os.Getenv("FAULT_AFTER_COGNITO") == "on" && os.Getenv("TEST_MAILBOX") == "on",
	}
	// USER_POOL_ID turns on the master password change (TLP-007).
	if pool := os.Getenv("USER_POOL_ID"); pool != "" {
		h.Passwords = &cognito.Passwords{Client: cognitoidentityprovider.NewFromConfig(cfg), PoolID: pool}
	}
	lambda.Start(h.Handle)
}
