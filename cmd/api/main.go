// Command api is the Lambda behind every TLPass HTTP API route.
package main

import (
	"context"
	"os"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/psi-project-007/tlpass-api/internal/api"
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
		// The sign-in proxy (DEC-037) forwards to the user pool endpoint of the Lambda's region.
		ClientID:        os.Getenv("USER_POOL_CLIENT_ID"),
		ClientSecret:    os.Getenv("USER_POOL_CLIENT_SECRET"),
		CognitoEndpoint: "https://cognito-idp." + os.Getenv("AWS_REGION") + ".amazonaws.com/",
	}
	lambda.Start(h.Handle)
}
