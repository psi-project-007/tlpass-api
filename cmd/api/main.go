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
	"github.com/aws/aws-sdk-go-v2/service/scheduler"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/psi-project-007/tlpass-api/internal/api"
	"github.com/psi-project-007/tlpass-api/internal/cognito"
	"github.com/psi-project-007/tlpass-api/internal/mail"
	"github.com/psi-project-007/tlpass-api/internal/reset"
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
		// The dev-only fault switch of the master password change test (TPASS-147); it needs
		// the dev test inbox too, so it can never be on in production.
		FaultSwitch: os.Getenv("FAULT_AFTER_COGNITO") == "on" && os.Getenv("TEST_MAILBOX") == "on",
	}
	// USER_POOL_ID turns on the master password change (TLP-007).
	if pool := os.Getenv("USER_POOL_ID"); pool != "" {
		h.Passwords = &cognito.Passwords{Client: cognitoidentityprovider.NewFromConfig(cfg), PoolID: pool}
		// Account deletion (TLP-011) deletes the Cognito user too.
		h.Users = &cognito.Users{Client: cognitoidentityprovider.NewFromConfig(cfg), PoolID: pool}
	}
	// SERVER_CLIENT_ID (the server-side app client) and RESET_SCHEDULE_GROUP turn on the lost
	// MFA device paths (TLP-008). RESET_WAIT shortens the 72-hour wait on dev only.
	if pool, client := os.Getenv("USER_POOL_ID"), os.Getenv("SERVER_CLIENT_ID"); pool != "" && client != "" && os.Getenv("RESET_SCHEDULE_GROUP") != "" {
		h.MFA = &cognito.MFA{Client: cognitoidentityprovider.NewFromConfig(cfg), PoolID: pool, ClientID: client}
		// Forgot master password (TLP-038) proves the TOTP code with the same server-side client.
		h.Recovery = &cognito.Recovery{Client: cognitoidentityprovider.NewFromConfig(cfg), PoolID: pool, ClientID: client}
		wait, _ := time.ParseDuration(os.Getenv("RESET_WAIT"))
		h.Resets = &reset.Pending{Store: h.Store, Now: time.Now, Wait: wait, Timers: &reset.Scheduler{
			Client:    scheduler.NewFromConfig(cfg),
			Group:     os.Getenv("RESET_SCHEDULE_GROUP"),
			TargetARN: os.Getenv("RESET_TARGET_ARN"),
			RoleARN:   os.Getenv("RESET_ROLE_ARN"),
		}}
	}
	// Links in emails (reset cancel, new device, recovery) point at the portal whatever else
	// is configured.
	h.PortalURL = os.Getenv("PORTAL_URL")
	// Invoke takes API Gateway requests and the reset timers' events.
	lambda.Start(h.Invoke)
}
