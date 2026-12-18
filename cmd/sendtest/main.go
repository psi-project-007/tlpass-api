// Command sendtest sends one test email through Brevo with the key in SSM, to check that
// real delivery works from an environment (TPASS-125 AC2). Run it with that environment's
// AWS profile, for example:
//
//	AWS_PROFILE=tlpass-dev AWS_REGION=eu-central-1 go run ./cmd/sendtest -to you@example.com -from sender@example.com
//
// It prints only whether the send succeeded: never the key or the message body.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ssm"

	"github.com/psi-project-007/tlpass-api/internal/mail"
)

func main() {
	to := flag.String("to", "", "recipient address (required)")
	from := flag.String("from", "", "sender address, verified in Brevo (required)")
	param := flag.String("param", "/tlpass/dev/brevo/api-key", "SSM SecureString holding the Brevo API key")
	flag.Parse()
	if *to == "" || *from == "" || strings.HasSuffix(strings.ToLower(*to), ".test") {
		fmt.Fprintln(os.Stderr, "usage: sendtest -to <real address> -from <verified sender> [-param <ssm name>]")
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "aws config:", err)
		os.Exit(1)
	}
	sender := &mail.Brevo{Key: mail.SSMKey(ssm.NewFromConfig(cfg), *param), From: *from, FromName: "TLPass"}
	text := "This is a TLPass test email sent at " + time.Now().UTC().Format(time.RFC3339) + ".\n"
	if err := sender.Send(ctx, *to, "TLPass test email", text); err != nil {
		fmt.Fprintln(os.Stderr, "send failed:", err)
		os.Exit(1)
	}
	fmt.Println("sent: check the inbox (and spam folder)")
}
