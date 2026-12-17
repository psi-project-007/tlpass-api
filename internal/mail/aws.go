package mail

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
)

// SSMKey reads the Brevo API key from an SSM SecureString parameter.
func SSMKey(client *ssm.Client, name string) KeySource {
	return func(ctx context.Context) (string, error) {
		out, err := client.GetParameter(ctx, &ssm.GetParameterInput{Name: aws.String(name), WithDecryption: aws.Bool(true)})
		if err != nil {
			return "", err
		}
		return aws.ToString(out.Parameter.Value), nil
	}
}

// FromEnv builds the Brevo sender the Lambdas use: the key's SSM parameter name and the
// sender address come from the environment. Without a parameter name it sends nothing,
// so a stack without Brevo still works for .test addresses.
func FromEnv(client *ssm.Client, param, from string) Sender {
	if param == "" {
		return Discard{}
	}
	return &Brevo{Key: SSMKey(client, param), From: from, FromName: "TLPass"}
}

// Sender sends one plain-text email.
type Sender interface {
	Send(ctx context.Context, to, subject, text string) error
}
