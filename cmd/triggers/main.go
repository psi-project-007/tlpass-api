// Command triggers handles the Cognito user pool triggers.
package main

import (
	"github.com/aws/aws-lambda-go/lambda"
	"github.com/psi-project-007/tlpass-api/internal/triggers"
)

func main() {
	lambda.Start(triggers.Handle)
}
