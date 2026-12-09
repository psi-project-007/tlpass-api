// Command api is the Lambda behind every TLPass HTTP API route.
package main

import (
	"context"
	"os"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/psi-project-007/tlpass-api/internal/api"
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
	}
	lambda.Start(h.Handle)
}
