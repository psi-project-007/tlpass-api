# tlpass-api

> **Pre-alpha: do not store real passwords.** Nothing here has been audited yet, and the API and its data format can still change.

The TLPass API: Go handlers that run on AWS Lambda behind API Gateway. It handles sign-in and stores and returns vault data.

The API never sees a master password or a key that can decrypt. Clients encrypt everything on the device with [`@psi-project-007/tlpass-crypto`](https://github.com/psi-project-007/tlpass-crypto). The API only checks the Auth Hash and stores encrypted data, bound to the owner and the entry.

## How it fits

| Repository | Role |
| --- | --- |
| tlpass-crypto | The cryptography, published as `@psi-project-007/tlpass-crypto` |
| tlpass-web | The web portal |
| **tlpass-api** (this one) | The API (Go Lambda handlers), which stores only encrypted data |
| tlpass-infra | The AWS infrastructure (CDK in Go) that deploys this API |

## Layout

| Path | What it is |
| --- | --- |
| `cmd/api` | The Lambda behind every HTTP API route; it routes by the API Gateway route key |
| `cmd/triggers` | The Cognito pre-signup, pre-authentication and post-authentication triggers |
| `cmd/local` | A local HTTP server with an in-memory store for portal development (never deployed) |
| `internal/api` | Route handlers and input checks |
| `internal/store` | The DynamoDB store (single table) and an in-memory store with the same contract |

## Develop

```sh
make test      # go vet and the unit tests
make build     # dist/<function>/bootstrap for provided.al2023 on arm64
go run ./cmd/local   # API on http://127.0.0.1:8787 for the portal
```

The store tests also run against a local DynamoDB when `TLPASS_DYNAMO_ENDPOINT` is set (for example `moto_server -p 5555` and `TLPASS_DYNAMO_ENDPOINT=http://localhost:5555`).

`tlpass-infra` checks out `main` of this repository and deploys `dist/` when it deploys dev.

## Licence

[AGPL-3.0](LICENSE).

## Security

Please don't report vulnerabilities in public issues. Follow the [security policy](https://github.com/psi-project-007/.github/blob/main/SECURITY.md).
