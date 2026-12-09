FUNCTIONS := api triggers

.PHONY: build test lint clean

# Each Lambda is a bootstrap binary for provided.al2023 on arm64, in dist/<function>/.
build:
	@for fn in $(FUNCTIONS); do \
		GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -tags lambda.norpc -trimpath -ldflags='-s -w' \
			-o dist/$$fn/bootstrap ./cmd/$$fn || exit 1; \
	done

test:
	go vet ./...
	go test ./...

clean:
	rm -rf dist
