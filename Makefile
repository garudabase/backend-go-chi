.PHONY: run test vet lint build migrate seed-rbac smoke-test

run:
	go run ./cmd/api

test:
	go test -race -v ./...

vet:
	go vet ./...

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/api ./cmd/api
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/cli ./cmd/cli

migrate:
	go run ./cmd/cli migrate

seed-rbac:
	go run ./cmd/cli seed-rbac

smoke-test:
	BASE_URL=$${BASE_URL:-http://127.0.0.1:8001} ./scripts/smoke-test.sh
