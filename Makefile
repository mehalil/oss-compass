.PHONY: build test vet fmt check

build:
	go build -o bin/oss-compass ./cmd/oss-compass

test:
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -w ./cmd ./internal

check:
	test -z "$(gofmt -l ./cmd ./internal)"
	go test ./...
	go vet ./...
