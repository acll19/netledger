build-agent:
	go generate ./...
	./build.sh netledger-agent ./cmd/agent/main.go

test:
	go test ./cmd/... -v
	go test ./internal/... -v