.PHONY: build test test-mcp-sdk test-release-publisher verify fmt vet clean

build:
	mkdir -p bin
	go build -trimpath -o bin/interceptor ./cmd/interceptor

test:
	go test ./...
	python3 -m unittest discover -s scripts/tests
	$(MAKE) test-release-publisher

# Drives the simulated MCP service with the real mcp Python SDK client (needs uv
# and package-index access). The Go test is skipped when the interpreter is unset.
MCP_SDK_VERSION ?= 2.3.0
MCP_SDK_VENV ?= .cache/mcp-sdk-$(MCP_SDK_VERSION)

test-mcp-sdk:
	uv venv -q --allow-existing --python 3.12 $(MCP_SDK_VENV)
	VIRTUAL_ENV=$(MCP_SDK_VENV) uv pip install -q mcp==$(MCP_SDK_VERSION)
	INTERCEPTOR_MCP_SDK_PYTHON=$(abspath $(MCP_SDK_VENV))/bin/python go test ./internal/services -run TestMCPRealSDKClient -count=1 -v

test-release-publisher:
	cd tools/release-publisher && GOWORK=off GOPROXY=off GOTOOLCHAIN=local go test -race ./...
	cd tools/release-publisher && GOWORK=off GOPROXY=off GOTOOLCHAIN=local go vet ./...
	cd tools/release-publisher && GOWORK=off GOPROXY=off GOTOOLCHAIN=local python3 -m unittest discover -s scripts/tests

fmt:
	gofmt -w $$(find cmd examples internal -name '*.go' -type f)

vet:
	go vet ./...

verify: fmt vet test build

clean:
	rm -rf bin
