BINARY       := connect-jwt-proxy
DYNAMO_IMAGE := amazon/dynamodb-local
DYNAMO_NAME  := connect-jwt-proxy-dynamo-test
DYNAMO_PORT  ?= 8000

# Derive the Docker socket from the active context so this works with Colima
# and other non-Desktop runtimes. An explicit DOCKER_HOST env var takes priority.
DOCKER_HOST ?= $(shell docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null)

# Use a minimal Docker config without a credential store so that pulling public
# images works even when docker-credential-desktop is not in PATH.
_DOCKER_CFG := $(shell d=$$(mktemp -d) && printf '{}' > $$d/config.json && echo $$d)

DOCKER := DOCKER_HOST=$(DOCKER_HOST) DOCKER_CONFIG=$(_DOCKER_CFG) docker

.PHONY: all build vet test test-bolt test-dynamo test-all clean

all: build

build:
	go build -o $(BINARY) ./cmd/proxy

vet:
	go vet ./...

# Unit tests + BoltDB backend (no Docker required).
test: vet
	go test ./...

# BoltDB backend only, verbose.
test-bolt: vet
	go test -v -run TestBolt ./internal/storage/...

# DynamoDB backend — starts DynamoDB Local in Docker, runs TestDynamo, then
# stops the container whether the tests pass or fail.
test-dynamo: vet
	@echo "==> Pulling $(DYNAMO_IMAGE)"
	$(DOCKER) pull -q $(DYNAMO_IMAGE)
	@echo "==> Starting DynamoDB Local on port $(DYNAMO_PORT)"
	@$(DOCKER) rm -f $(DYNAMO_NAME) 2>/dev/null || true
	$(DOCKER) run -d --rm --name $(DYNAMO_NAME) -p $(DYNAMO_PORT):8000 $(DYNAMO_IMAGE)
	@printf "==> Waiting for DynamoDB Local to accept connections"
	@for i in $$(seq 1 40); do \
		curl -s --max-time 1 -o /dev/null http://localhost:$(DYNAMO_PORT) 2>/dev/null \
			&& printf "\n" && break; \
		printf "."; sleep 0.5; \
	done
	@echo "==> Running DynamoDB storage tests"
	AWS_ENDPOINT_URL=http://localhost:$(DYNAMO_PORT) \
	AWS_REGION=us-east-1 \
	AWS_ACCESS_KEY_ID=test \
	AWS_SECRET_ACCESS_KEY=test \
	go test -v -run TestDynamo ./internal/storage/...; \
	EXIT=$$?; \
	echo "==> Stopping DynamoDB Local"; \
	$(DOCKER) stop $(DYNAMO_NAME) 2>/dev/null; \
	exit $$EXIT

# Run everything: unit tests + both storage backends.
test-all: test test-dynamo

clean:
	rm -f $(BINARY) proxy.db
	go clean ./...
