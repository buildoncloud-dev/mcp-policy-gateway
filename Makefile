SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c

# GNU make on Windows executes recipes through cmd.exe even when SHELL := bash is
# set, so the POSIX recipes below die on the first `mkdir -p`. Fail with an
# actionable message instead of "A subdirectory or file -p already exists".
ifeq ($(shell printf ok),)
$(error no POSIX shell: run make inside WSL2 or Git Bash, not PowerShell/cmd)
endif

GO ?= go
BIN := bin

ifeq ($(OS),Windows_NT)
EXE := .exe
else
EXE :=
endif

GATEWAY := $(BIN)/mcp-gateway$(EXE)
APPROVE := $(BIN)/mcp-gateway-approve$(EXE)
DEMO_SERVER := $(BIN)/mcp-demo-server$(EXE)

.PHONY: all build test opa-test vet fmt demo up down logs clean

all: build

# A fresh checkout has no go.sum. Resolve modules once so `make demo` works on
# its own instead of failing with "missing go.sum entry".
go.sum: go.mod
	$(GO) mod tidy

build: go.sum
	mkdir -p $(BIN)
	$(GO) build -o $(GATEWAY) ./cmd/gateway
	$(GO) build -o $(APPROVE) ./cmd/approve
	$(GO) build -o $(DEMO_SERVER) ./cmd/demo-mcp-server

test: go.sum
	$(GO) test ./...

opa-test:
	opa test policies -v

vet: go.sum
	$(GO) vet ./...

fmt:
	gofmt -l -w cmd internal policies

# Proves the gateway works end to end: safe read, held delete, human approval,
# token replay, protected namespace, prompt-injected escalation, redaction, and
# the per-agent budget. Exits non-zero if any check fails.
demo: build
	bash demo/run.sh

# Local observability stack (Prometheus + Grafana + Jaeger) with the gateway and
# the demo MCP server running as containers.
up:
	docker compose -f deploy/docker-compose.yaml up -d --build

down:
	docker compose -f deploy/docker-compose.yaml down -v

logs:
	docker compose -f deploy/docker-compose.yaml logs -f gateway

clean:
	rm -rf $(BIN) state
