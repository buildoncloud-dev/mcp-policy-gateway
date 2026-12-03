// Command gateway runs the MCP policy gateway.
//
// Two front-ends share one policy pipeline:
//
//	mcp-gateway serve   HTTP ingress: POST /mcp, plus /healthz and /metrics
//	mcp-gateway stdio   newline-delimited JSON-RPC on stdin/stdout, forwarded to
//	                    the same HTTP upstream ("stdio-wrapped HTTP" for agents
//	                    that only speak stdio)
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/example/mcp-policy-gateway/internal/approval"
	"github.com/example/mcp-policy-gateway/internal/gateway"
	"github.com/example/mcp-policy-gateway/internal/identity"
	"github.com/example/mcp-policy-gateway/internal/jsonrpc"
	"github.com/example/mcp-policy-gateway/internal/policy"
	"github.com/example/mcp-policy-gateway/internal/ratelimit"
	"github.com/example/mcp-policy-gateway/internal/telemetry"
	"github.com/example/mcp-policy-gateway/internal/upstream"
)

const usage = `mcp-policy-gateway - policy enforcement for MCP tool calls

usage:
  mcp-gateway serve [flags]   HTTP ingress: POST /mcp, /metrics, /healthz
  mcp-gateway stdio [flags]   newline-delimited JSON-RPC on stdin/stdout,
                              forwarded to the HTTP upstream

common flags:
  -upstream string        upstream MCP server URL (default http://127.0.0.1:9100/mcp)
  -state-dir string       directory for pending approvals (default ./state/approvals)
  -rate-limit int         tool calls per agent per window, 0 disables (default 10)
  -rate-window duration   rate limit window (default 1m)
  -approval-ttl duration  lifetime of an approval request and token (default 15m)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(os.Args[2:])
	case "stdio":
		err = runStdio(os.Args[2:])
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// app bundles the long-lived pieces so both front-ends build them identically.
type app struct {
	handler  *gateway.Handler
	metrics  *telemetry.Metrics
	store    *approval.Store
	shutdown func(context.Context) error
}

func build(upstreamURL, stateDir string, rateLimit int, rateWindow, approvalTTL time.Duration, logger *slog.Logger) (*app, error) {
	ctx := context.Background()

	shutdown, err := telemetry.SetupOTel(ctx, "mcp-policy-gateway")
	if err != nil {
		return nil, fmt.Errorf("otel setup: %w", err)
	}

	evaluator, err := policy.NewRego(ctx)
	if err != nil {
		return nil, fmt.Errorf("load rego policies: %w", err)
	}

	key := []byte(os.Getenv("APPROVAL_HMAC_KEY"))
	if len(key) == 0 {
		key = []byte(approval.DevKey)
		logger.Warn("APPROVAL_HMAC_KEY is unset; using the built-in development key")
	}

	store, err := approval.NewStore(stateDir, approvalTTL, key)
	if err != nil {
		return nil, fmt.Errorf("approval store: %w", err)
	}

	metrics := telemetry.NewMetrics(func() float64 {
		pending, err := store.CountPending()
		if err != nil {
			return 0
		}
		return float64(pending)
	})

	handler := gateway.New(
		gateway.Config{ApprovalTTL: approvalTTL, RateLimit: rateLimit, RateWindow: rateWindow},
		evaluator,
		store,
		ratelimit.New(rateLimit, rateWindow),
		upstream.New(upstreamURL),
		metrics,
		logger,
	)

	return &app{handler: handler, metrics: metrics, store: store, shutdown: shutdown}, nil
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", ":8080", "HTTP listen address")
	upstreamURL := fs.String("upstream", "http://127.0.0.1:9100/mcp", "upstream MCP server URL")
	stateDir := fs.String("state-dir", "./state/approvals", "directory for pending approvals")
	rateLimit := fs.Int("rate-limit", 10, "tool calls per agent per window, 0 disables")
	rateWindow := fs.Duration("rate-window", time.Minute, "rate limit window")
	approvalTTL := fs.Duration("approval-ttl", 15*time.Minute, "lifetime of an approval request and token")
	if err := fs.Parse(args); err != nil {
		return err
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	instance, err := build(*upstreamURL, *stateDir, *rateLimit, *rateWindow, *approvalTTL, logger)
	if err != nil {
		return err
	}
	defer func() { _ = instance.shutdown(context.Background()) }()

	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok\n")
	})

	mux.Handle("/metrics", instance.metrics.Handler())

	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "only POST /mcp is supported", http.StatusMethodNotAllowed)
			return
		}

		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, jsonrpc.NewError(nil, jsonrpc.CodeParseError, "cannot read body", nil))
			return
		}

		var req jsonrpc.Request
		if err := json.Unmarshal(body, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, jsonrpc.NewError(nil, jsonrpc.CodeParseError, "invalid JSON: "+err.Error(), nil))
			return
		}

		caller := identity.FromHeaders(r.Header)
		meta := gateway.CallMeta{
			AgentID:        caller.ID,
			AgentNamespace: caller.Namespace,
			ApprovalID:     r.Header.Get("X-Approval-Id"),
			ApprovalToken:  r.Header.Get("X-Approval-Token"),
			RequestID:      r.Header.Get("X-Request-Id"),
			Transport:      "http",
		}

		resp := instance.handler.Handle(r.Context(), meta, &req)
		if resp == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})

	server := &http.Server{
		Addr:              *addr,
		Handler:           otelhttp.NewHandler(mux, "mcp-policy-gateway"),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("gateway listening",
			"addr", *addr,
			"upstream", *upstreamURL,
			"state_dir", *stateDir,
			"rate_limit", *rateLimit,
			"rate_window", rateWindow.String(),
			"approval_ttl", approvalTTL.String(),
		)
		errCh <- server.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		logger.Info("gateway shutting down")
		return server.Shutdown(shutdownCtx)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func runStdio(args []string) error {
	fs := flag.NewFlagSet("stdio", flag.ExitOnError)
	upstreamURL := fs.String("upstream", "http://127.0.0.1:9100/mcp", "upstream MCP server URL")
	agentID := fs.String("agent-id", "stdio-agent", "agent identity used for policy decisions")
	agentNamespace := fs.String("agent-namespace", "", "agent namespace label")
	stateDir := fs.String("state-dir", "./state/approvals", "directory for pending approvals")
	rateLimit := fs.Int("rate-limit", 10, "tool calls per agent per window, 0 disables")
	rateWindow := fs.Duration("rate-window", time.Minute, "rate limit window")
	approvalTTL := fs.Duration("approval-ttl", 15*time.Minute, "lifetime of an approval request and token")
	if err := fs.Parse(args); err != nil {
		return err
	}

	// stdout carries JSON-RPC only, so logs must go to stderr.
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	instance, err := build(*upstreamURL, *stateDir, *rateLimit, *rateWindow, *approvalTTL, logger)
	if err != nil {
		return err
	}
	defer func() { _ = instance.shutdown(context.Background()) }()

	meta := gateway.CallMeta{
		AgentID:        *agentID,
		AgentNamespace: *agentNamespace,
		Transport:      "stdio",
	}

	ctx := context.Background()
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 1<<20), 4<<20)
	encoder := json.NewEncoder(os.Stdout)

	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}

		var req jsonrpc.Request
		if err := json.Unmarshal(line, &req); err != nil {
			_ = encoder.Encode(jsonrpc.NewError(nil, jsonrpc.CodeParseError, "invalid JSON", nil))
			continue
		}

		resp := instance.handler.Handle(ctx, meta, &req)
		if resp == nil {
			continue
		}
		if err := encoder.Encode(resp); err != nil {
			return err
		}
	}

	return scanner.Err()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
