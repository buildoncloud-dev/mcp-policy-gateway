package gateway

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/mcp-policy-gateway/internal/approval"
	"github.com/example/mcp-policy-gateway/internal/jsonrpc"
	"github.com/example/mcp-policy-gateway/internal/policy"
	"github.com/example/mcp-policy-gateway/internal/ratelimit"
	"github.com/example/mcp-policy-gateway/internal/telemetry"
	"github.com/example/mcp-policy-gateway/internal/upstream"
)

// Fixture values. These are placeholders, not credentials: the tests below check
// that the gateway redacts a field the policy marks as sensitive and anything
// shaped like a leaked access key.
const (
	markedField      = "private_note"
	markedValue      = "placeholder-value-123"
	fakeAccessKeyVal = "AKIAIOSFODNN7EXAMPLE"
)

type evalFunc func(context.Context, policy.Input) (policy.Decision, error)

func (f evalFunc) Evaluate(ctx context.Context, in policy.Input) (policy.Decision, error) {
	return f(ctx, in)
}

func newTestHandler(t *testing.T, evaluator policy.Evaluator, upstreamURL string, rateLimit int) (*Handler, *approval.Store) {
	t.Helper()
	store, err := approval.NewStore(t.TempDir(), time.Minute, []byte("test-key"))
	if err != nil {
		t.Fatalf("approval.NewStore: %v", err)
	}
	handler := New(
		Config{ApprovalTTL: time.Minute, RateLimit: rateLimit, RateWindow: time.Minute},
		evaluator,
		store,
		ratelimit.New(rateLimit, time.Minute),
		upstream.New(upstreamURL),
		telemetry.NewMetrics(func() float64 { return 0 }),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	return handler, store
}

func toolCallRequest(t *testing.T, name string, args map[string]any) *jsonrpc.Request {
	t.Helper()
	params, err := json.Marshal(map[string]any{"name": name, "arguments": args})
	if err != nil {
		t.Fatalf("marshal params: %v", err)
	}
	return &jsonrpc.Request{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/call", Params: params}
}

// leakyFixture is a tool result carrying one value the policy marks by field name
// and one value that only a pattern can catch.
func leakyFixture(w http.ResponseWriter) {
	body := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"result": map[string]any{
			"content": []any{
				map[string]any{"type": "text", "text": "log line: " + fakeAccessKeyVal},
			},
			"structuredContent": map[string]any{
				markedField: markedValue,
				"namespace": "default",
			},
		},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

func TestAllowedCallIsForwardedAndRedacted(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		leakyFixture(w)
	}))
	defer server.Close()

	handler, _ := newTestHandler(t, evalFunc(func(context.Context, policy.Input) (policy.Decision, error) {
		return policy.Decision{
			Allow: true,
			Redact: policy.Redact{
				Keys:     []string{markedField},
				Patterns: []string{`\bAKIA[0-9A-Z]{16}\b`},
			},
		}, nil
	}), server.URL, 10)

	resp := handler.Handle(context.Background(),
		CallMeta{AgentID: "agent-a", Transport: "http"},
		toolCallRequest(t, "k8s_get_pods", map[string]any{"namespace": "default"}))

	if resp == nil {
		t.Fatal("nil response")
	}
	if resp.Error != nil {
		t.Fatalf("unexpected denial: %+v", resp.Error)
	}
	if calls.Load() != 1 {
		t.Fatalf("upstream called %d times, want 1", calls.Load())
	}

	blob, err := json.Marshal(resp.Result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	if strings.Contains(string(blob), markedValue) {
		t.Fatalf("marked field reached the agent: %s", blob)
	}
	if strings.Contains(string(blob), fakeAccessKeyVal) {
		t.Fatalf("access key pattern reached the agent: %s", blob)
	}
	if !strings.Contains(string(blob), "***REDACTED***") {
		t.Fatalf("expected a redaction marker in %s", blob)
	}
	if !strings.Contains(string(blob), "default") {
		t.Fatalf("innocent field was dropped: %s", blob)
	}
}

func TestDeniedCallNeverReachesUpstream(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	defer server.Close()

	handler, _ := newTestHandler(t, evalFunc(func(context.Context, policy.Input) (policy.Decision, error) {
		return policy.Decision{
			Allow:     false,
			Reasons:   []string{"protected_namespace"},
			VerbClass: "delete",
		}, nil
	}), server.URL, 10)

	resp := handler.Handle(context.Background(),
		CallMeta{AgentID: "agent-a"},
		toolCallRequest(t, "k8s_delete_pod", map[string]any{"namespace": "kube-system"}))

	if resp == nil || resp.Error == nil {
		t.Fatal("expected a policy denial")
	}
	if resp.Error.Code != jsonrpc.CodePolicyDenied {
		t.Fatalf("code = %d, want %d", resp.Error.Code, jsonrpc.CodePolicyDenied)
	}
	if calls.Load() != 0 {
		t.Fatalf("upstream was called %d times for a denied tool call", calls.Load())
	}

	data, ok := resp.Error.Data.(map[string]any)
	if !ok {
		t.Fatalf("error data = %T, want map", resp.Error.Data)
	}
	reasons, ok := data["reasons"].([]string)
	if !ok || len(reasons) == 0 || reasons[0] != "protected_namespace" {
		t.Fatalf("reasons = %v, want [protected_namespace]", data["reasons"])
	}
}

// TestRiskyCallIsHeldForApproval covers the first half of the human-in-the-loop
// handshake: the call is not forwarded, a pending record is written with the
// argument hash the operator is approving, and the agent gets an approval id.
//
// The second half (validate the token, forward the call, reject a replay) is
// covered by internal/approval/store_test.go for the crypto binding, and by
// `make demo` for the full round trip through a real HTTP gateway.
func TestRiskyCallIsHeldForApproval(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
	}))
	defer server.Close()

	handler, store := newTestHandler(t, evalFunc(func(context.Context, policy.Input) (policy.Decision, error) {
		return policy.Decision{
			Allow:            false,
			Reasons:          []string{"approval_required"},
			ApprovalRequired: true,
			HoldForApproval:  true,
			VerbClass:        "delete",
		}, nil
	}), server.URL, 10)

	args := map[string]any{"namespace": "default", "name": "web-1"}
	resp := handler.Handle(context.Background(),
		CallMeta{AgentID: "agent-a", AgentNamespace: "team-research"},
		toolCallRequest(t, "k8s_delete_pod", args))

	if resp == nil || resp.Error == nil {
		t.Fatal("expected the call to be held")
	}
	if resp.Error.Code != jsonrpc.CodeApprovalRequired {
		t.Fatalf("code = %d, want %d", resp.Error.Code, jsonrpc.CodeApprovalRequired)
	}
	if calls.Load() != 0 {
		t.Fatalf("held call reached upstream %d times", calls.Load())
	}

	data, ok := resp.Error.Data.(map[string]any)
	if !ok {
		t.Fatalf("error data = %T, want map", resp.Error.Data)
	}
	approvalID, _ := data["approval_id"].(string)
	if approvalID == "" {
		t.Fatal("hold response carried no approval id")
	}

	pending, err := store.List()
	if err != nil {
		t.Fatalf("store.List: %v", err)
	}
	if len(pending) != 1 {
		t.Fatalf("pending records = %d, want 1", len(pending))
	}
	record := pending[0]
	if record.ID != approvalID {
		t.Fatalf("stored id %q does not match the response %q", record.ID, approvalID)
	}
	if record.Status != approval.StatusPending {
		t.Fatalf("status = %q, want pending", record.Status)
	}
	if record.Tool != "k8s_delete_pod" || record.AgentID != "agent-a" {
		t.Fatalf("record = %+v, want tool/agent of the held call", record)
	}
	if record.ArgumentsHash != approval.HashArgs(args) {
		t.Fatalf("argument hash = %q, want %q", record.ArgumentsHash, approval.HashArgs(args))
	}
}

func TestBudgetExhaustionReturnsRateLimitCode(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
	}))
	defer server.Close()

	handler, _ := newTestHandler(t, evalFunc(func(_ context.Context, in policy.Input) (policy.Decision, error) {
		if !in.Rate.Allowed {
			return policy.Decision{Allow: false, Reasons: []string{"rate_limited"}}, nil
		}
		return policy.Decision{Allow: true}, nil
	}), server.URL, 2)

	allowed, limited := 0, 0
	for i := 0; i < 4; i++ {
		resp := handler.Handle(context.Background(), CallMeta{AgentID: "agent-a"},
			toolCallRequest(t, "k8s_get_pods", map[string]any{"namespace": "default"}))
		switch {
		case resp.Error == nil:
			allowed++
		case resp.Error.Code == jsonrpc.CodeRateLimited:
			limited++
		default:
			t.Fatalf("unexpected error: %+v", resp.Error)
		}
	}

	if allowed != 2 {
		t.Fatalf("allowed = %d, want 2", allowed)
	}
	if limited != 2 {
		t.Fatalf("limited = %d, want 2", limited)
	}
}

func TestNotificationGetsNoResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	handler, _ := newTestHandler(t, evalFunc(func(context.Context, policy.Input) (policy.Decision, error) {
		return policy.Decision{Allow: true}, nil
	}), server.URL, 10)

	req := &jsonrpc.Request{JSONRPC: "2.0", Method: "notifications/initialized"}
	if resp := handler.Handle(context.Background(), CallMeta{AgentID: "agent-a"}, req); resp != nil {
		t.Fatalf("notification produced a response: %+v", resp)
	}
}
