// Package gateway implements the policy pipeline that every MCP tool call goes
// through, independent of the transport that delivered it.
//
// Order of enforcement:
//  1. per-agent budget (the numbers come from the limiter, the verdict from Rego)
//  2. approval token validation (HMAC, bound to agent + tool + argument hash)
//  3. Rego decision: allow / deny / hold for approval
//  4. forward to the upstream MCP server
//  5. redact secrets from the tool result using the rules in the policy
//  6. record metrics, a span, and one audit log line
package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/example/mcp-policy-gateway/internal/approval"
	"github.com/example/mcp-policy-gateway/internal/jsonrpc"
	"github.com/example/mcp-policy-gateway/internal/policy"
	"github.com/example/mcp-policy-gateway/internal/ratelimit"
	"github.com/example/mcp-policy-gateway/internal/redact"
	"github.com/example/mcp-policy-gateway/internal/telemetry"
	"github.com/example/mcp-policy-gateway/internal/upstream"
)

const (
	transportHTTP  = "http"
	transportStdio = "stdio"

	decisionAllow           = "allow"
	decisionDeny            = "deny"
	decisionApprovalPending = "approval_required"
	decisionRateLimited     = "rate_limited"
	decisionUpstreamError   = "upstream_error"
)

// CallMeta is what the transport knows about the caller.
type CallMeta struct {
	AgentID        string
	AgentNamespace string
	ApprovalID     string
	ApprovalToken  string
	RequestID      string
	Transport      string
}

// Config is the runtime tuning that is not policy.
type Config struct {
	ApprovalTTL time.Duration
	RateLimit   int
	RateWindow  time.Duration
}

// Handler evaluates policy and proxies MCP calls.
type Handler struct {
	cfg       Config
	policy    policy.Evaluator
	approvals *approval.Store
	limiter   *ratelimit.Limiter
	upstream  *upstream.Client
	metrics   *telemetry.Metrics
	log       *slog.Logger
	tracer    trace.Tracer
}

// New wires a handler.
func New(
	cfg Config,
	evaluator policy.Evaluator,
	approvals *approval.Store,
	limiter *ratelimit.Limiter,
	up *upstream.Client,
	metrics *telemetry.Metrics,
	logger *slog.Logger,
) *Handler {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.ApprovalTTL <= 0 {
		cfg.ApprovalTTL = 15 * time.Minute
	}
	return &Handler{
		cfg:       cfg,
		policy:    evaluator,
		approvals: approvals,
		limiter:   limiter,
		upstream:  up,
		metrics:   metrics,
		log:       logger,
		tracer:    otel.Tracer("mcp-policy-gateway"),
	}
}

// Handle processes one JSON-RPC message. A nil response means the message was a
// notification and the transport must not answer it.
func (h *Handler) Handle(ctx context.Context, meta CallMeta, req *jsonrpc.Request) *jsonrpc.Response {
	if req == nil {
		return jsonrpc.NewError(nil, jsonrpc.CodeInvalidRequest, "empty request", nil)
	}
	if meta.AgentID == "" {
		meta.AgentID = "anonymous"
	}
	if meta.Transport == "" {
		meta.Transport = transportHTTP
	}

	ctx, span := h.tracer.Start(ctx, "mcp.gateway."+req.Method,
		trace.WithAttributes(
			attribute.String("mcp.method", req.Method),
			attribute.String("agent.id", meta.AgentID),
			attribute.String("mcp.transport", meta.Transport),
		))
	defer span.End()

	// Only tool calls are policed in this POC: tools/list and initialize have no
	// side effects. Session-level authz is listed in "what I would do in
	// production".
	if req.Method != "tools/call" {
		resp := h.forward(ctx, req)
		finishSpan(span, resp)
		return resp
	}

	resp := h.toolCall(ctx, span, meta, req)
	finishSpan(span, resp)
	return resp
}

func (h *Handler) toolCall(ctx context.Context, span trace.Span, meta CallMeta, req *jsonrpc.Request) *jsonrpc.Response {
	start := time.Now()

	var params toolCallParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return jsonrpc.NewError(req.ID, jsonrpc.CodeInvalidRequest, "tools/call params must be an object", nil)
	}
	tool := strings.TrimSpace(params.Name)
	if tool == "" {
		return jsonrpc.NewError(req.ID, jsonrpc.CodeInvalidRequest, "tools/call requires params.name", nil)
	}
	if params.Arguments == nil {
		params.Arguments = map[string]any{}
	}
	argumentsHash := approval.HashArgs(params.Arguments)
	span.SetAttributes(
		attribute.String("mcp.tool.name", tool),
		attribute.String("mcp.tool.arguments_hash", argumentsHash),
	)

	// 1. Budget. Denied calls are charged too.
	rateAllowed, remaining, retryAfter := h.limiter.Allow(meta.AgentID)

	// 2. Approval token. The gateway decides validity; the agent only carries it.
	presented := policy.Approval{Present: meta.ApprovalID != "" || meta.ApprovalToken != ""}
	if presented.Present {
		presented.ID = meta.ApprovalID
		record, err := h.approvals.Validate(meta.ApprovalID, meta.ApprovalToken, meta.AgentID, tool, argumentsHash)
		switch {
		case err == nil:
			presented.Valid = true
			presented.Status = record.Status
		case errors.Is(err, approval.ErrDenied):
			presented.Status = approval.StatusDenied
			presented.Reason = err.Error()
		default:
			presented.Reason = err.Error()
		}
		if !presented.Valid {
			h.log.Warn("rejected approval token",
				"tool", tool, "agent", meta.AgentID,
				"approval_id", meta.ApprovalID, "reason", presented.Reason)
		}
	}

	// 3. Policy.
	input := policy.Input{
		Agent:     policy.Agent{ID: meta.AgentID, Namespace: meta.AgentNamespace},
		Tool:      policy.Tool{Name: tool},
		Arguments: params.Arguments,
		Approval:  presented,
		Rate: policy.Rate{
			Allowed:           rateAllowed,
			Remaining:         remaining,
			Limit:             h.limiter.Limit(),
			RetryAfterSeconds: int(retryAfter.Seconds() + 0.5),
		},
		Request: policy.Request{ID: meta.RequestID, Method: req.Method},
	}

	evalStart := time.Now()
	decision, err := h.policy.Evaluate(ctx, input)
	h.metrics.PolicySeconds.Observe(time.Since(evalStart).Seconds())
	if err != nil {
		h.metrics.EvalErrors.Inc()
		h.log.Error("policy evaluation failed", "tool", tool, "agent", meta.AgentID, "err", err)
		return jsonrpc.NewError(req.ID, jsonrpc.CodeInternalError, "policy evaluation failed", nil)
	}
	span.SetAttributes(attribute.String("policy.verb_class", decision.VerbClass))

	if !decision.Allow {
		return h.reject(heldCall{
			meta:              meta,
			req:               req,
			tool:              tool,
			argumentsHash:     argumentsHash,
			decision:          decision,
			presented:         presented,
			retryAfterSeconds: int(retryAfter.Seconds() + 0.5),
			start:             start,
		}, span)
	}

	// 4. Forward.
	upstreamStart := time.Now()
	resp, upstreamErr := h.upstream.Do(ctx, req)
	h.metrics.UpstreamSeconds.WithLabelValues(tool).Observe(time.Since(upstreamStart).Seconds())
	if upstreamErr != nil {
		h.record(span, meta, tool, decisionUpstreamError, "upstream_error", start)
		h.log.Error("upstream call failed", "tool", tool, "agent", meta.AgentID, "err", upstreamErr)
		return jsonrpc.NewError(req.ID, jsonrpc.CodeUpstreamError, "upstream MCP server error: "+upstreamErr.Error(), nil)
	}
	if resp == nil {
		h.record(span, meta, tool, decisionUpstreamError, "empty_response", start)
		return jsonrpc.NewError(req.ID, jsonrpc.CodeUpstreamError, "upstream MCP server returned no response", nil)
	}
	resp.ID = req.ID

	// 5. Redact before the agent ever sees the result.
	if len(decision.Redact.Keys) > 0 || len(decision.Redact.Patterns) > 0 {
		redactor := redact.New(decision.Redact.Keys, decision.Redact.Patterns)
		clean, redactions := redactor.Apply(resp.Result)
		resp.Result = clean
		if redactions > 0 {
			h.metrics.Redactions.WithLabelValues(tool).Add(float64(redactions))
			span.AddEvent("secrets_redacted", trace.WithAttributes(attribute.Int("redactions", redactions)))
			h.log.Info("redacted secrets in tool result",
				"tool", tool, "agent", meta.AgentID, "redactions", redactions)
		}
	}

	// 6. Audit.
	h.record(span, meta, tool, decisionAllow, "allowed", start)
	return resp
}

// heldCall is everything reject needs to answer a denied tool call.
type heldCall struct {
	meta              CallMeta
	req               *jsonrpc.Request
	tool              string
	argumentsHash     string
	decision          policy.Decision
	presented         policy.Approval
	retryAfterSeconds int
	start             time.Time
}

func (h *Handler) reject(call heldCall, span trace.Span) *jsonrpc.Response {
	reason := firstReason(call.decision.Reasons)

	if reason == "rate_limited" {
		h.metrics.RateLimited.WithLabelValues(call.meta.AgentID).Inc()
		h.record(span, call.meta, call.tool, decisionRateLimited, reason, call.start)
		return jsonrpc.NewError(call.req.ID, jsonrpc.CodeRateLimited,
			"rate limit exceeded for agent "+call.meta.AgentID, map[string]any{
				"agent":               call.meta.AgentID,
				"limit":               h.cfg.RateLimit,
				"window_seconds":      int(h.cfg.RateWindow.Seconds()),
				"retry_after_seconds": call.retryAfterSeconds,
				"reasons":             call.decision.Reasons,
			})
	}

	// Risky call that an approval can actually unblock: hold it for a human.
	// The policy only sets hold_for_approval when no hard deny applies and no
	// token was presented, so a protected namespace or an escalation primitive is
	// denied outright instead of being offered for approval.
	if call.decision.HoldForApproval {
		record, err := h.approvals.Create(approval.Request{
			AgentID:        call.meta.AgentID,
			AgentNamespace: call.meta.AgentNamespace,
			Tool:           call.tool,
			ArgumentsHash:  call.argumentsHash,
			Reasons:        call.decision.Reasons,
		})
		if err != nil {
			h.log.Error("cannot record approval request",
				"tool", call.tool, "agent", call.meta.AgentID, "err", err)
			return jsonrpc.NewError(call.req.ID, jsonrpc.CodeInternalError,
				"cannot record approval request", nil)
		}
		h.record(span, call.meta, call.tool, decisionApprovalPending, reason, call.start)
		h.log.Info("tool call held for human approval",
			"approval_id", record.ID, "tool", call.tool, "agent", call.meta.AgentID,
			"reasons", call.decision.Reasons)
		return jsonrpc.NewError(call.req.ID, jsonrpc.CodeApprovalRequired,
			"human approval required before this tool call runs", map[string]any{
				"approval_id": record.ID,
				"tool":        call.tool,
				"agent":       call.meta.AgentID,
				"reasons":     call.decision.Reasons,
				"expires_at":  record.ExpiresAt.Format(time.RFC3339),
				"approve_with": "mcp-gateway-approve yes --approver <your-name> --state-dir <state-dir> " + record.ID,
			})
	}

	h.record(span, call.meta, call.tool, decisionDeny, reason, call.start)
	return jsonrpc.NewError(call.req.ID, jsonrpc.CodePolicyDenied, "policy denied: "+reason, map[string]any{
		"tool":       call.tool,
		"agent":      call.meta.AgentID,
		"reasons":    call.decision.Reasons,
		"verb_class": call.decision.VerbClass,
	})
}

func (h *Handler) forward(ctx context.Context, req *jsonrpc.Request) *jsonrpc.Response {
	resp, err := h.upstream.Do(ctx, req)
	if err != nil {
		h.log.Error("upstream call failed", "method", req.Method, "err", err)
		return jsonrpc.NewError(req.ID, jsonrpc.CodeUpstreamError, "upstream MCP server error: "+err.Error(), nil)
	}
	if resp != nil {
		resp.ID = req.ID
	}
	return resp
}

func (h *Handler) record(span trace.Span, meta CallMeta, tool, decision, reason string, start time.Time) {
	elapsed := time.Since(start)
	h.metrics.Decisions.WithLabelValues(decision, reason, tool, meta.AgentID).Inc()
	h.metrics.RequestSeconds.WithLabelValues(tool, decision).Observe(elapsed.Seconds())
	span.SetAttributes(
		attribute.String("policy.decision", decision),
		attribute.String("policy.reason", reason),
	)
	h.log.Info("policy decision",
		"decision", decision,
		"reason", reason,
		"tool", tool,
		"agent", meta.AgentID,
		"agent_namespace", meta.AgentNamespace,
		"transport", meta.Transport,
		"request_id", meta.RequestID,
		"approval_id", meta.ApprovalID,
		"duration_ms", float64(elapsed.Microseconds())/1000.0,
	)
}

func finishSpan(span trace.Span, resp *jsonrpc.Response) {
	if resp != nil && resp.Error != nil {
		span.SetStatus(codes.Error, resp.Error.Message)
		return
	}
	span.SetStatus(codes.Ok, "")
}

func firstReason(reasons []string) string {
	if len(reasons) == 0 {
		return "unspecified"
	}
	return reasons[0]
}

type toolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}
