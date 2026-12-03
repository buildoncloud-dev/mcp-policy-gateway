// Package policy evaluates tool calls against the embedded Rego bundle.
package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/open-policy-agent/opa/rego"

	"github.com/example/mcp-policy-gateway/policies"
)

// query is the decision entrypoint in policies/mcp.rego.
const query = "data.mcp.policy.result"

// Agent is the caller.
type Agent struct {
	ID        string `json:"id"`
	Namespace string `json:"namespace,omitempty"`
}

// Tool is the requested tool.
type Tool struct {
	Name string `json:"name"`
}

// Approval describes the approval token presented with the call.
type Approval struct {
	Present bool   `json:"present"`
	Valid   bool   `json:"valid"`
	ID      string `json:"id,omitempty"`
	Status  string `json:"status,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// Rate is the limiter state for this agent.
type Rate struct {
	Allowed           bool    `json:"allowed"`
	Remaining         float64 `json:"remaining"`
	Limit             int     `json:"limit"`
	RetryAfterSeconds int     `json:"retry_after_seconds"`
}

// Request carries request metadata for auditing rules.
type Request struct {
	ID     string `json:"id,omitempty"`
	Method string `json:"method"`
}

// Input is the document the policy is evaluated against.
type Input struct {
	Agent     Agent          `json:"agent"`
	Tool      Tool           `json:"tool"`
	Arguments map[string]any `json:"arguments"`
	Approval  Approval       `json:"approval"`
	Rate      Rate           `json:"rate"`
	Request   Request        `json:"request"`
}

// Redact is the redaction directive returned by the policy.
type Redact struct {
	Keys     []string `json:"keys"`
	Patterns []string `json:"patterns"`
}

// Decision is the policy result.
type Decision struct {
	Allow             bool     `json:"allow"`
	Reasons           []string `json:"reasons"`
	VerbClass         string   `json:"verb_class"`
	ApprovalRequired  bool     `json:"approval_required"`
	ApprovalSatisfied bool     `json:"approval_satisfied"`
	HoldForApproval   bool     `json:"hold_for_approval"`
	Redact            Redact   `json:"redact"`
}

// Evaluator decides whether a tool call may proceed.
type Evaluator interface {
	Evaluate(ctx context.Context, in Input) (Decision, error)
}

// RegoEvaluator is an Evaluator backed by a prepared OPA query.
type RegoEvaluator struct {
	prepared rego.PreparedEvalQuery
}

var _ Evaluator = (*RegoEvaluator)(nil)

// NewRego compiles the embedded bundle once and prepares the decision query.
// Preparing up front keeps per-call latency in the sub-millisecond range.
func NewRego(ctx context.Context) (*RegoEvaluator, error) {
	entries, err := policies.FS.ReadDir(".")
	if err != nil {
		return nil, fmt.Errorf("read embedded policies: %w", err)
	}

	opts := []func(*rego.Rego){rego.Query(query)}
	loaded := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".rego") || strings.HasSuffix(name, "_test.rego") {
			continue
		}
		src, err := policies.FS.ReadFile(name)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		opts = append(opts, rego.Module(name, string(src)))
		loaded++
	}
	if loaded == 0 {
		return nil, errors.New("no rego modules embedded in the policies package")
	}

	prepared, err := rego.New(opts...).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("prepare rego query: %w", err)
	}
	return &RegoEvaluator{prepared: prepared}, nil
}

// Evaluate runs the policy. A nil arguments map is normalised to {} so Rego
// never meets a null it has to defend against.
func (e *RegoEvaluator) Evaluate(ctx context.Context, in Input) (Decision, error) {
	if in.Arguments == nil {
		in.Arguments = map[string]any{}
	}

	raw, err := json.Marshal(in)
	if err != nil {
		return Decision{}, fmt.Errorf("marshal policy input: %w", err)
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		return Decision{}, fmt.Errorf("unmarshal policy input: %w", err)
	}

	results, err := e.prepared.Eval(ctx, rego.EvalInput(document))
	if err != nil {
		return Decision{}, fmt.Errorf("evaluate policy: %w", err)
	}
	if len(results) == 0 || len(results[0].Expressions) == 0 {
		return Decision{}, errors.New("policy returned no decision")
	}

	encoded, err := json.Marshal(results[0].Expressions[0].Value)
	if err != nil {
		return Decision{}, fmt.Errorf("marshal policy decision: %w", err)
	}
	var decision Decision
	if err := json.Unmarshal(encoded, &decision); err != nil {
		return Decision{}, fmt.Errorf("unmarshal policy decision: %w", err)
	}
	if decision.Reasons == nil {
		decision.Reasons = []string{}
	}
	return decision, nil
}
