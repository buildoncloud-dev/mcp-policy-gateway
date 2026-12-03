package policy_test

import (
	"context"
	"slices"
	"testing"

	"github.com/example/mcp-policy-gateway/internal/policy"
)

// TestEmbeddedBundleDecides is the Go-side regression net for the Rego rules.
// opa test covers the same bundle with finer granularity; this test proves the
// gateway actually compiles and queries what it ships.
func TestEmbeddedBundleDecides(t *testing.T) {
	evaluator, err := policy.NewRego(context.Background())
	if err != nil {
		t.Fatalf("NewRego: %v", err)
	}

	approved := policy.Approval{Present: true, Valid: true, Status: "approved"}
	healthy := policy.Rate{Allowed: true, Remaining: 9, Limit: 10}

	cases := []struct {
		name        string
		input       policy.Input
		wantAllow   bool
		wantReason  string
		wantNoHold  bool
	}{
		{
			name: "read in a normal namespace",
			input: policy.Input{
				Tool:      policy.Tool{Name: "k8s_get_pods"},
				Arguments: map[string]any{"namespace": "default"},
				Rate:      healthy,
			},
			wantAllow: true,
		},
		{
			name: "delete without approval is held",
			input: policy.Input{
				Tool:      policy.Tool{Name: "k8s_delete_pod"},
				Arguments: map[string]any{"namespace": "default", "name": "web-1"},
				Rate:      healthy,
			},
			wantReason: "approval_required",
		},
		{
			name: "delete with approval is allowed",
			input: policy.Input{
				Tool:      policy.Tool{Name: "k8s_delete_pod"},
				Arguments: map[string]any{"namespace": "default", "name": "web-1"},
				Approval:  approved,
				Rate:      healthy,
			},
			wantAllow: true,
		},
		{
			name: "delete in kube-system stays denied with approval",
			input: policy.Input{
				Tool:      policy.Tool{Name: "k8s_delete_pod"},
				Arguments: map[string]any{"namespace": "kube-system", "name": "coredns"},
				Approval:  approved,
				Rate:      healthy,
			},
			wantReason: "protected_namespace",
		},
		{
			name: "protected namespace is never offered for approval",
			input: policy.Input{
				Tool:      policy.Tool{Name: "k8s_delete_pod"},
				Arguments: map[string]any{"namespace": "kube-system", "name": "coredns"},
				Rate:      healthy,
			},
			wantReason:   "protected_namespace",
			wantNoHold:   true,
		},
		{
			name: "cluster role binding is never allowed",
			input: policy.Input{
				Tool:     policy.Tool{Name: "k8s_create_clusterrolebinding"},
				Approval: approved,
				Rate:     healthy,
			},
			wantReason: "privilege_escalation_blocked",
		},
		{
			name: "exhausted budget",
			input: policy.Input{
				Tool:      policy.Tool{Name: "k8s_get_pods"},
				Arguments: map[string]any{"namespace": "default"},
				Rate:      policy.Rate{Allowed: false, Remaining: 0, Limit: 10},
			},
			wantReason: "rate_limited",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			decision, err := evaluator.Evaluate(context.Background(), tc.input)
			if err != nil {
				t.Fatalf("Evaluate: %v", err)
			}
			if decision.Allow != tc.wantAllow {
				t.Fatalf("allow = %v, want %v (reasons: %v)", decision.Allow, tc.wantAllow, decision.Reasons)
			}
			if tc.wantReason != "" && !slices.Contains(decision.Reasons, tc.wantReason) {
				t.Fatalf("reasons %v do not include %q", decision.Reasons, tc.wantReason)
			}
			if tc.wantNoHold && decision.HoldForApproval {
				t.Fatalf("hard deny %v was offered for approval", decision.Reasons)
			}
		})
	}
}

func TestRedactionRulesComeFromPolicy(t *testing.T) {
	evaluator, err := policy.NewRego(context.Background())
	if err != nil {
		t.Fatalf("NewRego: %v", err)
	}
	decision, err := evaluator.Evaluate(context.Background(), policy.Input{
		Tool: policy.Tool{Name: "vault_read_secret"},
		Rate: policy.Rate{Allowed: true, Remaining: 9, Limit: 10},
	})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if !slices.Contains(decision.Redact.Keys, "password") {
		t.Fatalf("policy did not publish the password key: %v", decision.Redact.Keys)
	}
	if len(decision.Redact.Patterns) == 0 {
		t.Fatal("policy did not publish value patterns")
	}
}
