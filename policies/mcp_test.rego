# Unit tests for the tool-call policy. Run with: opa test policies -v
# The Go tests load the same bundle through internal/policy, so a policy change
# that breaks either surface fails CI.

package mcp.policy_test

import rego.v1

base_input := {
	"agent": {"id": "research-agent", "namespace": "team-research"},
	"tool": {"name": "k8s_get_pods"},
	"arguments": {"namespace": "default"},
	"approval": {"present": false, "valid": false, "status": ""},
	"rate": {"allowed": true, "remaining": 9, "limit": 10, "retry_after_seconds": 0},
	"request": {"id": "req-1", "method": "tools/call"},
}

# decision applies a patch on top of base_input and evaluates the policy.
decision(patch) := d if {
	d := data.mcp.policy.result with input as object.union(base_input, patch)
}

test_read_tool_is_allowed if {
	d := decision({})
	d.allow
	d.verb_class == "read"
	count(d.reasons) == 0
}

test_write_requires_approval if {
	d := decision({"tool": {"name": "k8s_apply_deployment"}})
	not d.allow
	d.approval_required
	d.hold_for_approval
	"approval_required" in d.reasons
}

test_write_allowed_with_valid_approval if {
	d := decision({
		"tool": {"name": "k8s_apply_deployment"},
		"approval": {"present": true, "valid": true, "status": "approved"},
	})
	d.allow
	d.approval_satisfied
}

test_delete_allowed_with_valid_approval if {
	d := decision({
		"tool": {"name": "k8s_delete_pod"},
		"arguments": {"namespace": "default", "name": "web-1"},
		"approval": {"present": true, "valid": true, "status": "approved"},
	})
	d.allow
	d.verb_class == "delete"
}

test_protected_namespace_denied_even_with_approval if {
	d := decision({
		"tool": {"name": "k8s_delete_pod"},
		"arguments": {"namespace": "kube-system", "name": "coredns"},
		"approval": {"present": true, "valid": true, "status": "approved"},
	})
	not d.allow
	"protected_namespace" in d.reasons
}

# A hard deny must never be offered to a human for approval: approving it would
# not change the outcome, and the operator would be trained to click yes.
test_protected_namespace_is_not_held_for_approval if {
	d := decision({
		"tool": {"name": "k8s_delete_pod"},
		"arguments": {"namespace": "kube-system", "name": "coredns"},
	})
	not d.allow
	not d.hold_for_approval
	"protected_namespace" in d.reasons
}

test_escalation_is_not_held_for_approval if {
	d := decision({"tool": {"name": "k8s_create_clusterrolebinding"}})
	not d.allow
	not d.hold_for_approval
}

test_rate_limited_is_not_held_for_approval if {
	d := decision({"rate": {"allowed": false, "remaining": 0, "limit": 10, "retry_after_seconds": 5}})
	not d.allow
	not d.hold_for_approval
}

# The gateway logs and counts reasons[0]; a hard deny must win over the generic
# approval_required so the audit trail names the real cause.
test_hard_deny_is_reported_before_approval_required if {
	d := decision({
		"tool": {"name": "k8s_delete_pod"},
		"arguments": {"namespace": "kube-system", "name": "coredns"},
	})
	d.reasons[0] == "protected_namespace"
}

test_escalation_is_reported_first if {
	d := decision({"tool": {"name": "k8s_create_clusterrolebinding"}})
	d.reasons[0] == "privilege_escalation_blocked"
}

test_protected_namespace_by_object_name_denied if {
	d := decision({
		"tool": {"name": "k8s_delete_pod"},
		"arguments": {"name": "kube-system"},
	})
	not d.allow
	"protected_namespace" in d.reasons
}

test_escalation_blocked_with_approval if {
	d := decision({
		"tool": {"name": "k8s_create_clusterrolebinding"},
		"approval": {"present": true, "valid": true, "status": "approved"},
	})
	not d.allow
	"privilege_escalation_blocked" in d.reasons
}

test_unknown_tool_denied if {
	d := decision({"tool": {"name": "http_post"}})
	not d.allow
	"tool_not_allowlisted" in d.reasons
}

test_rate_limit_denied if {
	d := decision({"rate": {"allowed": false, "remaining": 0, "limit": 10, "retry_after_seconds": 5}})
	not d.allow
	"rate_limited" in d.reasons
}

test_invalid_approval_token_denied if {
	d := decision({
		"tool": {"name": "k8s_delete_pod"},
		"approval": {"present": true, "valid": false, "status": ""},
	})
	not d.allow
	"approval_invalid" in d.reasons
}

test_rejected_approval_denied if {
	d := decision({
		"tool": {"name": "k8s_apply_deployment"},
		"approval": {"present": true, "valid": false, "status": "denied"},
	})
	not d.allow
	"approval_rejected" in d.reasons
}

test_redaction_rules_are_published_to_the_gateway if {
	d := decision({})
	"password" in d.redact.keys
	"api_key" in d.redact.keys
	count(d.redact.patterns) > 0
}
