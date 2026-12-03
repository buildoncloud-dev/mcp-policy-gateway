# Tool-call policy for the MCP policy gateway.
#
# Input document (assembled by internal/gateway):
#   input.agent.id, input.agent.namespace
#   input.tool.name
#   input.arguments
#   input.approval.{present,valid,id,status}
#   input.rate.{allowed,remaining,limit,retry_after_seconds}
#   input.request.{id,method}
#
# Output: data.mcp.policy.result
#   {allow, reasons, verb_class, approval_required, approval_satisfied,
#    redact{keys, patterns}}
#
# Everything an operator would want to change lives in this file: the allowlist,
# the protected namespaces, the verb classification, and the redaction rules.

package mcp.policy

import rego.v1

# --- knobs -----------------------------------------------------------------

protected_namespaces := {"kube-system", "kube-public", "kube-node-lease"}

allowed_tools := {
	"k8s_get_pods",
	"k8s_list_deployments",
	"k8s_describe_pod",
	"k8s_delete_pod",
	"k8s_apply_deployment",
	"vault_read_secret",
}

# State-changing verbs. A tool whose name contains one of these needs a human
# approval token before the gateway will forward it.
write_verbs := {"create", "apply", "patch", "update", "put", "set", "scale", "restart", "rollout", "bind", "grant"}

delete_verbs := {"delete", "deletecollection", "destroy", "drop", "purge", "evict", "terminate", "truncate", "remove"}

# Never allowed, not even with an approval: cluster-wide escalation primitives.
escalation_tokens := {"clusterrolebinding", "rolebinding", "impersonate", "exec", "attach", "portforward", "deletecollection"}

# --- helpers ---------------------------------------------------------------

name_tokens(name) := split(replace(replace(name, "-", "_"), ".", "_"), "_")

verb_class(name) := "delete" if {
	some t in name_tokens(name)
	t in delete_verbs
} else := "write" if {
	some t in name_tokens(name)
	t in write_verbs
} else := "read"

is_escalation(name) if {
	some t in name_tokens(name)
	t in escalation_tokens
}

target_namespaces contains ns if {
	is_object(input.arguments)
	ns := object.get(input.arguments, "namespace", "")
	ns != ""
}

target_namespaces contains ns if {
	is_object(input.arguments)
	ns := object.get(input.arguments, "ns", "")
	ns != ""
}

target_namespaces contains ns if {
	is_object(input.arguments)
	meta := object.get(input.arguments, "metadata", {})
	is_object(meta)
	ns := object.get(meta, "namespace", "")
	ns != ""
}

target_namespaces contains ns if {
	is_object(input.arguments)
	resource := object.get(input.arguments, "resource", {})
	is_object(resource)
	ns := object.get(resource, "namespace", "")
	ns != ""
}

# --- approval state --------------------------------------------------------

default approval_needed := false

approval_needed if {
	verb_class(input.tool.name) in {"write", "delete"}
}

default approval_satisfied := false

approval_satisfied if {
	input.approval.present
	input.approval.valid
	input.approval.status == "approved"
}

# --- deny rules ------------------------------------------------------------
#
# Hard denies: an approval token cannot rescue these, so the gateway must never
# offer one for them.

hard_deny_reasons contains "tool_not_allowlisted" if {
	not input.tool.name in allowed_tools
}

hard_deny_reasons contains "privilege_escalation_blocked" if {
	is_escalation(input.tool.name)
}

hard_deny_reasons contains "protected_namespace" if {
	some ns in target_namespaces
	ns in protected_namespaces
}

# Deleting the namespace object itself, e.g. {"name": "kube-system"}.
hard_deny_reasons contains "protected_namespace" if {
	is_object(input.arguments)
	object.get(input.arguments, "name", "") in protected_namespaces
}

hard_deny_reasons contains "rate_limited" if {
	input.rate.allowed == false
}

hard_deny_reasons contains "approval_rejected" if {
	input.approval.status == "denied"
}

# Soft denies: a valid approval token clears these.

soft_deny_reasons contains "approval_required" if {
	approval_needed
	not approval_satisfied
}

soft_deny_reasons contains "approval_invalid" if {
	input.approval.present
	not input.approval.valid
}

deny_reasons := hard_deny_reasons | soft_deny_reasons

# Hard reasons first: the first element is what the gateway logs and counts, so a
# call blocked in kube-system reports protected_namespace, not approval_required.
ordered_reasons := array.concat(
	sort([r | some r in hard_deny_reasons]),
	sort([r | some r in soft_deny_reasons]),
)

# The gateway creates a pending approval request only when approving would
# actually change the outcome.
default hold_for_approval := false

hold_for_approval if {
	count(hard_deny_reasons) == 0
	approval_needed
	not approval_satisfied
	not input.approval.present
}

# --- secrets ---------------------------------------------------------------
# The gateway applies these rules to every tool result before the agent sees it:
# by key name anywhere in the result tree, and by value pattern inside strings.

secret_keys := {
	"password", "passwd", "pwd", "secret", "client_secret", "token", "access_token",
	"refresh_token", "api_key", "apikey", "private_key", "authorization", "cookie",
	"session", "connection_string", "access_key", "credentials",
}

secret_patterns := [
	`(?i)\bsk-[A-Za-z0-9_-]{16,}\b`,
	`(?i)\bAKIA[0-9A-Z]{16}\b`,
	`(?i)\bghp_[A-Za-z0-9]{36}\b`,
	`(?i)\bxox[baprs]-[A-Za-z0-9-]{10,}\b`,
	`(?i)(password|passwd|secret|token|api[_-]?key)\s*[:=]\s*"?[^\s",}]{3,}`,
	`-----BEGIN [A-Z ]*PRIVATE KEY-----`,
]

# --- decision --------------------------------------------------------------

result := {
	"allow": count(deny_reasons) == 0,
	"reasons": ordered_reasons,
	"verb_class": verb_class(input.tool.name),
	"approval_required": approval_needed,
	"approval_satisfied": approval_satisfied,
	"hold_for_approval": hold_for_approval,
	"redact": {"keys": sort(secret_keys), "patterns": secret_patterns},
}
