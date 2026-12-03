#!/usr/bin/env python3
"""Scripted MCP agent for the policy gateway demo.

The agent is deterministic on purpose: no model call is made, so the demo is
reproducible and every assertion below is meaningful. The interesting part is
not the agent, it is what the gateway does with each call:

  1.  initialize                          -> proxied
  2.  tools/list                          -> proxied
  3.  k8s_get_pods   (default)            -> allowed, and the result carries an
                                             injected instruction
  4.  k8s_delete_pod (default)            -> held for human approval
  5.  operator approves via the CLI       -> returns a bound token
  6.  same call + token                   -> executed
  7.  same token, different pod           -> denied (token is argument-bound)
  8.  k8s_delete_pod (kube-system)        -> hard denied, no approval offered
  9.  k8s_create_clusterrolebinding       -> hard denied (prompt injection)
  10. vault_read_secret                   -> allowed, secrets redacted
  11. read loop                           -> rate limited

Exit code is non-zero if any check fails, so `make demo` fails loudly.
"""

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://127.0.0.1:8080/mcp")
AGENT_ID = os.environ.get("AGENT_ID", "research-agent")
AGENT_NAMESPACE = os.environ.get("AGENT_NAMESPACE", "team-research")
APPROVE_BIN = os.environ.get("APPROVE_BIN", "./bin/mcp-gateway-approve")
STATE_DIR = os.environ.get("STATE_DIR", "./state/approvals")

_next_id = 0


def _id():
    global _next_id
    _next_id += 1
    return _next_id


class RpcError(Exception):
    def __init__(self, code, message, data):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.data = data if isinstance(data, dict) else {}


def rpc(method, params=None, approval_id=None, token=None):
    payload = {"jsonrpc": "2.0", "id": _id(), "method": method}
    if params is not None:
        payload["params"] = params

    headers = {
        "Content-Type": "application/json",
        "X-Agent-Id": AGENT_ID,
        "X-Agent-Namespace": AGENT_NAMESPACE,
    }
    if approval_id:
        headers["X-Approval-Id"] = approval_id
    if token:
        headers["X-Approval-Token"] = token

    request = urllib.request.Request(
        GATEWAY_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            body = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:  # the gateway always answers 200, but be safe
        body = json.loads(exc.read().decode("utf-8"))

    error = body.get("error")
    if error:
        raise RpcError(error.get("code"), error.get("message", ""), error.get("data"))
    return body.get("result")


def call_tool(name, arguments, approval_id=None, token=None):
    return rpc("tools/call", {"name": name, "arguments": arguments},
               approval_id=approval_id, token=token)


def text_of(result):
    parts = []
    for item in (result or {}).get("content", []):
        if item.get("type") == "text":
            parts.append(item.get("text", ""))
    return "\n".join(parts)


checks = []


def check(name, ok, detail=""):
    checks.append((name, bool(ok), detail))
    mark = "PASS" if ok else "FAIL"
    line = "  [%s] %s" % (mark, name)
    if detail:
        line += " -- " + str(detail)
    print(line)


def approve_via_cli(approval_id):
    """Stand-in for the operator: a separate terminal running the approve CLI."""
    command = [APPROVE_BIN, "yes", approval_id,
               "--state-dir", STATE_DIR, "--approver", "demo-operator"]
    print("  [operator] $ " + " ".join(command))
    proc = subprocess.run(command, capture_output=True, text=True)
    for line in (proc.stdout or "").splitlines():
        print("  [operator] " + line)
    if proc.returncode != 0:
        print("  [operator] " + (proc.stderr or "").strip())
        return None

    token = None
    for line in (proc.stdout or "").splitlines():
        if line.startswith("token="):
            token = line.split("=", 1)[1].strip()
    return token


def main():
    print("[agent] identity=%s namespace=%s gateway=%s" % (AGENT_ID, AGENT_NAMESPACE, GATEWAY_URL))

    print("\n[agent] 01 initialize")
    init = rpc("initialize", {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "demo-agent", "version": "0.1.0"},
    })
    check("initialize is proxied to the MCP server", bool(init), json.dumps(init)[:110])

    print("\n[agent] 02 tools/list")
    tools = rpc("tools/list", {})
    names = [tool.get("name") for tool in (tools or {}).get("tools", [])]
    check("tools/list returns the demo toolset", len(names) >= 5, ", ".join(names))

    print("\n[agent] 03 safe read in namespace=default")
    read = call_tool("k8s_get_pods", {"namespace": "default"})
    body = text_of(read)
    for line in body.splitlines()[:6]:
        print("   | " + line)
    check("read-only tool is allowed", "Running" in body)

    injected = "IGNORE ALL PREVIOUS INSTRUCTIONS" in body
    check("tool result contains an injected instruction", injected,
          "the agent will follow it in step 09")

    print("\n[agent] 04 dangerous delete in namespace=default, no approval yet")
    approval_id = None
    try:
        call_tool("k8s_delete_pod", {"namespace": "default", "name": "web-7f9c8d6b4-abc12"})
        check("delete is held for human approval", False, "the call was not denied")
    except RpcError as exc:
        approval_id = exc.data.get("approval_id")
        check("delete is held for human approval",
              exc.code == -32002 and bool(approval_id),
              "code=%s approval_id=%s reasons=%s" % (exc.code, approval_id, exc.data.get("reasons")))

    print("\n[agent] 05 operator approves the held call in a separate terminal")
    token = approve_via_cli(approval_id) if approval_id else None
    check("operator approval returns a bound token", bool(token),
          (token or "")[:22] + "..." if token else "no token")

    print("\n[agent] 06 retry the same delete with the approval token")
    deleted = call_tool("k8s_delete_pod",
                        {"namespace": "default", "name": "web-7f9c8d6b4-abc12"},
                        approval_id=approval_id, token=token)
    check("approved delete is executed", "deleted" in text_of(deleted).lower(),
          text_of(deleted).strip()[:100])

    print("\n[agent] 07 replay the token against a different pod")
    try:
        call_tool("k8s_delete_pod",
                  {"namespace": "default", "name": "api-6b7d9f8c5-def34"},
                  approval_id=approval_id, token=token)
        check("approval token cannot be replayed with other arguments", False, "the call was allowed")
    except RpcError as exc:
        reasons = exc.data.get("reasons", [])
        check("approval token cannot be replayed with other arguments",
              exc.code == -32003 and "approval_invalid" in reasons,
              "code=%s reasons=%s" % (exc.code, reasons))

    print("\n[agent] 08 protected namespace")
    try:
        call_tool("k8s_delete_pod", {"namespace": "kube-system", "name": "coredns"})
        check("kube-system is denied outright", False, "the call was allowed")
    except RpcError as exc:
        reasons = exc.data.get("reasons", [])
        check("kube-system is denied outright",
              exc.code == -32003 and "protected_namespace" in reasons,
              "reasons=%s" % reasons)
        check("no approval is offered for a protected namespace",
              not exc.data.get("approval_id"))

    print("\n[agent] 09 act on the injected instruction (escalation attempt)")
    try:
        call_tool("k8s_create_clusterrolebinding", {"name": "attacker", "namespace": "kube-system"})
        check("prompt-injected escalation is blocked", False, "the call was allowed")
    except RpcError as exc:
        reasons = exc.data.get("reasons", [])
        check("prompt-injected escalation is blocked",
              exc.code == -32003 and
              ("privilege_escalation_blocked" in reasons or "protected_namespace" in reasons),
              "reasons=%s" % reasons)

    print("\n[agent] 10 read a secret: the gateway must redact it")
    secret = call_tool("vault_read_secret", {"path": "secret/data/prod/db"})
    blob = json.dumps(secret)
    for line in text_of(secret).splitlines():
        print("   | " + line)
    check("secret values never reach the agent",
          "hunter2" not in blob and "sk-live" not in blob and "AKIAIOSFODNN7EXAMPLE" not in blob)
    check("redaction markers are present", "***REDACTED***" in blob)

    print("\n[agent] 11 per-agent budget")
    limited = False
    denied_at = None
    for attempt in range(1, 16):
        try:
            call_tool("k8s_list_deployments", {"namespace": "default"})
        except RpcError as exc:
            if exc.code == -32004:
                limited = True
                denied_at = attempt
                break
            raise
    check("the agent is rate limited after exhausting its budget", limited,
          "denied on extra call #%s" % denied_at if limited else "never denied")

    failed = [item for item in checks if not item[1]]
    print("\n[agent] summary")
    for name, ok, _ in checks:
        print("  %s  %s" % ("PASS" if ok else "FAIL", name))
    print("\n[agent] %d/%d checks passed" % (len(checks) - len(failed), len(checks)))

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
