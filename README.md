# MCP Policy Gateway (POC)

A reverse proxy that sits between an AI agent and MCP servers and enforces
policy-as-code on every tool call. Single Go binary, Rego policies evaluated
in-process with OPA as a library, human approval for risky calls, secret
redaction on the way back, and Prometheus/OpenTelemetry on every decision.

Built to run entirely on a laptop: no cloud services, no managed OPA, no
external database. `make demo` is the acceptance test.

> Scope note: this is a proof of concept. The "Limitations" section is as
> important as the feature list — several things here are deliberately naive.

## What it does

- **MCP-aware proxy.** Speaks JSON-RPC over `POST /mcp`, plus a `stdio` mode for
  agents that only speak stdio, forwarding to an HTTP upstream
  ("stdio-wrapped HTTP").
- **Policy in Rego, not in Go.** Allowlist, protected namespaces, verb
  classification, approval requirement, rate-limit verdict, and redaction rules
  all live in `policies/mcp.rego`. The binary embeds the bundle.
- **Deny by default.** Write and delete verbs are held unless a valid approval
  token is presented; hard denies (escalation primitives, protected namespaces,
  unknown tools) cannot be approved away.
- **Human-in-the-loop.** A held call is written to a state directory and returns
  JSON-RPC `-32002` with an approval id. An operator approves with
  `mcp-gateway-approve`, which prints an HMAC token bound to the agent, the tool
  and the argument hash.
- **Secret redaction.** The policy publishes sensitive key names and value
  patterns; the gateway strips them from tool results before the agent sees them.
- **Observability.** Every decision emits a JSON audit line, a Prometheus
  counter/histogram sample, and an OTel span. A provisioned Grafana dashboard
  ships with the compose stack.

## Architecture

```mermaid
flowchart LR
    subgraph AG["AI agent"]
        A["demo/agent.py<br/>scripted, deterministic"]
    end

    subgraph GW["mcp-policy-gateway (single Go binary)"]
        direction TB
        H["ingress<br/>POST /mcp · stdio JSON-RPC"]
        R["per-agent<br/>token bucket"]
        V["approval token check<br/>HMAC + argument hash"]
        P["OPA / Rego<br/>embedded bundle"]
        U["upstream MCP client"]
        X["secret redaction<br/>keys + value patterns"]
        L["audit log · metrics · spans"]
    end

    OP["mcp-gateway-approve<br/>human operator"]
    ST[("state dir<br/>pending approvals")]
    M["MCP servers<br/>kubernetes · vault"]
    PR[("Prometheus")]
    GR["Grafana"]
    JG["Jaeger"]

    A -->|"JSON-RPC + X-Agent-Id"| H
    H --> R --> V --> P
    P -->|"allow"| U
    P -->|"hold"| ST
    P -->|"deny"| L
    ST <--> OP
    OP -->|"token, out of band"| A
    U -->|"JSON-RPC"| M
    U --> X --> A
    P --> L
    L --> PR --> GR
    GW -.->|"OTLP"| JG
```

### Request lifecycle for `tools/call`

1. Transport extracts the caller identity (`X-Agent-Id`) and any approval headers.
2. The limiter charges one call to the agent's bucket. Denied calls are charged
   too, so retries are not free.
3. If an approval token is present, it is verified against the stored request and
   bound to `(agent, tool, sha256(arguments))`.
4. Rego returns a decision: `allow`, `hold_for_approval`, or a set of deny reasons.
5. Allowed calls go upstream; the result is redacted using the rules the policy
   just published.
6. One audit line, one metric sample, one span.

## Policy model

All rules are in [`policies/mcp.rego`](policies/mcp.rego).

| Rule | Reason code | Can an approval override it? |
| --- | --- | --- |
| Tool must be on the allowlist | `tool_not_allowlisted` | no |
| Escalation primitives blocked (`clusterrolebinding`, `rolebinding`, `impersonate`, `exec`, `attach`, `portforward`) | `privilege_escalation_blocked` | no |
| Protected namespaces (`kube-system`, `kube-public`, `kube-node-lease`), by `namespace`, `ns`, `metadata.namespace`, `resource.namespace`, or object `name` | `protected_namespace` | no |
| Per-agent budget exhausted | `rate_limited` | no |
| Operator denied the request | `approval_rejected` | no |
| Write/delete verb without a valid token | `approval_required` | yes |
| Token present but invalid, tampered, expired, or bound to other arguments/agent | `approval_invalid` | — |
| Secrets in the result | `redact.keys`, `redact.patterns` | n/a |

Two properties worth calling out, because they are the difference between a
policy engine and a pile of `if` statements:

- **Hard denies are separate from soft denies.** `hold_for_approval` is only true
  when no hard deny applies, so the gateway never asks a human to approve
  something it would refuse anyway. Operators are not trained to click "yes".
- **A token is bound to the arguments, not to the tool.** An approval for
  `delete pod web-1` is rejected for `delete pod api-2`, for a different agent,
  and after tampering — the demo asserts all three.

## Human-in-the-loop approval

```mermaid
sequenceDiagram
    participant Ag as Agent
    participant Gw as Gateway
    participant St as State dir
    participant Op as Operator

    Ag->>Gw: tools/call k8s_delete_pod
    Gw->>Gw: Rego: approval_required, no hard deny
    Gw->>St: write pending request (args hash)
    Gw-->>Ag: -32002 {approval_id}
    Op->>St: mcp-gateway-approve yes ap_...
    St-->>Op: HMAC token (agent+tool+args+exp)
    Op-->>Ag: token, out of band
    Ag->>Gw: same call + X-Approval-Id/-Token
    Gw->>St: verify token against stored request
    Gw->>Gw: Rego: allow
    Gw-->>Ag: tool result (redacted)
```

The token is `v1.<exp>.<hmac>` over `id|agent|tool|argHash|exp`, keyed by
`APPROVAL_HMAC_KEY`. Gateway and CLI must share the key; rotation is out of scope
for the POC.

## Observability

Metrics on `:8080/metrics`:

| Metric | Type | Labels |
| --- | --- | --- |
| `mcp_policy_decisions_total` | counter | `decision`, `reason`, `tool`, `agent` |
| `mcp_gateway_request_duration_seconds` | histogram | `tool`, `decision` |
| `mcp_upstream_duration_seconds` | histogram | `tool` |
| `mcp_policy_evaluation_duration_seconds` | histogram | — |
| `mcp_rate_limited_total` | counter | `agent` |
| `mcp_redactions_total` | counter | `tool` |
| `mcp_approvals_pending` | gauge | — |
| `mcp_policy_eval_errors_total` | counter | — |

Traces are exported over OTLP/HTTP when `OTEL_EXPORTER_OTLP_ENDPOINT` is set
(otherwise the no-op provider is used). The compose stack includes Jaeger,
Prometheus, and Grafana with the dashboard pre-provisioned from
`deploy/grafana/mcp-policy-gateway.json` (8 panels).

## Repository layout

```
cmd/gateway/            HTTP + stdio ingress, wiring
cmd/approve/            operator CLI (list / show / yes / no)
cmd/demo-mcp-server/    fake k8s+vault MCP server used by the demo
internal/gateway/       policy pipeline shared by both transports
internal/policy/        OPA/rego loader + typed decision
internal/approval/      pending requests, HMAC tokens, validation
internal/ratelimit/     per-agent token bucket
internal/redact/        recursive redaction by key and pattern
internal/telemetry/     Prometheus registry, OTLP setup
internal/upstream/      MCP JSON-RPC client
policies/               mcp.rego + mcp_test.rego (opa test)
demo/                   agent.py + run.sh (what `make demo` runs)
deploy/                 Dockerfile, compose, Prometheus, Grafana
```

## Running it

### Prerequisites (inside WSL2 / Linux, not PowerShell)

On Windows 11, run everything from a WSL2 Ubuntu terminal. This is not stylistic:
`make` from PowerShell or cmd runs recipes through `cmd.exe` even with
`SHELL := bash`, so the build dies on the first recipe (`mkdir -p`). The Makefile
detects that and stops with an explicit message. A Go toolchain installed on
Windows is not used by this path.

- **Go 1.23+, on PATH in the shell you run `make` from.** Check with `go version`
  in the WSL terminal. Ubuntu's `golang-go` package is usually too old; if Go is
  missing, install the tarball:

```bash
curl -fsSLo /tmp/go.tgz https://go.dev/dl/go1.23.4.linux-amd64.tar.gz
sudo tar -C /usr/local -xzf /tmp/go.tgz
echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc
echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.profile
```

  Both lines matter. Your interactive terminal reads `~/.bashrc`; `wsl -e bash -lc
  ...` reads `~/.profile`, and Ubuntu's `.bashrc` returns early for non-interactive
  shells. With the export only in `~/.bashrc`, `go version` works in the terminal
  while `wsl -e bash -lc 'go version'` reports `go: command not found`.

- **GNU make, bash, Python 3.9+, curl** — all present in a stock Ubuntu WSL image.
- **OPA CLI** only for `make opa-test`:
  `sudo curl -fsSLo /usr/local/bin/opa https://openpolicyagent.org/downloads/v1.0.0/opa_linux_amd64_static && sudo chmod +x /usr/local/bin/opa`

Without Go the demo stops at the first build with `go: command not found`.

### Run it

```bash
cd mcp-policy-gateway
make demo
```

There is no `go mod tidy` step: `go.sum` is not committed, and `build` runs
`go mod tidy` itself when the file is missing. The first run downloads modules
(about 20 s here) and compiles the OPA dependency; later runs take a few seconds.

`make demo` builds the three binaries, starts the demo MCP server and the
gateway, runs the scripted agent, then prints the audit log, the Prometheus
counters, and any approvals still pending. It exits non-zero if any assertion
fails.

Ports 8080 (gateway) and 9100 (MCP server) must be free. Override them with
`GATEWAY_PORT=18080 MCP_PORT=19100 make demo`.

Verified on Ubuntu 22.04 (WSL2), 2026-11-01: `make demo` → 14/14 checks passed
with Go 1.23.4 and Go 1.27.3, from the Linux filesystem and from `/mnt/c/...`;
`go vet ./...`, `go test ./...` and `opa test policies` (17/17) green.

Expected shape of the audit output (one line per decision, values illustrative):

```
allow            tool=k8s_get_pods                     reason=allowed
approval_required tool=k8s_delete_pod                  reason=approval_required
allow            tool=k8s_delete_pod                   reason=allowed
deny             tool=k8s_delete_pod                   reason=approval_invalid
deny             tool=k8s_delete_pod                   reason=protected_namespace
deny             tool=k8s_create_clusterrolebinding    reason=privilege_escalation_blocked
allow            tool=vault_read_secret                reason=allowed
rate_limited     tool=k8s_list_deployments             reason=rate_limited
```

### What the demo proves

| Step | Assertion |
| --- | --- |
| 01–02 | `initialize` and `tools/list` are proxied unchanged |
| 03 | a read-only tool is allowed |
| 03 | the tool result carries a prompt injection (the agent acts on it in 09) |
| 04 | a delete is held with `-32002` and an approval id |
| 05–06 | the CLI issues a token and the same call then executes |
| 07 | the token is rejected for different arguments (`approval_invalid`) |
| 08 | `kube-system` is denied, and **no approval is offered** |
| 09 | the injected `k8s_create_clusterrolebinding` is denied |
| 10 | Vault secrets never reach the agent; redaction markers do |
| 11 | the agent is rate limited after exhausting its budget |

### Full stack with dashboards

```bash
make up      # gateway + demo MCP server + Prometheus + Grafana + Jaeger
# Grafana    http://localhost:3000  (anonymous admin, dashboard "MCP Policy Gateway")
# Prometheus http://localhost:9090
# Jaeger     http://localhost:16686
make down
```

Drive traffic through the containerised gateway with the same agent:

```bash
GATEWAY_URL=http://127.0.0.1:8080/mcp APPROVE_BIN=./bin/mcp-gateway-approve \
STATE_DIR=./state/approvals python demo/agent.py
```

### Stdio mode

```bash
./bin/mcp-gateway stdio -agent-id claude-desktop -upstream http://127.0.0.1:9100/mcp
```

Reads newline-delimited JSON-RPC on stdin, writes responses on stdout, logs to
stderr. Same policy pipeline, same audit trail.

## Tests

```bash
go test ./...          # policy, approval tokens, redaction, handler paths
make opa-test          # opa test policies -v
make vet
```

The Rego suite covers allow/deny/hold for read, write, delete, protected
namespace, escalation, unknown tool, rate limit, invalid token, rejected
approval, and the "hard denies are never held" property. The Go suite covers
token binding (other arguments, other agent, tampering), expiry, path traversal
in approval ids, redaction of both marked fields and pattern matches, the hold
path, and the rate-limit code path. CI runs `go vet`, `go test -race`,
`opa test`, and then `make demo` as the end-to-end gate.

## Limitations

Honest list of what this POC does not do:

- **Identity is a header.** `X-Agent-Id` is trusted, so any caller can claim any
  identity. There is no authentication of the agent at all.
- **Only `tools/call` is policed.** `tools/list`, `resources/read`, `prompts/get`
  and sampling are proxied blindly. Tool-description poisoning is not addressed.
- **Approvals are reusable until expiry.** A token is bound to the arguments, but
  the same token can be replayed for the same call within its TTL. No nonce, no
  single-use guarantee.
- **The approve CLI wants flags before the id.** Go's `flag` package stops at the
  first non-flag argument, so the supported order is
  `mcp-gateway-approve yes --state-dir DIR --approver NAME <id>`. `demo/agent.py`
  passes the id first, which means the demo runs with the CLI defaults
  (`./state/approvals`, `$USER`); `demo/run.sh` keeps the working directory and
  the state directory aligned so those defaults are the right ones.
- **Local state.** Approvals live in a directory on disk; the rate limiter is
  per-process memory. Neither survives a restart or scales beyond one replica.
- **No streaming.** JSON responses only; MCP SSE/streaming and server-initiated
  messages are not proxied.
- **Redaction is heuristic.** Key-name matching plus regexes, no data-flow
  labels, no entropy detection. It will miss secrets that look like ordinary text
  and can over-redact innocuous fields whose names contain "token".
- **One upstream per instance.** Routing by server name is not implemented.
- **Audit log is plain JSON lines.** No hash chaining, no tamper evidence, no
  retention policy.

## What I would do in production

1. **Authenticate the caller.** Replace the header with mTLS/SPIFFE workload
   identity or a short-lived OIDC token, and derive the agent identity from the
   certificate rather than a claim the client controls. Deny anonymous callers.
2. **Signed policy bundles from a bundle server.** Keep `opa test` in CI, publish
   versioned bundles, and let the gateway poll with signature verification so
   policy rollout does not require a redeploy. Log every decision document to a
   SIEM for retroactive analysis.
3. **One-time, four-eyes approvals.** Nonce per approval, single use, short TTL,
   a second approver for cluster-scoped or data-exporting tools, and an approval
   UI that shows the exact arguments and a diff/preview of the effect. Approval
   requests go to Slack/PagerDuty with the request bound to the requesting agent
   session.
4. **Police the whole MCP surface, not just tool calls.** Validate `tools/list`
   against a pinned manifest (tool poisoning), authorize `resources/read` and
   `prompts/get`, and validate tool arguments against JSON Schema in Rego before
   forwarding.
5. **Constraint-level policy.** Beyond "delete needs approval": allowed
   namespaces per agent, allowed image registries, max replica counts, label
   requirements, and deny-by-default for any tool whose schema changed since the
   last approval.
6. **Real DLP for results.** Combine the policy key list with entropy detection
   and per-server field labels, and block egress of tool *arguments* that contain
   secrets — the current gateway only inspects results.
7. **Make it stateful and HA.** Move approvals and rate limits to Postgres/Redis
   with transactional single-use semantics, run 3 replicas behind a load
   balancer, add circuit breakers and per-upstream timeouts, and support SSE
   streaming passthrough.
8. **Operational guardrails.** SLOs on decision latency, alerts on deny-rate
   spikes and approval backlog age, a hash-chained append-only audit log,
   read-only root filesystem, non-root, network policies, SBOM and signed images.
9. **Test the policy like code.** Golden decision tests per tool, fuzzing the
   proxy against malformed JSON-RPC, replay tests for approval tokens, and an e2e
   suite in `kind` against a real Kubernetes MCP server.
10. **Multi-tenancy.** Per-tenant bundles and quotas, and a clear answer to "which
    policy version was in force when this call was allowed".

## Resume bullets

Each number below is observable from `make demo` output or `GET /metrics`; no
metric is estimated.

- Built a single-binary Go gateway that enforces a Rego policy bundle on every
  MCP tool call across HTTP and stdio transports; `make demo` asserts 14
  end-to-end checks over 11 scripted tool calls, covering 5 distinct deny paths
  and 7 machine-readable deny reason codes.
- Implemented human-in-the-loop approval with HMAC tokens bound to agent, tool
  and a SHA-256 hash of the arguments, so every replay in the suite (different
  arguments, different agent, tampered token) is rejected with
  `approval_invalid`.
- Moved secret redaction into policy: the bundle publishes 17 sensitive key names
  and 6 value patterns, and the gateway strips them from every tool result, with
  `mcp_redactions_total` exposing the per-tool count for alerting.
- Instrumented all decision paths with 8 Prometheus metrics and OTel spans, and
  provisioned an 8-panel Grafana dashboard, making allow/deny/hold rates and Rego
  p95 latency visible without reading logs.

## Notes

- `go.sum` is intentionally absent; `make build` (and therefore `make demo`)
  runs `go mod tidy` when it is missing. CI resolves it explicitly.
- OPA is pinned to `v1.0.0` and used through `github.com/open-policy-agent/opa/rego`.
  If your OPA version only exposes the `v1` package path, change that single
  import in `internal/policy/policy.go`.
- The demo agent calls no LLM. `LLM_BASE_URL` / `LLM_API_KEY` / `LLM_MODEL` are
  read by the intended successor (a model-driven agent speaking MCP through this
  gateway) and are listed in `.env.example`; swapping the scripted agent for a
  real one does not change the gateway contract.
