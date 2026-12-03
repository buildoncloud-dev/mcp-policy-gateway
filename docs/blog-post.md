# A policy gate for MCP tool calls

## The problem

An agent wired to a Kubernetes MCP server and a Vault MCP server holds, in practice, cluster-admin and production secrets. The tool list is the attack surface: every tool is a capability, and a prompt injection only has to win once.

Putting the checks inside the agent does not work, because the agent is the component that might be compromised. Putting them in each MCP server means rewriting the same rules per server, in that server's language, with no shared audit trail.

So I built a proxy between the agent and the MCP servers. It sees every `tools/call`, decides whether to allow it, deny it, or stop and ask a human, and writes one audit line per decision. Policies are Rego, evaluated in-process with OPA as a library, inside one Go binary that speaks JSON-RPC over HTTP and newline-delimited JSON-RPC on stdio.

## Design decisions and trade-offs

**Policy is evaluated in-process, not in a sidecar.** OPA is linked in as a library and the Rego bundle is embedded with `go:embed`. One binary, no extra hop, no network failure mode between the proxy and its policy engine. The cost is that changing a rule means rebuilding and redeploying. There is no bundle server, no signed policy, no hot reload. For a proof of concept that is the right trade; for production it is the first thing I would undo.

**One pipeline, two transports.** The HTTP handler and the stdio loop both call the same `Handle(ctx, meta, req)`. Only `tools/call` is policed; `initialize`, `tools/list` and notifications are proxied untouched. That is a deliberate scope cut, and it leaves a real hole: tool descriptions can still be poisoned, and `resources/read` is not authorised at all.

**Three outcomes, not two.** Allow and deny are obvious. The third, "hold for a human", is where most of the design effort went, because it needs state that outlives a request and a way for an operator in another process to release it. Held calls are written as JSON files into a state directory; the CLI flips one and prints a token. No database, no queue. It works because both processes share a filesystem; it stops working at two replicas.

**Approvals are tokens, not flags.** The token is an HMAC over `(approval id, agent id, tool name, sha256(arguments), expiry)`. That binding is the point: an approval granted for "delete pod web-1" is worthless for "delete pod api-2", for a different agent, or after modification. The token is reusable for identical arguments until it expires — no nonce, no single-use guarantee.

**Redaction rules live in the policy, not in Go.** Rego returns 17 sensitive key names and 6 value patterns with every decision; the gateway walks the result tree and applies them. Adding a secret type becomes a policy change, tested like any other rule. The trade-off is that this is pattern matching, not data classification: it will miss a secret that looks like prose and will happily redact a field called `token_count`.

**Budget numbers come from Go, the verdict comes from Rego.** The limiter computes tokens and remaining budget; the policy decides whether that means `rate_limited`, so rate limiting appears in the same audit trail as every other decision. Denied calls are charged, so an agent cannot retry for free.

**Observability is part of the decision path.** Every call emits one JSON log line, eight Prometheus metrics, and an OTel span. A separate audit subsystem could drift from enforcement.

## The bug that mattered

My first version derived the hold from `approval_required`. Then I traced the demo by hand and saw what that meant for a delete in `kube-system`: the call would come back as `-32002` with an approval id, an operator would approve it, and the retry would still be denied, because the namespace rule was absolute.

That wastes a round trip, and worse, it trains the operator: a queue containing requests that cannot succeed teaches approval without reading.

The fix was to stop treating "needs approval" as one thing. The policy now computes two sets. `hard_deny_reasons` covers the allowlist, escalation primitives such as `clusterrolebinding`, protected namespaces, an exhausted budget, and an operator rejection — none of which an approval can rescue. `soft_deny_reasons` covers `approval_required` and `approval_invalid`. The reported reasons are their union, and a separate `hold_for_approval` flag is only true when the hard set is empty, approval is needed, it is not satisfied, and no token was presented. Tests assert that a protected namespace and an escalation primitive are never held.

The fix exposed a second, smaller failure that I only caught by reading the demo output. Enforcement was now correct, but the audit line for the `kube-system` call still said `reason=approval_required`, because the reasons array was sorted alphabetically and `approval_required` sorts before `protected_namespace`. The Grafana panel "denials by reason" would have told the wrong story. I changed the policy to emit hard reasons first, so `reasons[0]` — the value the gateway logs and counts — is the actual cause. The log now reads `protected_namespace` and `privilege_escalation_blocked` where it used to read `approval_required`.

## Results

From `make demo` on Ubuntu 22.04 under WSL2, Go 1.27.3, repository on `/mnt/c`:

- Eleven tool calls: six allowed, one held and then approved, three denied by policy, one rate-limited.
- Fourteen assertions, all passing; the run takes about ten seconds with a warm build cache (2.5 s on the Linux filesystem), after a cold `go mod tidy` of about twenty seconds.
- Five redactions on a single Vault read: two top-level fields, one nested field, an access-key pattern inside a free-text note, and a credential-shaped string inside the text content.
- The token replay is rejected: the same token against a different pod returns `-32003` with `approval_invalid`.
- Seventeen Rego tests and fifteen Go tests, `go vet` clean.

What they do not prove: one process, one agent, loopback networking, a script never varying its behaviour, and too few samples for any tail-latency claim.

## What I would change in production

Replace the `X-Agent-Id` header with workload identity — mTLS with SPIFFE IDs, or a short-lived OIDC token — and deny anonymous callers. Right now any caller can claim any agent, which makes the per-agent budget advisory.

Make approvals single-use and, for cluster-scoped or data-exporting tools, require two approvers. Bind the request to a preview of the effect, not just the argument hash, and give the operator a UI that shows what will change. Move the state out of a directory into Postgres or Redis with transactional semantics so three replicas can share it.

Serve signed policy bundles from a bundle server, log decision documents to a SIEM, and stop rebuilding the binary to change a rule. Police the rest of the surface: pin `tools/list` against a reviewed manifest, authorise `resources/read` and `prompts/get`, and validate tool arguments against JSON Schema before forwarding.

Finally, treat redaction as DLP rather than regexes: entropy detection, field labels from the server, and inspection of tool *arguments* for secret egress — the current gateway only looks at results. And make the audit log append-only and hash-chained, because a log that the gateway can rewrite is not evidence.

What I would keep is the shape: three outcomes, approvals bound to arguments, and redaction rules living in the policy where they are reviewed alongside everything else.
