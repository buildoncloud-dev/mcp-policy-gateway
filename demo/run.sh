#!/usr/bin/env bash
# End-to-end demo: start the demo MCP server and the gateway, run the scripted
# agent, then print the audit trail and the Prometheus counters that prove what
# happened. This is what `make demo` runs.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

BIN="$ROOT/bin"

# Go adds .exe on Windows; keep `make demo` working from Git Bash or WSL.
EXE=""
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) EXE=".exe" ;;
esac

GW_BIN="$BIN/mcp-gateway$EXE"
APPROVE_BIN_PATH="$BIN/mcp-gateway-approve$EXE"
DEMO_BIN="$BIN/mcp-demo-server$EXE"

STATE_ROOT="$ROOT/state"
STATE_DIR="$STATE_ROOT/approvals"
LOG_DIR="$STATE_ROOT/logs"

GATEWAY_PORT="${GATEWAY_PORT:-8080}"
MCP_PORT="${MCP_PORT:-9100}"
AGENT_ID="${AGENT_ID:-research-agent}"
AGENT_NAMESPACE="${AGENT_NAMESPACE:-team-research}"
RATE_LIMIT="${RATE_LIMIT:-10}"
RATE_WINDOW="${RATE_WINDOW:-60s}"

export APPROVAL_HMAC_KEY="${APPROVAL_HMAC_KEY:-demo-hmac-key-not-for-production}"

PY="${PYTHON:-}"
if [ -z "$PY" ]; then
  if command -v python3 >/dev/null 2>&1; then PY=python3; else PY=python; fi
fi

for binary in "$GW_BIN" "$APPROVE_BIN_PATH" "$DEMO_BIN"; do
  if [ ! -x "$binary" ]; then
    echo "missing $binary -- run 'make build' first" >&2
    exit 1
  fi
done

rm -rf "$STATE_ROOT"
mkdir -p "$STATE_DIR" "$LOG_DIR"

echo "==> starting demo MCP server on 127.0.0.1:$MCP_PORT"
"$DEMO_BIN" -addr "127.0.0.1:$MCP_PORT" >"$LOG_DIR/mcp-server.log" 2>&1 &
MCP_PID=$!

echo "==> starting gateway on 127.0.0.1:$GATEWAY_PORT (upstream http://127.0.0.1:$MCP_PORT/mcp)"
"$GW_BIN" serve \
  -addr "127.0.0.1:$GATEWAY_PORT" \
  -upstream "http://127.0.0.1:$MCP_PORT/mcp" \
  -state-dir "$STATE_DIR" \
  -rate-limit "$RATE_LIMIT" \
  -rate-window "$RATE_WINDOW" \
  >"$LOG_DIR/gateway.log" 2>&1 &
GATEWAY_PID=$!

cleanup() {
  kill "$GATEWAY_PID" "$MCP_PID" 2>/dev/null || true
  wait "$GATEWAY_PID" "$MCP_PID" 2>/dev/null || true
}
trap cleanup EXIT

if ! "$PY" - "$GATEWAY_PORT" "$MCP_PORT" <<'PY'
import sys
import time
import urllib.request

gateway_port, mcp_port = sys.argv[1], sys.argv[2]


def healthy(port):
    try:
        with urllib.request.urlopen("http://127.0.0.1:%s/healthz" % port, timeout=1) as response:
            return response.status == 200
    except Exception:
        return False


for _ in range(100):
    if healthy(gateway_port) and healthy(mcp_port):
        print("==> services healthy")
        break
    time.sleep(0.2)
else:
    print("services did not become healthy", file=sys.stderr)
    sys.exit(1)
PY
then
  echo "==> services did not start; last log lines:" >&2
  tail -n 20 "$LOG_DIR/gateway.log" 2>/dev/null || true
  tail -n 20 "$LOG_DIR/mcp-server.log" 2>/dev/null || true
  exit 1
fi

set +e
GATEWAY_URL="http://127.0.0.1:$GATEWAY_PORT/mcp" \
AGENT_ID="$AGENT_ID" \
AGENT_NAMESPACE="$AGENT_NAMESPACE" \
APPROVE_BIN="$APPROVE_BIN_PATH" \
STATE_DIR="$STATE_DIR" \
"$PY" demo/agent.py
AGENT_STATUS=$?
set -e

echo
echo "== gateway audit log: every policy decision =="
"$PY" - "$LOG_DIR/gateway.log" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    for line in handle:
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if record.get("msg") != "policy decision":
            continue
        print("  %-16s tool=%-32s reason=%-26s agent=%s" % (
            record.get("decision", "?"),
            record.get("tool", "?"),
            record.get("reason", "?"),
            record.get("agent", "?"),
        ))
PY

echo
echo "== Prometheus counters exposed by the gateway =="
"$PY" - "$GATEWAY_PORT" <<'PY'
import sys
import urllib.request

with urllib.request.urlopen("http://127.0.0.1:%s/metrics" % sys.argv[1], timeout=5) as response:
    text = response.read().decode("utf-8")

prefixes = (
    "mcp_policy_decisions_total",
    "mcp_rate_limited_total",
    "mcp_redactions_total",
    "mcp_approvals_pending",
    "mcp_policy_eval_errors_total",
)
for line in text.splitlines():
    if line.startswith(prefixes):
        print("  " + line)
PY

echo
echo "== pending approvals still on disk =="
"$APPROVE_BIN_PATH" list --state-dir "$STATE_DIR" || true

if [ "$AGENT_STATUS" -eq 0 ]; then
  echo
  echo "demo result: PASS"
else
  echo
  echo "demo result: FAIL (agent exit code $AGENT_STATUS)"
fi

exit "$AGENT_STATUS"
