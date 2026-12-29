#!/usr/bin/env bash
# Read-only canary health verification and deterministic rollback triage runbook.
# This script NEVER mutates cluster or release state automatically; if an SLO
# breach is detected, it outputs an evidence-cited TriageReport and exits non-zero
# so a human operator can review and approve the suggested rollback command.
set -euo pipefail

CANARY_URL="${CANARY_URL:-http://127.0.0.1:8000}"
SAMPLES="${SAMPLES:-10}"
SLO_POLICY="${SLO_POLICY:-policies/slo-policy.json}"
RELEASE_STORE="${RELEASE_STORE:-}"
OUT_DIR="${OUT_DIR:-/tmp/release-guard-canary}"

mkdir -p "${OUT_DIR}"
TELEMETRY_FILE="${OUT_DIR}/canary-telemetry.json"
TRIAGE_FILE="${OUT_DIR}/canary-triage-report.json"

echo "[canary-check] Probing canary endpoint: ${CANARY_URL} (samples=${SAMPLES})"
uv run release-guard probe \
  --base-url "${CANARY_URL}" \
  --samples "${SAMPLES}" \
  --out "${TELEMETRY_FILE}" >/dev/null

TRIAGE_ARGS=(
  triage
  --telemetry "${TELEMETRY_FILE}"
  --slo "${SLO_POLICY}"
  --out "${TRIAGE_FILE}"
)
if [[ -n "${RELEASE_STORE}" ]]; then
  TRIAGE_ARGS+=(--store "${RELEASE_STORE}")
fi

echo "[canary-check] Running evidence-grounded triage..."
uv run release-guard "${TRIAGE_ARGS[@]}" >/dev/null

uv run python - "${TRIAGE_FILE}" <<'PY'
import json
import sys
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
verdict = report["verdict"]
severity = report["severity"]
actions = report.get("recommended_actions", [])

print(f"[canary-check] verdict={verdict} severity={severity}")
print(f"[canary-check] summary={report['summary']}")

if verdict == "GUARDRAIL_REJECTED":
    print("[canary-check] FAIL: Triage report rejected by evidence guardrails.", file=sys.stderr)
    sys.exit(1)

rollback_actions = [a for a in actions if a.get("action_type") == "ROLLBACK"]
if rollback_actions:
    action = rollback_actions[0]
    print("[canary-check] FAIL: SLO breach requires human-approved rollback.", file=sys.stderr)
    print(f"[canary-check] Verified rollback target: {action.get('target_release_id')} ({action.get('target_digest')})", file=sys.stderr)
    if action.get("suggested_command"):
        print(f"[canary-check] Suggested command (run after human review): {action['suggested_command']}", file=sys.stderr)
    sys.exit(1)

if severity in {"HIGH", "CRITICAL"}:
    print("[canary-check] FAIL: High/Critical severity detected; halt canary promotion.", file=sys.stderr)
    sys.exit(1)

print("[canary-check] PASS: Canary is healthy within SLO policy.")
PY
