# Evidence-Based AI Incident Co-Pilot Specification

This document describes the Milestone 3 incident triage architecture, evidence-grounding guardrails, prompt-injection & secret-redaction controls, and human-in-the-loop remediation contract.

---

## 1. Safety Principles (Read-Only & Fail-Closed)

1. **Strictly Read-Only**: The incident co-pilot only reads telemetry snapshots and the Milestone 2 release audit log (`releases.jsonl`). It never mutates releases, never triggers rollbacks, and never alters production state.
2. **Mandatory Evidence Citations**: Every `TriageHypothesis` and `RecommendedAction` must cite at least one valid `evidence_id` (`EV-*`) present in the correlated `IncidentBundle`.
3. **Immutable Rollback Target Verification**: Any `ROLLBACK` recommendation must specify a `target_release_id` and `target_digest` matching a previously verified, non-revoked release (`APPROVED`, `RELEASED`, or `SUPERSEDED`) in the Milestone 2 `ReleaseStore`.
4. **Human Approval Mandatory**: All mutating recommendations (`ROLLBACK`) require `requires_human_approval=True` and `executed=False`, emitting an explicit `release-guard rollback` command for a human operator to review and execute.
5. **Explicit Abstention**: When telemetry is stale (`max_telemetry_age_minutes`) or below `min_requests_for_triage`, the advisor must abstain with `INSUFFICIENT_EVIDENCE` rather than speculate.
6. **Secret & Prompt-Injection Hygiene**: Log excerpts are redacted (`[REDACTED]`), control-character-stripped, and length-bounded before correlation or LLM prompting. Untrusted evidence is wrapped in `<UNTRUSTED_EVIDENCE_DATA>` delimiters, and final reports are scanned for credential leaks.

---

## 2. Guardrail Violation Codes

If any check fails in `validate_triage_proposal(...)`, the report fails closed to `verdict = GUARDRAIL_REJECTED`, clears all unverified hypotheses/actions, and exits with code `1` in the CLI:

| Code | Trigger Condition |
| --- | --- |
| `MISSING_CITATIONS` | A hypothesis or action omits `citations`. |
| `UNKNOWN_CITATION` | A hypothesis or action cites an `evidence_id` not present in `IncidentBundle`. |
| `AUTO_EXECUTION_FORBIDDEN` | Any action reports `executed=True`. |
| `HUMAN_APPROVAL_REQUIRED` | A `ROLLBACK` action sets `requires_human_approval=False`. |
| `ROLLBACK_REQUIRES_ACTIVE_RELEASE` | `ROLLBACK` recommended when no active `RELEASED` artifact exists. |
| `UNVERIFIED_ROLLBACK_TARGET` | Rollback target release/digest is missing, equals the active release, was `EVALUATED_REJECTED`/`REVOKED`, or mismatches the audit store digest. |
| `STALE_OR_INSUFFICIENT_TELEMETRY` | Advisor returned `TRIAGED` despite stale or low-traffic telemetry. |
| `MISSING_HYPOTHESES` | Advisor returned `TRIAGED` with active SLO breaches but zero hypotheses. |
| `SECRET_LEAK_DETECTED` | Potential token/credential pattern detected in proposal summary, hypotheses, or actions. |

---

## 3. SLO Policy Schema (`policies/slo-policy.json`)

| Field | Default | Meaning |
| --- | --- | --- |
| `max_error_5xx_rate` | `0.01` | Maximum tolerated HTTP 5xx ratio (`0.0` to `1.0`). |
| `max_p95_latency_ms` | `200.0` | Maximum tolerated p95 latency in milliseconds. |
| `min_requests_for_triage` | `5` | Minimum request volume before attributing SLO breaches. |
| `recent_release_window_minutes` | `120` | Window within which an active release is flagged `released_recently=True`. |
| `max_telemetry_age_minutes` | `60` | Maximum age of `window_end` before telemetry is considered stale. |

---

## 4. Optional Opt-In LLM Advisor Configuration

By default, `release-guard triage` runs `DeterministicRuleAdvisor` (100% offline, zero external API calls). To opt into the REST LLM advisor (`--advisor llm`), configure HTTPS credentials via environment variables (never hardcode keys):

| Variable | Required | Notes |
| --- | --- | --- |
| `COPILOT_LLM_PROVIDER` | Yes | `openai` or `gemini`. |
| `COPILOT_LLM_MODEL` | Yes | Model identifier (e.g., `gemini-2.5-flash`, `gpt-4o-mini`). |
| `COPILOT_LLM_API_KEY` | Yes | Masked via Pydantic `SecretStr`; never logged or echoed. |
| `COPILOT_LLM_BASE_URL` | Optional | Must use `https://` scheme; defaults to official provider endpoint. |
| `COPILOT_LLM_TIMEOUT_SECONDS` | Optional | Request timeout in seconds (default `15`, max `60`). |

All LLM responses are parsed strictly into `TriageProposal` and verified by the same deterministic `validate_triage_proposal(...)` guardrail engine before any output is accepted.
