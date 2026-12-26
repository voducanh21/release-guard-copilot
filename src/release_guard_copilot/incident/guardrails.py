"""Strict evidence-based guardrail engine for incident triage proposals."""

from __future__ import annotations

from release_guard_copilot.incident.models import (
    ActionType,
    GuardrailViolation,
    IncidentBundle,
    TriageProposal,
    TriageReport,
    TriageVerdict,
)
from release_guard_copilot.incident.sanitizer import contains_potential_secret
from release_guard_copilot.release.models import DecisionStatus
from release_guard_copilot.release.store import ReleaseState, ReleaseStore

_VERIFIED_ROLLBACK_STATES = frozenset(
    {ReleaseState.APPROVED, ReleaseState.RELEASED, ReleaseState.SUPERSEDED}
)


def _check_citations(
    *,
    citations: tuple[str, ...],
    valid_ids: frozenset[str],
    context: str,
    violations: list[GuardrailViolation],
) -> None:
    if not citations:
        violations.append(
            GuardrailViolation(
                code="MISSING_CITATIONS",
                message=f"{context} must cite at least one valid evidence_id",
                details={"context": context},
            )
        )
        return
    unknown = [cid for cid in citations if cid not in valid_ids]
    if unknown:
        violations.append(
            GuardrailViolation(
                code="UNKNOWN_CITATION",
                message=f"{context} cites unknown evidence_id(s): {unknown}",
                details={"context": context, "unknown_citations": unknown},
            )
        )


def _verify_rollback_target(
    *,
    target_release_id: str | None,
    target_digest: str | None,
    bundle: IncidentBundle,
    store: ReleaseStore | None,
    violations: list[GuardrailViolation],
) -> None:
    if bundle.active_release is None:
        violations.append(
            GuardrailViolation(
                code="ROLLBACK_REQUIRES_ACTIVE_RELEASE",
                message="ROLLBACK recommended without an active RELEASED artifact",
            )
        )
        return

    if not target_release_id or not target_digest:
        violations.append(
            GuardrailViolation(
                code="UNVERIFIED_ROLLBACK_TARGET",
                message="ROLLBACK action must specify both target_release_id and target_digest",
            )
        )
        return

    if target_release_id == bundle.active_release.release_id:
        violations.append(
            GuardrailViolation(
                code="UNVERIFIED_ROLLBACK_TARGET",
                message="ROLLBACK target_release_id cannot equal the currently active release",
                details={"target_release_id": target_release_id},
            )
        )
        return

    if store is not None:
        record = store.get(target_release_id)
        if (
            record is None
            or record.artifact.repository != bundle.repository
            or record.state not in _VERIFIED_ROLLBACK_STATES
            or record.decision is None
            or record.decision.decision is not DecisionStatus.APPROVED
            or record.artifact.digest != target_digest
            or record.decision.artifact.digest != target_digest
        ):
            violations.append(
                GuardrailViolation(
                    code="UNVERIFIED_ROLLBACK_TARGET",
                    message=(
                        f"ROLLBACK target {target_release_id!r} ({target_digest}) is not a "
                        "previously verified, non-revoked release in the audit store"
                    ),
                    details={
                        "target_release_id": target_release_id,
                        "target_digest": target_digest,
                    },
                )
            )
        return

    candidate = bundle.rollback_candidate
    if (
        candidate is None
        or candidate.release_id != target_release_id
        or candidate.digest != target_digest
    ):
        violations.append(
            GuardrailViolation(
                code="UNVERIFIED_ROLLBACK_TARGET",
                message=(
                    f"ROLLBACK target {target_release_id!r} does not match the correlated "
                    "verified rollback candidate"
                ),
                details={
                    "target_release_id": target_release_id,
                    "target_digest": target_digest,
                },
            )
        )


def validate_triage_proposal(
    proposal: TriageProposal,
    bundle: IncidentBundle,
    *,
    store: ReleaseStore | None = None,
) -> TriageReport:
    """Deterministically validate an advisor proposal against strict evidence guardrails.

    Any guardrail violation fails closed to TriageVerdict.GUARDRAIL_REJECTED and strips
    all unverified hypotheses and actions from the returned report.
    """
    violations: list[GuardrailViolation] = []
    valid_ids = bundle.evidence_ids

    if (bundle.telemetry_stale or bundle.insufficient_traffic) and proposal.verdict == "TRIAGED":
        violations.append(
            GuardrailViolation(
                code="STALE_OR_INSUFFICIENT_TELEMETRY",
                message=(
                    "Advisor must abstain with INSUFFICIENT_EVIDENCE when telemetry is stale "
                    "or below minimum request threshold"
                ),
                details={
                    "telemetry_stale": bundle.telemetry_stale,
                    "insufficient_traffic": bundle.insufficient_traffic,
                },
            )
        )

    if proposal.verdict == "TRIAGED" and bundle.slo_breaches and not proposal.hypotheses:
        violations.append(
            GuardrailViolation(
                code="MISSING_HYPOTHESES",
                message="TRIAGED verdict with active SLO breaches must include >= 1 hypothesis",
            )
        )

    texts_to_scan: list[tuple[str, str]] = [("proposal.summary", proposal.summary)]

    for idx, hypothesis in enumerate(proposal.hypotheses):
        context = f"hypothesis[{idx}]"
        _check_citations(
            citations=hypothesis.citations,
            valid_ids=valid_ids,
            context=context,
            violations=violations,
        )
        texts_to_scan.append((f"{context}.title", hypothesis.title))
        texts_to_scan.append((f"{context}.summary", hypothesis.summary))

    for idx, action in enumerate(proposal.recommended_actions):
        context = f"action[{idx}]"
        _check_citations(
            citations=action.citations,
            valid_ids=valid_ids,
            context=context,
            violations=violations,
        )
        if action.executed:
            violations.append(
                GuardrailViolation(
                    code="AUTO_EXECUTION_FORBIDDEN",
                    message=f"{context} claims executed=True; incident co-pilot is read-only",
                    details={"context": context, "action_type": action.action_type.value},
                )
            )
        if action.action_type is ActionType.ROLLBACK:
            if not action.requires_human_approval:
                violations.append(
                    GuardrailViolation(
                        code="HUMAN_APPROVAL_REQUIRED",
                        message=f"{context} ROLLBACK must set requires_human_approval=True",
                        details={"context": context},
                    )
                )
            _verify_rollback_target(
                target_release_id=action.target_release_id,
                target_digest=action.target_digest,
                bundle=bundle,
                store=store,
                violations=violations,
            )

        texts_to_scan.append((f"{context}.summary", action.summary))
        if action.suggested_command:
            texts_to_scan.append((f"{context}.suggested_command", action.suggested_command))

    for field_name, text in texts_to_scan:
        if contains_potential_secret(text):
            violations.append(
                GuardrailViolation(
                    code="SECRET_LEAK_DETECTED",
                    message=f"Potential credential or secret detected in {field_name}",
                    details={"field": field_name},
                )
            )

    if violations:
        return TriageReport(
            incident_id=bundle.incident_id,
            service=bundle.service,
            repository=bundle.repository,
            evaluated_at=bundle.evaluated_at,
            advisor_name=proposal.advisor_name,
            verdict=TriageVerdict.GUARDRAIL_REJECTED,
            severity=proposal.severity,
            summary=(
                f"Triage proposal rejected by evidence guardrails ({len(violations)} violation(s))."
            ),
            hypotheses=(),
            recommended_actions=(),
            evidence_items=bundle.evidence_items,
            guardrail_violations=tuple(violations),
            human_approval_required=True,
        )

    return TriageReport(
        incident_id=bundle.incident_id,
        service=bundle.service,
        repository=bundle.repository,
        evaluated_at=bundle.evaluated_at,
        advisor_name=proposal.advisor_name,
        verdict=TriageVerdict(proposal.verdict),
        severity=proposal.severity,
        summary=proposal.summary,
        hypotheses=proposal.hypotheses,
        recommended_actions=proposal.recommended_actions,
        evidence_items=bundle.evidence_items,
        guardrail_violations=(),
        human_approval_required=True,
    )
