"""Read-only correlation of service telemetry with Milestone 2 release audit records."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from release_guard_copilot.incident.models import (
    EvidenceItem,
    EvidenceSource,
    IncidentBundle,
    ReleaseRefSummary,
    SloPolicy,
    TelemetrySnapshot,
)
from release_guard_copilot.incident.sanitizer import sanitize_log_excerpts
from release_guard_copilot.release.models import DecisionStatus
from release_guard_copilot.release.parsers import sha256_bytes
from release_guard_copilot.release.store import ReleaseRecord, ReleaseState, ReleaseStore

_ROLLBACK_ELIGIBLE_STATES = frozenset(
    {ReleaseState.SUPERSEDED, ReleaseState.APPROVED, ReleaseState.RELEASED}
)


def load_slo_policy(path: Path) -> SloPolicy:
    """Load and validate an SloPolicy JSON file."""
    return SloPolicy.model_validate_json(path.read_text(encoding="utf-8"))


def _hash_payload(payload: dict[str, object]) -> str:
    encoded = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return sha256_bytes(encoded)


def _to_summary(record: ReleaseRecord) -> ReleaseRefSummary:
    return ReleaseRefSummary(
        release_id=record.release_id,
        repository=record.artifact.repository,
        digest=record.artifact.digest,
        git_commit=record.artifact.git_commit,
        state=record.state,
        updated_at=record.updated_at.astimezone(UTC),
        tag=record.artifact.tag,
    )


def _is_verified_rollback_candidate(record: ReleaseRecord) -> bool:
    return (
        record.state in _ROLLBACK_ELIGIBLE_STATES
        and record.decision is not None
        and record.decision.decision is DecisionStatus.APPROVED
        and record.decision.artifact.digest == record.artifact.digest
    )


def build_incident_bundle(
    *,
    telemetry: TelemetrySnapshot,
    store: ReleaseStore | None,
    slo_policy: SloPolicy,
    now: datetime,
    incident_id: str | None = None,
) -> IncidentBundle:
    """Build an immutable, sanitized, hash-anchored IncidentBundle (strictly read-only)."""
    if now.tzinfo is None:
        raise ValueError("Evaluation clock 'now' must be timezone-aware")
    now_utc = now.astimezone(UTC)

    sanitized_logs = sanitize_log_excerpts(telemetry.log_excerpts)
    sanitized_telemetry = telemetry.model_copy(update={"log_excerpts": sanitized_logs})

    resolved_incident_id = (
        incident_id
        if incident_id is not None and incident_id.strip()
        else f"INC-{now_utc.strftime('%Y%m%dT%H%M%SZ')}"
    )

    telemetry_age = now_utc - sanitized_telemetry.window_end.astimezone(UTC)
    telemetry_stale = telemetry_age > timedelta(minutes=slo_policy.max_telemetry_age_minutes)
    insufficient_traffic = (
        sanitized_telemetry.total_requests < slo_policy.min_requests_for_triage
        and sanitized_telemetry.healthz_ok
    )

    breaches: list[str] = []
    if not sanitized_telemetry.healthz_ok:
        breaches.append("HEALTHZ_FAILED")
    if (
        sanitized_telemetry.total_requests >= slo_policy.min_requests_for_triage
        and sanitized_telemetry.error_5xx_rate > slo_policy.max_error_5xx_rate
    ):
        breaches.append("ERROR_5XX_RATE_BREACH")
    if (
        sanitized_telemetry.total_requests >= slo_policy.min_requests_for_triage
        and sanitized_telemetry.p95_ms > slo_policy.max_p95_latency_ms
    ):
        breaches.append("P95_LATENCY_BREACH")

    evidence_items: list[EvidenceItem] = []

    tel_details: dict[str, object] = {
        "total_requests": sanitized_telemetry.total_requests,
        "error_5xx_count": sanitized_telemetry.error_5xx_count,
        "error_5xx_rate": round(sanitized_telemetry.error_5xx_rate, 4),
        "p50_ms": sanitized_telemetry.p50_ms,
        "p95_ms": sanitized_telemetry.p95_ms,
        "p99_ms": sanitized_telemetry.p99_ms,
        "healthz_ok": sanitized_telemetry.healthz_ok,
        "slo_breaches": breaches,
        "window_start": sanitized_telemetry.window_start.astimezone(UTC).isoformat(),
        "window_end": sanitized_telemetry.window_end.astimezone(UTC).isoformat(),
    }
    evidence_items.append(
        EvidenceItem(
            evidence_id="EV-TELEMETRY-01",
            source=EvidenceSource.TELEMETRY,
            timestamp=sanitized_telemetry.window_end.astimezone(UTC),
            summary=(
                f"Service {sanitized_telemetry.service}: {sanitized_telemetry.error_5xx_count}/"
                f"{sanitized_telemetry.total_requests} 5xx "
                f"({sanitized_telemetry.error_5xx_rate:.1%}), "
                f"p95={sanitized_telemetry.p95_ms:.1f}ms, "
                f"healthz_ok={sanitized_telemetry.healthz_ok}"
            ),
            details=tel_details,
            content_sha256=_hash_payload(tel_details),
        )
    )

    for index, line in enumerate(sanitized_logs, start=1):
        log_details: dict[str, object] = {"line": line}
        evidence_items.append(
            EvidenceItem(
                evidence_id=f"EV-LOG-{index:02d}",
                source=EvidenceSource.LOG,
                timestamp=sanitized_telemetry.window_end.astimezone(UTC),
                summary=line,
                details=log_details,
                content_sha256=_hash_payload(log_details),
            )
        )

    active_record: ReleaseRecord | None = None
    rollback_record: ReleaseRecord | None = None

    if store is not None:
        repo_records = [
            rec
            for rec in store.list_latest()
            if rec.artifact.repository == sanitized_telemetry.repository
        ]
        released = [rec for rec in repo_records if rec.state is ReleaseState.RELEASED]
        if released:
            active_record = max(released, key=lambda rec: rec.updated_at)

        candidates = [
            rec
            for rec in repo_records
            if _is_verified_rollback_candidate(rec)
            and (active_record is None or rec.release_id != active_record.release_id)
        ]
        if candidates:
            rollback_record = max(candidates, key=lambda rec: rec.updated_at)

    released_recently = False
    active_summary: ReleaseRefSummary | None = None
    rollback_summary: ReleaseRefSummary | None = None

    if active_record is not None:
        active_summary = _to_summary(active_record)
        release_age = now_utc - active_record.updated_at.astimezone(UTC)
        released_recently = (
            timedelta(0)
            <= release_age
            <= timedelta(minutes=slo_policy.recent_release_window_minutes)
        )
        rel_details: dict[str, object] = {
            "release_id": active_record.release_id,
            "immutable_ref": active_record.artifact.immutable_ref,
            "git_commit": active_record.artifact.git_commit,
            "state": active_record.state.value,
            "updated_at": active_record.updated_at.astimezone(UTC).isoformat(),
            "released_recently": released_recently,
        }
        evidence_items.append(
            EvidenceItem(
                evidence_id="EV-RELEASE-ACTIVE",
                source=EvidenceSource.RELEASE_AUDIT,
                timestamp=active_record.updated_at.astimezone(UTC),
                summary=(
                    f"Active release {active_record.release_id} "
                    f"({active_record.artifact.immutable_ref}, "
                    f"commit {active_record.artifact.git_commit[:12]})"
                ),
                details=rel_details,
                content_sha256=_hash_payload(rel_details),
            )
        )
        if active_record.decision is not None:
            pol_details: dict[str, object] = {
                "policy_version": active_record.decision.policy_version,
                "decision": active_record.decision.decision.value,
                "applied_exceptions": list(active_record.decision.applied_exceptions),
                "evidence_hashes": dict(active_record.decision.evidence_hashes),
            }
            evidence_items.append(
                EvidenceItem(
                    evidence_id="EV-POLICY-ACTIVE",
                    source=EvidenceSource.POLICY_DECISION,
                    timestamp=active_record.decision.evaluated_at.astimezone(UTC),
                    summary=(
                        f"Active release policy decision: {active_record.decision.decision.value} "
                        f"(exceptions={len(active_record.decision.applied_exceptions)})"
                    ),
                    details=pol_details,
                    content_sha256=_hash_payload(pol_details),
                )
            )

    if rollback_record is not None:
        rollback_summary = _to_summary(rollback_record)
        rb_details: dict[str, object] = {
            "release_id": rollback_record.release_id,
            "immutable_ref": rollback_record.artifact.immutable_ref,
            "git_commit": rollback_record.artifact.git_commit,
            "state": rollback_record.state.value,
            "updated_at": rollback_record.updated_at.astimezone(UTC).isoformat(),
        }
        evidence_items.append(
            EvidenceItem(
                evidence_id="EV-RELEASE-ROLLBACK",
                source=EvidenceSource.RELEASE_AUDIT,
                timestamp=rollback_record.updated_at.astimezone(UTC),
                summary=(
                    f"Verified rollback candidate {rollback_record.release_id} "
                    f"({rollback_record.artifact.immutable_ref})"
                ),
                details=rb_details,
                content_sha256=_hash_payload(rb_details),
            )
        )

    return IncidentBundle(
        incident_id=resolved_incident_id,
        service=sanitized_telemetry.service,
        repository=sanitized_telemetry.repository,
        evaluated_at=now_utc,
        telemetry=sanitized_telemetry,
        slo_breaches=tuple(breaches),
        active_release=active_summary,
        rollback_candidate=rollback_summary,
        released_recently=released_recently,
        telemetry_stale=telemetry_stale,
        insufficient_traffic=insufficient_traffic,
        evidence_items=tuple(evidence_items),
    )
