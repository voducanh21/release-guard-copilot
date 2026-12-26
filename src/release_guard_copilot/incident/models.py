"""Immutable Pydantic v2 models for evidence-grounded incident triage."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from release_guard_copilot.release.models import GitCommitSha, Sha256Digest
from release_guard_copilot.release.store import ReleaseState


class TriageVerdict(StrEnum):
    """Final verdict emitted after guardrail verification."""

    TRIAGED = "TRIAGED"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    GUARDRAIL_REJECTED = "GUARDRAIL_REJECTED"


class IncidentSeverity(StrEnum):
    """Normalized incident severity levels."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"


class ActionType(StrEnum):
    """Supported read-only incident recommendations (never auto-executed)."""

    ROLLBACK = "ROLLBACK"
    INVESTIGATE = "INVESTIGATE"
    VERIFY_HEALTH = "VERIFY_HEALTH"
    ESCALATE = "ESCALATE"


class EvidenceSource(StrEnum):
    """Origin categories for immutable incident evidence items."""

    TELEMETRY = "TELEMETRY"
    LOG = "LOG"
    RELEASE_AUDIT = "RELEASE_AUDIT"
    POLICY_DECISION = "POLICY_DECISION"


class TelemetrySnapshot(BaseModel):
    """Read-only point-in-time service telemetry window."""

    model_config = ConfigDict(frozen=True)

    service: str = Field(min_length=1)
    repository: str = Field(min_length=1)
    window_start: datetime
    window_end: datetime
    total_requests: int = Field(ge=0)
    error_5xx_count: int = Field(ge=0)
    p50_ms: float = Field(ge=0.0)
    p95_ms: float = Field(ge=0.0)
    p99_ms: float = Field(ge=0.0)
    healthz_ok: bool
    log_excerpts: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _validate_snapshot(self) -> TelemetrySnapshot:
        if self.window_start.tzinfo is None or self.window_end.tzinfo is None:
            raise ValueError("TelemetrySnapshot timestamps must be timezone-aware")
        if self.window_end <= self.window_start:
            raise ValueError("TelemetrySnapshot window_end must be strictly after window_start")
        if self.error_5xx_count > self.total_requests:
            raise ValueError("error_5xx_count cannot exceed total_requests")
        return self

    @property
    def error_5xx_rate(self) -> float:
        """Return 5xx error ratio in [0.0, 1.0]."""
        if self.total_requests == 0:
            return 0.0
        return self.error_5xx_count / self.total_requests


class SloPolicy(BaseModel):
    """Declarative SLO thresholds used for deterministic incident correlation."""

    model_config = ConfigDict(frozen=True)

    policy_version: str = "1.0.0"
    max_error_5xx_rate: float = Field(default=0.01, ge=0.0, le=1.0)
    max_p95_latency_ms: float = Field(default=200.0, gt=0.0)
    min_requests_for_triage: int = Field(default=5, ge=1)
    recent_release_window_minutes: int = Field(default=120, ge=1)
    max_telemetry_age_minutes: int = Field(default=60, ge=1)


class EvidenceItem(BaseModel):
    """Single immutable, hash-anchored fact available for citation."""

    model_config = ConfigDict(frozen=True)

    evidence_id: str = Field(min_length=1)
    source: EvidenceSource
    timestamp: datetime
    summary: str = Field(min_length=1)
    details: dict[str, object] = Field(default_factory=dict)
    content_sha256: Sha256Digest


class ReleaseRefSummary(BaseModel):
    """Read-only projection of a Milestone 2 release record."""

    model_config = ConfigDict(frozen=True)

    release_id: str
    repository: str
    digest: Sha256Digest
    git_commit: GitCommitSha
    state: ReleaseState
    updated_at: datetime
    tag: str | None = None


class IncidentBundle(BaseModel):
    """Correlated, sanitized, read-only evidence package for triage."""

    model_config = ConfigDict(frozen=True)

    incident_id: str = Field(min_length=1)
    service: str = Field(min_length=1)
    repository: str = Field(min_length=1)
    evaluated_at: datetime
    telemetry: TelemetrySnapshot
    slo_breaches: tuple[str, ...] = ()
    active_release: ReleaseRefSummary | None = None
    rollback_candidate: ReleaseRefSummary | None = None
    released_recently: bool = False
    telemetry_stale: bool = False
    insufficient_traffic: bool = False
    evidence_items: tuple[EvidenceItem, ...] = ()

    @property
    def evidence_ids(self) -> frozenset[str]:
        """Return the exact set of citable evidence IDs in this bundle."""
        return frozenset(item.evidence_id for item in self.evidence_items)


class TriageHypothesis(BaseModel):
    """Advisor-proposed root-cause hypothesis bound to explicit evidence citations."""

    model_config = ConfigDict(frozen=True)

    title: str = Field(min_length=1)
    summary: str = Field(min_length=1)
    confidence: float = Field(ge=0.0, le=1.0)
    citations: tuple[str, ...] = ()


class RecommendedAction(BaseModel):
    """Human-approval-gated remediation recommendation (never auto-executed)."""

    model_config = ConfigDict(frozen=True)

    action_type: ActionType
    summary: str = Field(min_length=1)
    citations: tuple[str, ...] = ()
    requires_human_approval: bool = True
    executed: bool = False
    target_release_id: str | None = None
    target_digest: str | None = None
    suggested_command: str | None = None


class TriageProposal(BaseModel):
    """Unverified output produced by a TriageAdvisor prior to guardrail checks."""

    model_config = ConfigDict(frozen=True)

    advisor_name: str = Field(min_length=1)
    verdict: Literal["TRIAGED", "INSUFFICIENT_EVIDENCE"]
    severity: IncidentSeverity
    summary: str = Field(min_length=1)
    hypotheses: tuple[TriageHypothesis, ...] = ()
    recommended_actions: tuple[RecommendedAction, ...] = ()


class GuardrailViolation(BaseModel):
    """Machine-readable record of a guardrail check failure."""

    model_config = ConfigDict(frozen=True)

    code: str
    message: str
    details: dict[str, object] = Field(default_factory=dict)


class TriageReport(BaseModel):
    """Final guardrail-verified incident triage output."""

    model_config = ConfigDict(frozen=True)

    incident_id: str
    service: str
    repository: str
    evaluated_at: datetime
    advisor_name: str
    verdict: TriageVerdict
    severity: IncidentSeverity
    summary: str
    hypotheses: tuple[TriageHypothesis, ...] = ()
    recommended_actions: tuple[RecommendedAction, ...] = ()
    evidence_items: tuple[EvidenceItem, ...] = ()
    guardrail_violations: tuple[GuardrailViolation, ...] = ()
    human_approval_required: bool = True
