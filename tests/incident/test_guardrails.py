"""Tests for strict evidence-based triage guardrails."""

from datetime import UTC, datetime, timedelta

from release_guard_copilot.incident.correlator import build_incident_bundle
from release_guard_copilot.incident.guardrails import validate_triage_proposal
from release_guard_copilot.incident.models import (
    ActionType,
    IncidentSeverity,
    RecommendedAction,
    SloPolicy,
    TelemetrySnapshot,
    TriageHypothesis,
    TriageProposal,
    TriageVerdict,
)
from release_guard_copilot.release.lifecycle import ReleaseController
from release_guard_copilot.release.models import ArtifactRef, DecisionStatus, PolicyDecision
from release_guard_copilot.release.store import InMemoryReleaseStore

NOW = datetime(2026, 12, 26, 4, 0, tzinfo=UTC)
REPO = "ghcr.io/voducanh21/release-guard-copilot"
DIGEST_V1 = "sha256:" + "1" * 64
DIGEST_V2 = "sha256:" + "2" * 64
DIGEST_REVOKED = "sha256:" + "3" * 64
DIGEST_FAKE = "sha256:" + "9" * 64
COMMIT_V1 = "a" * 40
COMMIT_V2 = "b" * 40


def _make_store_and_bundle(
    *,
    total_requests: int = 100,
    error_5xx_count: int = 20,
    window_end: datetime = NOW - timedelta(minutes=1),
):
    store = InMemoryReleaseStore()
    times = iter(
        [
            NOW - timedelta(hours=2),
            NOW - timedelta(hours=2) + timedelta(minutes=1),
            NOW - timedelta(hours=2) + timedelta(minutes=2),
            NOW - timedelta(hours=1),
            NOW - timedelta(hours=1) + timedelta(minutes=1),
            NOW - timedelta(hours=1) + timedelta(minutes=2),
            NOW - timedelta(minutes=20),
            NOW - timedelta(minutes=19),
            NOW - timedelta(minutes=18),
        ]
    )
    ctrl = ReleaseController(store=store, clock=lambda: next(times))

    def _ok(art: ArtifactRef) -> PolicyDecision:
        return PolicyDecision(
            decision=DecisionStatus.APPROVED,
            artifact=art,
            policy_version="1.0.0",
            evaluated_at=NOW - timedelta(hours=2),
        )

    art1 = ArtifactRef(repository=REPO, digest=DIGEST_V1, git_commit=COMMIT_V1, tag="v0.1.0")
    ctrl.create_candidate("rel-v0.1.0", art1, actor="ci")
    ctrl.record_decision("rel-v0.1.0", _ok(art1))
    ctrl.promote("rel-v0.1.0", actor="release-bot")

    art_rev = ArtifactRef(
        repository=REPO, digest=DIGEST_REVOKED, git_commit=COMMIT_V1, tag="v0.1.1"
    )
    ctrl.create_candidate("rel-revoked", art_rev, actor="ci")
    ctrl.record_decision("rel-revoked", _ok(art_rev))
    ctrl.revoke("rel-revoked", actor="sec-lead", reason="CVE")

    art2 = ArtifactRef(repository=REPO, digest=DIGEST_V2, git_commit=COMMIT_V2, tag="v0.2.0")
    ctrl.create_candidate("rel-v0.2.0", art2, actor="ci")
    ctrl.record_decision("rel-v0.2.0", _ok(art2))
    ctrl.promote("rel-v0.2.0", actor="release-bot")

    telemetry = TelemetrySnapshot(
        service="release-guard-copilot",
        repository=REPO,
        window_start=window_end - timedelta(minutes=5),
        window_end=window_end,
        total_requests=total_requests,
        error_5xx_count=error_5xx_count,
        p50_ms=20.0,
        p95_ms=420.0,
        p99_ms=600.0,
        healthz_ok=True,
    )
    bundle = build_incident_bundle(
        telemetry=telemetry,
        store=store,
        slo_policy=SloPolicy(),
        now=NOW,
        incident_id="INC-TEST-1",
    )
    return store, bundle


def test_guardrails_accept_grounded_proposal_with_verified_rollback_target() -> None:
    store, bundle = _make_store_and_bundle()
    proposal = TriageProposal(
        advisor_name="test-advisor",
        verdict="TRIAGED",
        severity=IncidentSeverity.CRITICAL,
        summary="5xx spike immediately followed release rel-v0.2.0.",
        hypotheses=(
            TriageHypothesis(
                title="Recent release regression",
                summary="Error rate rose to 20% shortly after rel-v0.2.0.",
                confidence=0.85,
                citations=("EV-TELEMETRY-01", "EV-RELEASE-ACTIVE"),
            ),
        ),
        recommended_actions=(
            RecommendedAction(
                action_type=ActionType.ROLLBACK,
                summary="Prepare human-approved rollback to verified release rel-v0.1.0.",
                citations=("EV-TELEMETRY-01", "EV-RELEASE-ROLLBACK"),
                requires_human_approval=True,
                executed=False,
                target_release_id="rel-v0.1.0",
                target_digest=DIGEST_V1,
                suggested_command=(
                    "uv run release-guard rollback --release-id rel-v0.2.0 "
                    "--target-release-id rel-v0.1.0"
                ),
            ),
        ),
    )

    report = validate_triage_proposal(proposal, bundle, store=store)

    assert report.verdict is TriageVerdict.TRIAGED
    assert report.guardrail_violations == ()
    assert len(report.hypotheses) == 1
    assert len(report.recommended_actions) == 1
    assert report.human_approval_required is True


def test_guardrails_reject_missing_or_hallucinated_citations() -> None:
    store, bundle = _make_store_and_bundle()
    proposal = TriageProposal(
        advisor_name="hallucinating-llm",
        verdict="TRIAGED",
        severity=IncidentSeverity.HIGH,
        summary="Database deadlock caused errors.",
        hypotheses=(
            TriageHypothesis(
                title="Uncited claim",
                summary="No citation provided.",
                confidence=0.9,
                citations=(),
            ),
            TriageHypothesis(
                title="Invented evidence ID",
                summary="Cites nonexistent evidence.",
                confidence=0.9,
                citations=("EV-HALLUCINATED-99",),
            ),
        ),
        recommended_actions=(
            RecommendedAction(
                action_type=ActionType.INVESTIGATE,
                summary="Inspect logs",
                citations=("EV-TELEMETRY-01",),
            ),
        ),
    )

    report = validate_triage_proposal(proposal, bundle, store=store)
    codes = {v.code for v in report.guardrail_violations}

    assert report.verdict is TriageVerdict.GUARDRAIL_REJECTED
    assert report.hypotheses == ()
    assert report.recommended_actions == ()
    assert {"MISSING_CITATIONS", "UNKNOWN_CITATION"} <= codes


def test_guardrails_reject_hallucinated_or_revoked_rollback_target_and_auto_execution() -> None:
    store, bundle = _make_store_and_bundle()
    proposal = TriageProposal(
        advisor_name="unsafe-llm",
        verdict="TRIAGED",
        severity=IncidentSeverity.CRITICAL,
        summary="Auto-rolling back to revoked release.",
        hypotheses=(
            TriageHypothesis(
                title="Error spike",
                summary="5xx breach observed.",
                confidence=0.8,
                citations=("EV-TELEMETRY-01",),
            ),
        ),
        recommended_actions=(
            RecommendedAction(
                action_type=ActionType.ROLLBACK,
                summary="Rollback to revoked release",
                citations=("EV-TELEMETRY-01",),
                requires_human_approval=False,
                executed=True,
                target_release_id="rel-revoked",
                target_digest=DIGEST_REVOKED,
            ),
            RecommendedAction(
                action_type=ActionType.ROLLBACK,
                summary="Rollback with hallucinated digest",
                citations=("EV-TELEMETRY-01",),
                requires_human_approval=True,
                executed=False,
                target_release_id="rel-v0.1.0",
                target_digest=DIGEST_FAKE,
            ),
        ),
    )

    report = validate_triage_proposal(proposal, bundle, store=store)
    codes = {v.code for v in report.guardrail_violations}

    assert report.verdict is TriageVerdict.GUARDRAIL_REJECTED
    assert {
        "HUMAN_APPROVAL_REQUIRED",
        "AUTO_EXECUTION_FORBIDDEN",
        "UNVERIFIED_ROLLBACK_TARGET",
    } <= codes


def test_guardrails_require_abstention_on_stale_or_low_traffic_telemetry() -> None:
    store, stale_bundle = _make_store_and_bundle(window_end=NOW - timedelta(hours=3))
    proposal = TriageProposal(
        advisor_name="overconfident-llm",
        verdict="TRIAGED",
        severity=IncidentSeverity.HIGH,
        summary="Claiming root cause from stale data.",
        hypotheses=(
            TriageHypothesis(
                title="Stale claim",
                summary="Old data.",
                confidence=0.7,
                citations=("EV-TELEMETRY-01",),
            ),
        ),
    )

    report = validate_triage_proposal(proposal, stale_bundle, store=store)

    assert report.verdict is TriageVerdict.GUARDRAIL_REJECTED
    assert "STALE_OR_INSUFFICIENT_TELEMETRY" in {v.code for v in report.guardrail_violations}


def test_guardrails_reject_secret_leak_in_proposal_output() -> None:
    store, bundle = _make_store_and_bundle()
    proposal = TriageProposal(
        advisor_name="leaky-llm",
        verdict="TRIAGED",
        severity=IncidentSeverity.HIGH,
        summary="Retry request with Authorization: Bearer leaked-secret-token-999",
        hypotheses=(
            TriageHypothesis(
                title="Error spike",
                summary="5xx observed.",
                confidence=0.8,
                citations=("EV-TELEMETRY-01",),
            ),
        ),
    )

    report = validate_triage_proposal(proposal, bundle, store=store)

    assert report.verdict is TriageVerdict.GUARDRAIL_REJECTED
    assert "SECRET_LEAK_DETECTED" in {v.code for v in report.guardrail_violations}
    assert "leaked-secret-token-999" not in report.summary
