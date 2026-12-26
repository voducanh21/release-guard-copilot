"""Tests for read-only telemetry and Milestone 2 release audit correlation."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

from release_guard_copilot.incident.correlator import build_incident_bundle, load_slo_policy
from release_guard_copilot.incident.models import SloPolicy, TelemetrySnapshot
from release_guard_copilot.release.lifecycle import ReleaseController
from release_guard_copilot.release.models import (
    ArtifactRef,
    DecisionReason,
    DecisionStatus,
    GateName,
    PolicyDecision,
)
from release_guard_copilot.release.store import InMemoryReleaseStore, ReleaseState

NOW = datetime(2026, 12, 26, 4, 0, tzinfo=UTC)
REPO = "ghcr.io/voducanh21/release-guard-copilot"
DIGEST_V1 = "sha256:" + "1" * 64
DIGEST_V2 = "sha256:" + "2" * 64
DIGEST_REVOKED = "sha256:" + "3" * 64
DIGEST_REJECTED = "sha256:" + "4" * 64
COMMIT_V1 = "a" * 40
COMMIT_V2 = "b" * 40


def _approved(artifact: ArtifactRef, ts: datetime) -> PolicyDecision:
    return PolicyDecision(
        decision=DecisionStatus.APPROVED,
        artifact=artifact,
        policy_version="1.0.0",
        evaluated_at=ts,
        reasons=(),
        applied_exceptions=(),
        evidence_hashes={"sbom": DIGEST_V1},
    )


def _rejected(artifact: ArtifactRef, ts: datetime) -> PolicyDecision:
    return PolicyDecision(
        decision=DecisionStatus.REJECTED,
        artifact=artifact,
        policy_version="1.0.0",
        evaluated_at=ts,
        reasons=(
            DecisionReason(
                code="VULN_THRESHOLD_EXCEEDED",
                gate=GateName.VULNERABILITY,
                message="HIGH CVE",
            ),
        ),
    )


def _seeded_store() -> InMemoryReleaseStore:
    store = InMemoryReleaseStore()
    clock_values = iter(
        [
            NOW - timedelta(hours=3),
            NOW - timedelta(hours=3) + timedelta(minutes=1),
            NOW - timedelta(hours=3) + timedelta(minutes=2),
            NOW - timedelta(hours=2),
            NOW - timedelta(hours=2) + timedelta(minutes=1),
            NOW - timedelta(hours=2) + timedelta(minutes=2),
            NOW - timedelta(minutes=30),
            NOW - timedelta(minutes=29),
            NOW - timedelta(minutes=25),
            NOW - timedelta(minutes=24),
            NOW - timedelta(minutes=20),
        ]
    )
    controller = ReleaseController(store=store, clock=lambda: next(clock_values))

    art_v1 = ArtifactRef(repository=REPO, digest=DIGEST_V1, git_commit=COMMIT_V1, tag="v0.1.0")
    controller.create_candidate("rel-v0.1.0", art_v1, actor="ci")
    controller.record_decision("rel-v0.1.0", _approved(art_v1, NOW - timedelta(hours=3)))
    controller.promote("rel-v0.1.0", actor="release-bot")

    art_revoked = ArtifactRef(
        repository=REPO, digest=DIGEST_REVOKED, git_commit=COMMIT_V1, tag="v0.1.1"
    )
    controller.create_candidate("rel-revoked", art_revoked, actor="ci")
    controller.record_decision("rel-revoked", _approved(art_revoked, NOW - timedelta(hours=2)))
    controller.revoke("rel-revoked", actor="sec-lead", reason="CVE discovered")

    art_rejected = ArtifactRef(
        repository=REPO, digest=DIGEST_REJECTED, git_commit=COMMIT_V2, tag="v0.1.9"
    )
    controller.create_candidate("rel-rejected", art_rejected, actor="ci")
    controller.record_decision("rel-rejected", _rejected(art_rejected, NOW - timedelta(minutes=30)))

    art_v2 = ArtifactRef(repository=REPO, digest=DIGEST_V2, git_commit=COMMIT_V2, tag="v0.2.0")
    controller.create_candidate("rel-v0.2.0", art_v2, actor="ci")
    controller.record_decision("rel-v0.2.0", _approved(art_v2, NOW - timedelta(minutes=25)))
    controller.promote("rel-v0.2.0", actor="release-bot")

    return store


def test_correlator_links_active_release_and_skips_revoked_or_rejected_rollback_targets() -> None:
    store = _seeded_store()
    events_before = len(store.list_events())

    telemetry = TelemetrySnapshot(
        service="release-guard-copilot",
        repository=REPO,
        window_start=NOW - timedelta(minutes=5),
        window_end=NOW - timedelta(minutes=1),
        total_requests=100,
        error_5xx_count=15,
        p50_ms=40.0,
        p95_ms=450.0,
        p99_ms=650.0,
        healthz_ok=True,
        log_excerpts=("ERROR 500 on /work Authorization: Bearer secret-leak-xyz",),
    )

    bundle = build_incident_bundle(
        telemetry=telemetry,
        store=store,
        slo_policy=SloPolicy(),
        now=NOW,
        incident_id="INC-2026-001",
    )

    assert len(store.list_events()) == events_before
    assert "ERROR_5XX_RATE_BREACH" in bundle.slo_breaches
    assert "P95_LATENCY_BREACH" in bundle.slo_breaches
    assert bundle.released_recently is True
    assert bundle.active_release is not None
    assert bundle.active_release.release_id == "rel-v0.2.0"
    assert bundle.active_release.digest == DIGEST_V2
    assert bundle.rollback_candidate is not None
    assert bundle.rollback_candidate.release_id == "rel-v0.1.0"
    assert bundle.rollback_candidate.digest == DIGEST_V1
    assert bundle.rollback_candidate.state is ReleaseState.SUPERSEDED
    assert "secret-leak-xyz" not in bundle.telemetry.log_excerpts[0]
    assert {"EV-TELEMETRY-01", "EV-LOG-01", "EV-RELEASE-ACTIVE", "EV-RELEASE-ROLLBACK"} <= (
        bundle.evidence_ids
    )


def test_default_slo_policy_file_loads() -> None:
    policy = load_slo_policy(Path("policies/slo-policy.json"))

    assert policy.max_error_5xx_rate > 0
    assert policy.max_p95_latency_ms > 0
