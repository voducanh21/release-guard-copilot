"""Tests for controlled release lifecycle state machine and audit stores."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from release_guard_copilot.release.lifecycle import (
    InvalidTransitionError,
    ReleaseController,
    UnverifiedArtifactError,
)
from release_guard_copilot.release.models import (
    ArtifactRef,
    DecisionReason,
    DecisionStatus,
    GateName,
    PolicyDecision,
)
from release_guard_copilot.release.store import (
    InMemoryReleaseStore,
    JsonlReleaseStore,
    ReleaseState,
)

T0 = datetime(2026, 12, 26, 3, 0, tzinfo=UTC)
DIGEST_1 = "sha256:" + "1" * 64
DIGEST_2 = "sha256:" + "2" * 64
DIGEST_3 = "sha256:" + "3" * 64
COMMIT_1 = "a" * 40
COMMIT_2 = "b" * 40
REPO = "ghcr.io/voducanh21/release-guard-copilot"


def _make_clock() -> object:
    current = [T0]

    def tick() -> datetime:
        value = current[0]
        current[0] = value + timedelta(minutes=1)
        return value

    return tick


def _artifact(digest: str, commit: str = COMMIT_1, tag: str = "v0.2.0") -> ArtifactRef:
    return ArtifactRef(repository=REPO, digest=digest, git_commit=commit, tag=tag)


def _approved_decision(artifact: ArtifactRef) -> PolicyDecision:
    return PolicyDecision(
        decision=DecisionStatus.APPROVED,
        artifact=artifact,
        policy_version="1.0.0",
        evaluated_at=T0,
        reasons=(),
        applied_exceptions=(),
        evidence_hashes={"sbom": DIGEST_1},
    )


def _rejected_decision(artifact: ArtifactRef) -> PolicyDecision:
    return PolicyDecision(
        decision=DecisionStatus.REJECTED,
        artifact=artifact,
        policy_version="1.0.0",
        evaluated_at=T0,
        reasons=(
            DecisionReason(
                code="VULN_THRESHOLD_EXCEEDED",
                gate=GateName.VULNERABILITY,
                message="HIGH vulnerability count exceeded",
            ),
        ),
        applied_exceptions=(),
        evidence_hashes={"trivy": DIGEST_2},
    )


def test_happy_path_candidate_to_approved_to_released_and_superseded() -> None:
    store = InMemoryReleaseStore()
    controller = ReleaseController(store=store, clock=_make_clock())

    art1 = _artifact(DIGEST_1, COMMIT_1, "v0.2.0")
    controller.create_candidate("rel-1", art1, actor="ci")
    approved_1 = controller.record_decision("rel-1", _approved_decision(art1))
    assert approved_1.state is ReleaseState.APPROVED

    released_1 = controller.promote("rel-1", actor="release-bot")
    assert released_1.state is ReleaseState.RELEASED

    art2 = _artifact(DIGEST_2, COMMIT_2, "v0.3.0")
    controller.create_candidate("rel-2", art2, actor="ci")
    controller.record_decision("rel-2", _approved_decision(art2))
    released_2 = controller.promote("rel-2", actor="release-bot")

    assert released_2.state is ReleaseState.RELEASED
    prior = store.get("rel-1")
    assert prior is not None
    assert prior.state is ReleaseState.SUPERSEDED


def test_cannot_promote_unverified_candidate_or_rejected_release() -> None:
    store = InMemoryReleaseStore()
    controller = ReleaseController(store=store, clock=_make_clock())

    art1 = _artifact(DIGEST_1)
    controller.create_candidate("rel-cand", art1, actor="ci")
    with pytest.raises(InvalidTransitionError):
        controller.promote("rel-cand", actor="attacker")

    rejected = controller.record_decision("rel-cand", _rejected_decision(art1))
    assert rejected.state is ReleaseState.EVALUATED_REJECTED

    with pytest.raises(InvalidTransitionError):
        controller.promote("rel-cand", actor="attacker")

    with pytest.raises(InvalidTransitionError):
        controller.record_decision("rel-cand", _approved_decision(art1))


def test_cannot_attach_decision_from_different_artifact_digest() -> None:
    store = InMemoryReleaseStore()
    controller = ReleaseController(store=store, clock=_make_clock())

    art1 = _artifact(DIGEST_1)
    art2 = _artifact(DIGEST_2)
    controller.create_candidate("rel-1", art1, actor="ci")

    with pytest.raises(UnverifiedArtifactError, match="digest"):
        controller.record_decision("rel-1", _approved_decision(art2))


def test_rollback_only_targets_previously_verified_non_revoked_release() -> None:
    store = InMemoryReleaseStore()
    controller = ReleaseController(store=store, clock=_make_clock())

    art1 = _artifact(DIGEST_1, COMMIT_1, "v0.1.0")
    controller.create_candidate("rel-1", art1, actor="ci")
    controller.record_decision("rel-1", _approved_decision(art1))
    controller.promote("rel-1", actor="release-bot")

    art2 = _artifact(DIGEST_2, COMMIT_2, "v0.2.0")
    controller.create_candidate("rel-2", art2, actor="ci")
    controller.record_decision("rel-2", _approved_decision(art2))
    controller.promote("rel-2", actor="release-bot")

    art_bad = _artifact(DIGEST_3, COMMIT_2, "v0.2.1")
    controller.create_candidate("rel-bad", art_bad, actor="ci")
    controller.record_decision("rel-bad", _rejected_decision(art_bad))

    with pytest.raises(UnverifiedArtifactError):
        controller.rollback(
            "rel-2",
            target_release_id="rel-bad",
            actor="oncall",
            reason="Attempt rollback to rejected artifact",
        )

    rolled_back = controller.rollback(
        "rel-2",
        target_release_id="rel-1",
        actor="oncall",
        reason="Elevated 5xx error rate",
    )

    assert rolled_back.state is ReleaseState.ROLLED_BACK
    assert rolled_back.rolled_back_to_release_id == "rel-1"
    assert rolled_back.rolled_back_to_digest == DIGEST_1


def test_revoked_release_cannot_be_promoted_or_used_as_rollback_target() -> None:
    store = InMemoryReleaseStore()
    controller = ReleaseController(store=store, clock=_make_clock())

    art1 = _artifact(DIGEST_1)
    controller.create_candidate("rel-revoked", art1, actor="ci")
    controller.record_decision("rel-revoked", _approved_decision(art1))
    revoked = controller.revoke("rel-revoked", actor="sec-lead", reason="New zero-day CVE")
    assert revoked.state is ReleaseState.REVOKED

    with pytest.raises(InvalidTransitionError):
        controller.promote("rel-revoked", actor="release-bot")

    art2 = _artifact(DIGEST_2)
    controller.create_candidate("rel-live", art2, actor="ci")
    controller.record_decision("rel-live", _approved_decision(art2))
    controller.promote("rel-live", actor="release-bot")

    with pytest.raises(UnverifiedArtifactError):
        controller.rollback(
            "rel-live",
            target_release_id="rel-revoked",
            actor="oncall",
            reason="Attempt rollback to revoked release",
        )


def test_jsonl_release_store_persists_append_only_audit_history(tmp_path: Path) -> None:
    audit_file = tmp_path / "audit" / "releases.jsonl"
    store = JsonlReleaseStore(audit_file)
    controller = ReleaseController(store=store, clock=_make_clock())

    art = _artifact(DIGEST_1)
    controller.create_candidate("rel-1", art, actor="ci")
    controller.record_decision("rel-1", _approved_decision(art))
    controller.promote("rel-1", actor="release-bot")

    reloaded = JsonlReleaseStore(audit_file)
    events = reloaded.list_events()
    latest = reloaded.get("rel-1")

    assert len(events) == 3
    assert latest is not None
    assert latest.state is ReleaseState.RELEASED
    assert len(latest.history) == 3
