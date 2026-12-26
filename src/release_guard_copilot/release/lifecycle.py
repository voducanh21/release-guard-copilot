"""Controlled-release lifecycle state machine enforcing supply-chain invariants."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from release_guard_copilot.release.models import ArtifactRef, DecisionStatus, PolicyDecision
from release_guard_copilot.release.store import (
    ReleaseRecord,
    ReleaseState,
    ReleaseStore,
    ReleaseTransition,
)

ALLOWED_TRANSITIONS: dict[ReleaseState, frozenset[ReleaseState]] = {
    ReleaseState.CANDIDATE: frozenset({ReleaseState.APPROVED, ReleaseState.EVALUATED_REJECTED}),
    ReleaseState.APPROVED: frozenset(
        {ReleaseState.RELEASED, ReleaseState.REVOKED, ReleaseState.SUPERSEDED}
    ),
    ReleaseState.RELEASED: frozenset({ReleaseState.ROLLED_BACK, ReleaseState.SUPERSEDED}),
    ReleaseState.EVALUATED_REJECTED: frozenset(),
    ReleaseState.REVOKED: frozenset(),
    ReleaseState.ROLLED_BACK: frozenset(),
    ReleaseState.SUPERSEDED: frozenset(),
}

_ROLLBACK_ELIGIBLE_STATES = frozenset(
    {ReleaseState.APPROVED, ReleaseState.RELEASED, ReleaseState.SUPERSEDED}
)


class ReleaseLifecycleError(ValueError):
    """Base error for controlled-release lifecycle violations."""


class ReleaseNotFoundError(ReleaseLifecycleError):
    """Raised when a referenced release_id does not exist."""


class InvalidTransitionError(ReleaseLifecycleError):
    """Raised when a state transition is disallowed by the release state machine."""


class UnverifiedArtifactError(ReleaseLifecycleError):
    """Raised when an operation references an unverified, mismatched, or rejected artifact."""


def _utc_now() -> datetime:
    return datetime.now(UTC)


class ReleaseController:
    """Orchestrates validated, auditable release state transitions."""

    def __init__(
        self,
        store: ReleaseStore,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._store = store
        self._clock = clock

    def _now(self) -> datetime:
        ts = self._clock()
        if ts.tzinfo is None:
            raise ValueError("ReleaseController clock must return timezone-aware datetimes")
        return ts.astimezone(UTC)

    def _require_record(self, release_id: str) -> ReleaseRecord:
        record = self._store.get(release_id)
        if record is None:
            raise ReleaseNotFoundError(f"Release {release_id!r} not found")
        return record

    def _assert_transition(self, current: ReleaseState, target: ReleaseState) -> None:
        if target not in ALLOWED_TRANSITIONS[current]:
            raise InvalidTransitionError(
                f"Transition from {current.value} to {target.value} is not allowed"
            )

    def create_candidate(
        self,
        release_id: str,
        artifact: ArtifactRef,
        *,
        actor: str = "ci",
        note: str = "Registered release candidate",
    ) -> ReleaseRecord:
        """Register a new unverified release candidate."""
        cleaned_id = release_id.strip()
        if not cleaned_id:
            raise ReleaseLifecycleError("release_id must be non-empty")
        if self._store.get(cleaned_id) is not None:
            raise ReleaseLifecycleError(f"Release {cleaned_id!r} already exists")

        now = self._now()
        transition = ReleaseTransition(
            from_state=None,
            to_state=ReleaseState.CANDIDATE,
            occurred_at=now,
            actor=actor,
            note=note,
        )
        record = ReleaseRecord(
            release_id=cleaned_id,
            artifact=artifact,
            state=ReleaseState.CANDIDATE,
            created_at=now,
            updated_at=now,
            history=(transition,),
        )
        self._store.append(record)
        return record

    def record_decision(
        self,
        release_id: str,
        decision: PolicyDecision,
        *,
        actor: str = "policy-engine",
    ) -> ReleaseRecord:
        """Attach a deterministic PolicyDecision to a CANDIDATE release."""
        record = self._require_record(release_id)
        target_state = (
            ReleaseState.APPROVED
            if decision.decision is DecisionStatus.APPROVED
            else ReleaseState.EVALUATED_REJECTED
        )
        self._assert_transition(record.state, target_state)

        if (
            decision.artifact.digest != record.artifact.digest
            or decision.artifact.repository != record.artifact.repository
        ):
            raise UnverifiedArtifactError(
                "PolicyDecision artifact digest/repository does not match candidate artifact"
            )

        now = self._now()
        note = (
            "Approved by release policy"
            if target_state is ReleaseState.APPROVED
            else f"Rejected by release policy ({len(decision.reasons)} reason(s))"
        )
        transition = ReleaseTransition(
            from_state=record.state,
            to_state=target_state,
            occurred_at=now,
            actor=actor,
            note=note,
        )
        updated = record.model_copy(
            update={
                "state": target_state,
                "updated_at": now,
                "decision": decision,
                "history": (*record.history, transition),
            }
        )
        self._store.append(updated)
        return updated

    def promote(
        self,
        release_id: str,
        *,
        actor: str,
        note: str = "Promoted verified artifact to release",
    ) -> ReleaseRecord:
        """Promote an APPROVED release to RELEASED and supersede prior active release."""
        record = self._require_record(release_id)
        self._assert_transition(record.state, ReleaseState.RELEASED)

        if (
            record.decision is None
            or record.decision.decision is not DecisionStatus.APPROVED
            or record.decision.artifact.digest != record.artifact.digest
        ):
            raise UnverifiedArtifactError(
                f"Release {release_id!r} lacks a matching APPROVED policy decision"
            )

        now = self._now()
        for existing in self._store.list_latest():
            if (
                existing.release_id != record.release_id
                and existing.artifact.repository == record.artifact.repository
                and existing.state is ReleaseState.RELEASED
            ):
                superseded_tx = ReleaseTransition(
                    from_state=existing.state,
                    to_state=ReleaseState.SUPERSEDED,
                    occurred_at=now,
                    actor=actor,
                    note=f"Superseded by release {record.release_id}",
                )
                self._store.append(
                    existing.model_copy(
                        update={
                            "state": ReleaseState.SUPERSEDED,
                            "updated_at": now,
                            "history": (*existing.history, superseded_tx),
                        }
                    )
                )

        transition = ReleaseTransition(
            from_state=record.state,
            to_state=ReleaseState.RELEASED,
            occurred_at=now,
            actor=actor,
            note=note,
        )
        promoted = record.model_copy(
            update={
                "state": ReleaseState.RELEASED,
                "updated_at": now,
                "history": (*record.history, transition),
            }
        )
        self._store.append(promoted)
        return promoted

    def revoke(self, release_id: str, *, actor: str, reason: str) -> ReleaseRecord:
        """Revoke an APPROVED release before promotion."""
        if not reason.strip():
            raise ReleaseLifecycleError("Revocation reason must be non-empty")
        record = self._require_record(release_id)
        self._assert_transition(record.state, ReleaseState.REVOKED)

        now = self._now()
        transition = ReleaseTransition(
            from_state=record.state,
            to_state=ReleaseState.REVOKED,
            occurred_at=now,
            actor=actor,
            note=reason.strip(),
        )
        revoked = record.model_copy(
            update={
                "state": ReleaseState.REVOKED,
                "updated_at": now,
                "history": (*record.history, transition),
            }
        )
        self._store.append(revoked)
        return revoked

    def rollback(
        self,
        release_id: str,
        *,
        target_release_id: str,
        actor: str,
        reason: str,
    ) -> ReleaseRecord:
        """Roll back an active RELEASED artifact to a previously verified immutable digest."""
        if not reason.strip():
            raise ReleaseLifecycleError("Rollback reason must be non-empty")
        if release_id == target_release_id:
            raise ReleaseLifecycleError("Rollback target must differ from current release")

        current = self._require_record(release_id)
        self._assert_transition(current.state, ReleaseState.ROLLED_BACK)

        target = self._require_record(target_release_id)
        if target.artifact.repository != current.artifact.repository:
            raise UnverifiedArtifactError("Rollback target belongs to a different repository")
        if (
            target.state not in _ROLLBACK_ELIGIBLE_STATES
            or target.decision is None
            or target.decision.decision is not DecisionStatus.APPROVED
            or target.decision.artifact.digest != target.artifact.digest
        ):
            raise UnverifiedArtifactError(
                f"Rollback target {target_release_id!r} is not a previously verified release"
            )

        now = self._now()
        transition = ReleaseTransition(
            from_state=current.state,
            to_state=ReleaseState.ROLLED_BACK,
            occurred_at=now,
            actor=actor,
            note=reason.strip(),
            target_digest=target.artifact.digest,
        )
        rolled_back = current.model_copy(
            update={
                "state": ReleaseState.ROLLED_BACK,
                "updated_at": now,
                "rolled_back_to_release_id": target.release_id,
                "rolled_back_to_digest": target.artifact.digest,
                "history": (*current.history, transition),
            }
        )
        self._store.append(rolled_back)
        return rolled_back
