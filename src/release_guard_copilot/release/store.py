"""Auditable release record models and append-only storage adapters."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel, ConfigDict

from release_guard_copilot.release.models import ArtifactRef, PolicyDecision, Sha256Digest


class ReleaseState(StrEnum):
    """Explicit controlled-release lifecycle states."""

    CANDIDATE = "CANDIDATE"
    APPROVED = "APPROVED"
    EVALUATED_REJECTED = "EVALUATED_REJECTED"
    RELEASED = "RELEASED"
    REVOKED = "REVOKED"
    ROLLED_BACK = "ROLLED_BACK"
    SUPERSEDED = "SUPERSEDED"


class ReleaseTransition(BaseModel):
    """Single immutable audit entry for a release state transition."""

    model_config = ConfigDict(frozen=True)

    from_state: ReleaseState | None
    to_state: ReleaseState
    occurred_at: datetime
    actor: str
    note: str
    target_digest: Sha256Digest | None = None


class ReleaseRecord(BaseModel):
    """Immutable snapshot of a release and its transition history."""

    model_config = ConfigDict(frozen=True)

    release_id: str
    artifact: ArtifactRef
    state: ReleaseState
    created_at: datetime
    updated_at: datetime
    decision: PolicyDecision | None = None
    rolled_back_to_release_id: str | None = None
    rolled_back_to_digest: Sha256Digest | None = None
    history: tuple[ReleaseTransition, ...] = ()


class ReleaseStore(Protocol):
    """Storage seam for auditable release lifecycle records."""

    def append(self, record: ReleaseRecord) -> None:
        """Append a new immutable release record snapshot."""

    def get(self, release_id: str) -> ReleaseRecord | None:
        """Return the latest snapshot for a release_id, or None."""

    def list_latest(self) -> list[ReleaseRecord]:
        """Return the latest snapshot for every known release_id."""

    def list_events(self) -> list[ReleaseRecord]:
        """Return the complete append-only sequence of recorded snapshots."""


class InMemoryReleaseStore:
    """In-memory append-only store intended for deterministic unit tests."""

    def __init__(self) -> None:
        self._events: list[ReleaseRecord] = []

    def append(self, record: ReleaseRecord) -> None:
        self._events.append(record)

    def get(self, release_id: str) -> ReleaseRecord | None:
        for record in reversed(self._events):
            if record.release_id == release_id:
                return record
        return None

    def list_latest(self) -> list[ReleaseRecord]:
        latest: dict[str, ReleaseRecord] = {}
        for record in self._events:
            latest[record.release_id] = record
        return list(latest.values())

    def list_events(self) -> list[ReleaseRecord]:
        return list(self._events)


class JsonlReleaseStore:
    """Append-only JSON Lines file store providing auditable local/CI persistence."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def append(self, record: ReleaseRecord) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._path.open("a", encoding="utf-8") as handle:
            handle.write(record.model_dump_json() + "\n")

    def list_events(self) -> list[ReleaseRecord]:
        if not self._path.exists():
            return []
        events: list[ReleaseRecord] = []
        with self._path.open("r", encoding="utf-8") as handle:
            for line in handle:
                stripped = line.strip()
                if stripped:
                    events.append(ReleaseRecord.model_validate_json(stripped))
        return events

    def get(self, release_id: str) -> ReleaseRecord | None:
        for record in reversed(self.list_events()):
            if record.release_id == release_id:
                return record
        return None

    def list_latest(self) -> list[ReleaseRecord]:
        latest: dict[str, ReleaseRecord] = {}
        for record in self.list_events():
            latest[record.release_id] = record
        return list(latest.values())
