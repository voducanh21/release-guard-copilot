"""Tests for release-guard triage and probe CLI commands."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from release_guard_copilot.cli import main
from release_guard_copilot.incident.probe import probe_service
from release_guard_copilot.release.lifecycle import ReleaseController
from release_guard_copilot.release.models import ArtifactRef, DecisionStatus, PolicyDecision
from release_guard_copilot.release.store import JsonlReleaseStore

NOW = datetime(2026, 12, 26, 4, 0, tzinfo=UTC)
REPO = "ghcr.io/voducanh21/release-guard-copilot"
DIGEST_V1 = "sha256:" + "1" * 64
DIGEST_V2 = "sha256:" + "2" * 64
COMMIT_V1 = "a" * 40
COMMIT_V2 = "b" * 40


def _seed_store(store_path: Path) -> None:
    store = JsonlReleaseStore(store_path)
    times = iter(
        [
            NOW - timedelta(hours=3),
            NOW - timedelta(hours=3) + timedelta(minutes=1),
            NOW - timedelta(hours=3) + timedelta(minutes=2),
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
            evaluated_at=NOW - timedelta(hours=3),
        )

    art1 = ArtifactRef(repository=REPO, digest=DIGEST_V1, git_commit=COMMIT_V1, tag="v0.1.0")
    ctrl.create_candidate("rel-v0.1.0", art1, actor="ci")
    ctrl.record_decision("rel-v0.1.0", _ok(art1))
    ctrl.promote("rel-v0.1.0", actor="release-bot")

    art2 = ArtifactRef(repository=REPO, digest=DIGEST_V2, git_commit=COMMIT_V2, tag="v0.2.0")
    ctrl.create_candidate("rel-v0.2.0", art2, actor="ci")
    ctrl.record_decision("rel-v0.2.0", _ok(art2))
    ctrl.promote("rel-v0.2.0", actor="release-bot")


def test_probe_service_collects_telemetry_snapshot_deterministically() -> None:
    responses = iter(
        [
            (200, 5.0),  # /healthz
            (200, 10.0),
            (200, 20.0),
            (500, 30.0),
            (200, 40.0),
            (500, 50.0),
        ]
    )
    times = iter([NOW - timedelta(seconds=10), NOW])

    snapshot = probe_service(
        "http://127.0.0.1:8000",
        service="release-guard-copilot",
        repository=REPO,
        samples=5,
        fetcher=lambda _url, _timeout: next(responses),
        clock=lambda: next(times),
    )

    assert snapshot.healthz_ok is True
    assert snapshot.total_requests == 5
    assert snapshot.error_5xx_count == 2
    assert snapshot.error_5xx_rate == pytest.approx(0.4)
    assert snapshot.p50_ms == pytest.approx(30.0)
    assert snapshot.p95_ms >= 40.0
    assert len(snapshot.log_excerpts) == 2


def test_cli_triage_produces_cited_report_without_mutating_release_store(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    store_path = tmp_path / "releases.jsonl"
    _seed_store(store_path)
    store_contents_before = store_path.read_text(encoding="utf-8")

    telemetry_path = tmp_path / "telemetry.json"
    telemetry_path.write_text(
        json.dumps(
            {
                "service": "release-guard-copilot",
                "repository": REPO,
                "window_start": (NOW - timedelta(minutes=5)).isoformat(),
                "window_end": (NOW - timedelta(minutes=1)).isoformat(),
                "total_requests": 50,
                "error_5xx_count": 15,
                "p50_ms": 20.0,
                "p95_ms": 380.0,
                "p99_ms": 500.0,
                "healthz_ok": True,
                "log_excerpts": ["ERROR 500 on GET /work"],
            }
        ),
        encoding="utf-8",
    )
    out_path = tmp_path / "triage-report.json"

    exit_code = main(
        [
            "triage",
            "--telemetry",
            str(telemetry_path),
            "--store",
            str(store_path),
            "--slo",
            "policies/slo-policy.json",
            "--incident-id",
            "INC-CLI-01",
            "--out",
            str(out_path),
        ],
        now=NOW,
    )

    assert exit_code == 0
    assert store_path.read_text(encoding="utf-8") == store_contents_before
    report = json.loads(capsys.readouterr().out)
    assert report["verdict"] == "TRIAGED"
    assert report["human_approval_required"] is True
    assert report["guardrail_violations"] == []
    assert report["recommended_actions"][0]["action_type"] == "ROLLBACK"
    assert report["recommended_actions"][0]["target_release_id"] == "rel-v0.1.0"
    assert report["recommended_actions"][0]["target_digest"] == DIGEST_V1
    assert report["recommended_actions"][0]["executed"] is False
    assert json.loads(out_path.read_text(encoding="utf-8"))["incident_id"] == "INC-CLI-01"


def test_cli_triage_llm_mode_fails_cleanly_when_env_not_configured(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("COPILOT_LLM_PROVIDER", raising=False)
    monkeypatch.delenv("COPILOT_LLM_API_KEY", raising=False)
    monkeypatch.delenv("COPILOT_LLM_MODEL", raising=False)

    telemetry_path = tmp_path / "telemetry.json"
    telemetry_path.write_text(
        json.dumps(
            {
                "service": "release-guard-copilot",
                "repository": REPO,
                "window_start": (NOW - timedelta(minutes=5)).isoformat(),
                "window_end": (NOW - timedelta(minutes=1)).isoformat(),
                "total_requests": 10,
                "error_5xx_count": 0,
                "p50_ms": 10.0,
                "p95_ms": 20.0,
                "p99_ms": 25.0,
                "healthz_ok": True,
            }
        ),
        encoding="utf-8",
    )

    exit_code = main(
        [
            "triage",
            "--telemetry",
            str(telemetry_path),
            "--advisor",
            "llm",
        ],
        now=NOW,
    )

    assert exit_code == 2
