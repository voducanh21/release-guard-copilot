"""Command-line interface for deterministic supply-chain release gating and lifecycle."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from pydantic import ValidationError

from release_guard_copilot.incident.advisor import (
    AdvisorError,
    DeterministicRuleAdvisor,
    HttpLlmAdvisor,
    LlmAdvisorConfig,
    TriageAdvisor,
)
from release_guard_copilot.incident.correlator import build_incident_bundle, load_slo_policy
from release_guard_copilot.incident.guardrails import validate_triage_proposal
from release_guard_copilot.incident.models import TelemetrySnapshot, TriageVerdict
from release_guard_copilot.incident.probe import probe_service
from release_guard_copilot.release.lifecycle import ReleaseController, ReleaseLifecycleError
from release_guard_copilot.release.models import ArtifactRef, DecisionStatus, ReleaseEvidence
from release_guard_copilot.release.parsers import (
    EvidenceParseError,
    parse_cyclonedx_sbom,
    parse_provenance_verification,
    parse_trivy_report,
)
from release_guard_copilot.release.policy_engine import evaluate_release, load_policy
from release_guard_copilot.release.store import JsonlReleaseStore


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="release-guard",
        description="Deterministic supply-chain release policy gate and lifecycle CLI.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    eval_cmd = subparsers.add_parser(
        "evaluate",
        help="Evaluate supply-chain evidence against a release policy.",
    )
    eval_cmd.add_argument("--artifact", type=Path, help="Path to ArtifactRef JSON file.")
    eval_cmd.add_argument("--repository", help="OCI repository without tag or digest.")
    eval_cmd.add_argument("--digest", help="Immutable artifact digest (sha256:<64-hex>).")
    eval_cmd.add_argument("--git-commit", help="40-character lowercase Git commit SHA.")
    eval_cmd.add_argument("--tag", help="Optional human-readable tag metadata.")
    eval_cmd.add_argument("--sbom", type=Path, help="Path to CycloneDX JSON SBOM.")
    eval_cmd.add_argument("--trivy", type=Path, help="Path to Trivy JSON vulnerability report.")
    eval_cmd.add_argument(
        "--provenance",
        type=Path,
        help="Path to SLSA provenance or gh attestation verify JSON.",
    )
    eval_cmd.add_argument(
        "--policy",
        type=Path,
        default=Path("policies/release-policy.json"),
        help="Path to ReleasePolicy JSON file.",
    )
    eval_cmd.add_argument("--out", type=Path, help="Optional path to write decision JSON.")
    eval_cmd.add_argument("--store", type=Path, help="Optional JSONL release audit store path.")
    eval_cmd.add_argument("--release-id", help="Release ID when recording to --store.")
    eval_cmd.add_argument("--actor", default="ci", help="Actor identity for audit entries.")

    promote_cmd = subparsers.add_parser(
        "promote",
        help="Promote an APPROVED release to RELEASED.",
    )
    promote_cmd.add_argument("--store", type=Path, required=True)
    promote_cmd.add_argument("--release-id", required=True)
    promote_cmd.add_argument("--actor", required=True)
    promote_cmd.add_argument("--note", default="Promoted verified artifact to release")
    promote_cmd.add_argument("--out", type=Path, help="Optional path to write release manifest.")

    rollback_cmd = subparsers.add_parser(
        "rollback",
        help="Roll back an active RELEASED artifact to a previously verified release.",
    )
    rollback_cmd.add_argument("--store", type=Path, required=True)
    rollback_cmd.add_argument("--release-id", required=True)
    rollback_cmd.add_argument("--target-release-id", required=True)
    rollback_cmd.add_argument("--actor", required=True)
    rollback_cmd.add_argument("--reason", required=True)

    inspect_cmd = subparsers.add_parser(
        "inspect",
        help="Inspect release audit records.",
    )
    inspect_cmd.add_argument("--store", type=Path, required=True)
    inspect_cmd.add_argument("--release-id", help="Optional specific release ID.")

    triage_cmd = subparsers.add_parser(
        "triage",
        help="Run read-only evidence-grounded incident triage with strict guardrails.",
    )
    triage_cmd.add_argument("--telemetry", type=Path, required=True)
    triage_cmd.add_argument("--store", type=Path, help="Optional Milestone 2 JSONL release store.")
    triage_cmd.add_argument(
        "--slo",
        type=Path,
        default=Path("policies/slo-policy.json"),
        help="Path to SloPolicy JSON file.",
    )
    triage_cmd.add_argument(
        "--advisor",
        choices=("deterministic", "llm"),
        default="deterministic",
        help="Triage advisor backend (default: offline deterministic).",
    )
    triage_cmd.add_argument("--incident-id", help="Optional explicit incident ID.")
    triage_cmd.add_argument("--out", type=Path, help="Optional path to write TriageReport JSON.")

    probe_cmd = subparsers.add_parser(
        "probe",
        help="Collect a read-only TelemetrySnapshot from a running service.",
    )
    probe_cmd.add_argument("--base-url", default="http://127.0.0.1:8000")
    probe_cmd.add_argument("--service", default="release-guard-copilot")
    probe_cmd.add_argument("--repository", default="ghcr.io/voducanh21/release-guard-copilot")
    probe_cmd.add_argument("--samples", type=int, default=5)
    probe_cmd.add_argument("--work-path", default="/work")
    probe_cmd.add_argument("--timeout", type=float, default=5.0)
    probe_cmd.add_argument("--out", type=Path, help="Optional path to write telemetry JSON.")

    return parser


def _resolve_artifact(args: argparse.Namespace) -> ArtifactRef:
    if args.artifact is not None:
        return ArtifactRef.model_validate_json(args.artifact.read_text(encoding="utf-8"))
    if not args.repository or not args.digest or not args.git_commit:
        raise ValueError(
            "Provide either --artifact or all of --repository, --digest, and --git-commit"
        )
    return ArtifactRef(
        repository=args.repository,
        digest=args.digest,
        git_commit=args.git_commit,
        tag=args.tag,
    )


def _handle_evaluate(args: argparse.Namespace, *, evaluation_time: datetime) -> int:
    artifact = _resolve_artifact(args)
    policy = load_policy(args.policy)

    sbom = parse_cyclonedx_sbom(args.sbom.read_bytes()) if args.sbom is not None else None
    trivy = parse_trivy_report(args.trivy.read_bytes()) if args.trivy is not None else None
    provenance = (
        parse_provenance_verification(args.provenance.read_bytes())
        if args.provenance is not None
        else None
    )

    evidence = ReleaseEvidence(
        artifact=artifact,
        sbom=sbom,
        vulnerability_report=trivy,
        provenance=provenance,
    )
    decision = evaluate_release(evidence, policy, now=evaluation_time)
    serialized = decision.model_dump_json(indent=2)

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(serialized + "\n", encoding="utf-8")

    if args.store is not None:
        if not args.release_id:
            raise ValueError("--release-id is required when --store is specified")
        controller = ReleaseController(
            store=JsonlReleaseStore(args.store),
            clock=lambda: evaluation_time,
        )
        controller.create_candidate(args.release_id, artifact, actor=args.actor)
        controller.record_decision(args.release_id, decision, actor=args.actor)

    print(serialized)
    return 0 if decision.decision is DecisionStatus.APPROVED else 1


def _handle_promote(args: argparse.Namespace, *, evaluation_time: datetime) -> int:
    controller = ReleaseController(
        store=JsonlReleaseStore(args.store),
        clock=lambda: evaluation_time,
    )
    record = controller.promote(args.release_id, actor=args.actor, note=args.note)
    manifest = {
        "release_id": record.release_id,
        "state": record.state.value,
        "immutable_ref": record.artifact.immutable_ref,
        "repository": record.artifact.repository,
        "digest": record.artifact.digest,
        "git_commit": record.artifact.git_commit,
        "tag": record.artifact.tag,
        "promoted_at": record.updated_at.isoformat(),
        "policy_version": record.decision.policy_version if record.decision else None,
        "evidence_hashes": record.decision.evidence_hashes if record.decision else {},
    }
    serialized = json.dumps(manifest, indent=2)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(serialized + "\n", encoding="utf-8")
    print(serialized)
    return 0


def _handle_rollback(args: argparse.Namespace, *, evaluation_time: datetime) -> int:
    controller = ReleaseController(
        store=JsonlReleaseStore(args.store),
        clock=lambda: evaluation_time,
    )
    record = controller.rollback(
        args.release_id,
        target_release_id=args.target_release_id,
        actor=args.actor,
        reason=args.reason,
    )
    print(record.model_dump_json(indent=2))
    return 0


def _handle_inspect(args: argparse.Namespace) -> int:
    store = JsonlReleaseStore(args.store)
    if args.release_id:
        record = store.get(args.release_id)
        if record is None:
            print(f"Release {args.release_id!r} not found", file=sys.stderr)
            return 1
        print(record.model_dump_json(indent=2))
        return 0
    records = [record.model_dump(mode="json") for record in store.list_latest()]
    print(json.dumps(records, indent=2))
    return 0


def _handle_triage(args: argparse.Namespace, *, evaluation_time: datetime) -> int:
    telemetry = TelemetrySnapshot.model_validate_json(args.telemetry.read_text(encoding="utf-8"))
    slo_policy = load_slo_policy(args.slo)
    store = JsonlReleaseStore(args.store) if args.store is not None else None

    bundle = build_incident_bundle(
        telemetry=telemetry,
        store=store,
        slo_policy=slo_policy,
        now=evaluation_time,
        incident_id=args.incident_id,
    )

    advisor: TriageAdvisor
    if args.advisor == "llm":
        advisor = HttpLlmAdvisor(config=LlmAdvisorConfig.from_env())
    else:
        advisor = DeterministicRuleAdvisor()

    proposal = advisor.analyze(
        bundle,
        store_path=str(args.store) if args.store is not None else None,
    )
    report = validate_triage_proposal(proposal, bundle, store=store)
    serialized = report.model_dump_json(indent=2)

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(serialized + "\n", encoding="utf-8")

    print(serialized)
    return 1 if report.verdict is TriageVerdict.GUARDRAIL_REJECTED else 0


def _handle_probe(args: argparse.Namespace) -> int:
    snapshot = probe_service(
        args.base_url,
        service=args.service,
        repository=args.repository,
        samples=args.samples,
        work_path=args.work_path,
        timeout_seconds=args.timeout,
    )
    serialized = snapshot.model_dump_json(indent=2)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(serialized + "\n", encoding="utf-8")
    print(serialized)
    return 0


def main(argv: Sequence[str] | None = None, *, now: datetime | None = None) -> int:
    """Run the release-guard CLI and return a deterministic exit code."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    evaluation_time = datetime.now(UTC) if now is None else now
    try:
        if args.command == "evaluate":
            return _handle_evaluate(args, evaluation_time=evaluation_time)
        if args.command == "promote":
            return _handle_promote(args, evaluation_time=evaluation_time)
        if args.command == "rollback":
            return _handle_rollback(args, evaluation_time=evaluation_time)
        if args.command == "inspect":
            return _handle_inspect(args)
        if args.command == "triage":
            return _handle_triage(args, evaluation_time=evaluation_time)
        if args.command == "probe":
            return _handle_probe(args)
    except ReleaseLifecycleError as exc:
        print(f"Release lifecycle error: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValidationError, EvidenceParseError, AdvisorError, ValueError) as exc:
        print(f"Input or evidence error: {exc}", file=sys.stderr)
        return 2

    return 2


def console_main() -> None:
    """Console script entrypoint for pyproject.toml."""
    raise SystemExit(main())


if __name__ == "__main__":
    console_main()
