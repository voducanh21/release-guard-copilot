"""Deterministic, fail-closed release policy evaluation engine."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

from release_guard_copilot.release.models import (
    ArtifactRef,
    DecisionReason,
    DecisionStatus,
    GateName,
    PolicyDecision,
    PolicyException,
    ReleaseEvidence,
    ReleasePolicy,
    Severity,
)


def load_policy(path: Path) -> ReleasePolicy:
    """Load and validate a ReleasePolicy JSON file."""
    return ReleasePolicy.model_validate_json(path.read_text(encoding="utf-8"))


def _parse_version_tuple(version: str) -> tuple[int, ...] | None:
    parts = version.strip().split(".")
    try:
        return tuple(int(part) for part in parts)
    except ValueError:
        return None


def _check_freshness(
    *,
    timestamp: datetime | None,
    evidence_label: str,
    now_utc: datetime,
    policy: ReleasePolicy,
    reasons: list[DecisionReason],
) -> None:
    if timestamp is None:
        return
    ts_utc = timestamp.astimezone(UTC)
    max_skew = timedelta(minutes=policy.max_clock_skew_minutes)
    max_age = timedelta(hours=policy.max_evidence_age_hours)

    if ts_utc > now_utc + max_skew:
        reasons.append(
            DecisionReason(
                code="EVIDENCE_FUTURE_TIMESTAMP",
                gate=GateName.FRESHNESS,
                message=(
                    f"{evidence_label} timestamp is ahead of evaluation clock beyond skew limit"
                ),
                details={"evidence": evidence_label, "timestamp": ts_utc.isoformat()},
            )
        )
    elif now_utc - ts_utc > max_age:
        reasons.append(
            DecisionReason(
                code="EVIDENCE_STALE",
                gate=GateName.FRESHNESS,
                message=(
                    f"{evidence_label} evidence exceeds max age of "
                    f"{policy.max_evidence_age_hours} hours"
                ),
                details={"evidence": evidence_label, "timestamp": ts_utc.isoformat()},
            )
        )


def _exception_applies_to_artifact(exc: PolicyException, artifact: ArtifactRef) -> bool:
    if exc.artifact_digest is not None and exc.artifact_digest != artifact.digest:
        return False
    if exc.repository is not None and exc.repository != artifact.repository:
        return False
    return True


def _evaluate_sbom(
    *,
    evidence: ReleaseEvidence,
    policy: ReleasePolicy,
    now_utc: datetime,
    reasons: list[DecisionReason],
) -> None:
    sbom = evidence.sbom
    if sbom is None:
        if policy.sbom.required:
            reasons.append(
                DecisionReason(
                    code="SBOM_MISSING",
                    gate=GateName.SBOM,
                    message="Required SBOM evidence is missing",
                )
            )
        return

    if sbom.bom_format not in policy.sbom.allowed_formats:
        reasons.append(
            DecisionReason(
                code="SBOM_INVALID_FORMAT",
                gate=GateName.SBOM,
                message=f"SBOM format {sbom.bom_format!r} is not allowed",
                details={
                    "actual": sbom.bom_format,
                    "allowed": list(policy.sbom.allowed_formats),
                },
            )
        )

    actual_ver = _parse_version_tuple(sbom.spec_version)
    min_ver = _parse_version_tuple(policy.sbom.min_spec_version)
    if actual_ver is None or min_ver is None or actual_ver < min_ver:
        reasons.append(
            DecisionReason(
                code="SBOM_UNSUPPORTED_SPEC_VERSION",
                gate=GateName.SBOM,
                message=(
                    f"SBOM specVersion {sbom.spec_version!r} does not meet minimum "
                    f"{policy.sbom.min_spec_version!r}"
                ),
                details={
                    "actual": sbom.spec_version,
                    "minimum": policy.sbom.min_spec_version,
                },
            )
        )

    if len(sbom.components) < policy.sbom.min_components:
        reasons.append(
            DecisionReason(
                code="SBOM_INSUFFICIENT_COMPONENTS",
                gate=GateName.SBOM,
                message=(
                    f"SBOM contains {len(sbom.components)} components; "
                    f"minimum required is {policy.sbom.min_components}"
                ),
                details={
                    "actual": len(sbom.components),
                    "minimum": policy.sbom.min_components,
                },
            )
        )

    if policy.sbom.require_purl:
        missing_purl = [
            c.name
            for c in sbom.components
            if c.component_type != "operating-system" and (not c.purl or not c.purl.strip())
        ]
        if missing_purl:
            reasons.append(
                DecisionReason(
                    code="SBOM_MISSING_PURL",
                    gate=GateName.SBOM,
                    message=f"{len(missing_purl)} SBOM component(s) are missing a package URL",
                    details={"count": len(missing_purl), "sample": missing_purl[:10]},
                )
            )

    if policy.require_digest_match and sbom.subject_digest != evidence.artifact.digest:
        reasons.append(
            DecisionReason(
                code="SBOM_DIGEST_MISMATCH",
                gate=GateName.INTEGRITY,
                message="SBOM subject digest does not match candidate artifact digest",
                details={
                    "expected": evidence.artifact.digest,
                    "actual": sbom.subject_digest,
                },
            )
        )

    _check_freshness(
        timestamp=sbom.generated_at,
        evidence_label="sbom",
        now_utc=now_utc,
        policy=policy,
        reasons=reasons,
    )


def _evaluate_vulnerabilities(
    *,
    evidence: ReleaseEvidence,
    policy: ReleasePolicy,
    now_utc: datetime,
    reasons: list[DecisionReason],
    applied_exceptions: list[str],
) -> None:
    max_ttl = timedelta(days=policy.exceptions.max_ttl_days)
    active_exceptions: list[PolicyException] = []

    for exc in policy.exceptions.entries:
        if not _exception_applies_to_artifact(exc, evidence.artifact):
            continue
        if exc.expires_at - exc.created_at > max_ttl:
            reasons.append(
                DecisionReason(
                    code="EXCEPTION_TTL_EXCEEDED",
                    gate=GateName.EXCEPTION,
                    message=(
                        f"Exception {exc.id} exceeds maximum TTL of "
                        f"{policy.exceptions.max_ttl_days} days"
                    ),
                    details={"exception_id": exc.id, "cve_id": exc.cve_id},
                )
            )
            continue
        if exc.expires_at.astimezone(UTC) <= now_utc:
            reasons.append(
                DecisionReason(
                    code="EXCEPTION_EXPIRED",
                    gate=GateName.EXCEPTION,
                    message=f"Exception {exc.id} expired at {exc.expires_at.isoformat()}",
                    details={"exception_id": exc.id, "cve_id": exc.cve_id},
                )
            )
            continue
        active_exceptions.append(exc)

    report = evidence.vulnerability_report
    if report is None:
        if policy.vulnerability.required:
            reasons.append(
                DecisionReason(
                    code="VULN_REPORT_MISSING",
                    gate=GateName.VULNERABILITY,
                    message="Required vulnerability report is missing",
                )
            )
        return

    if policy.require_digest_match and evidence.artifact.digest not in report.artifact_digests:
        reasons.append(
            DecisionReason(
                code="TRIVY_DIGEST_MISMATCH",
                gate=GateName.INTEGRITY,
                message="Vulnerability report digest does not match candidate artifact digest",
                details={
                    "expected": evidence.artifact.digest,
                    "actual": list(report.artifact_digests),
                },
            )
        )

    _check_freshness(
        timestamp=report.scanned_at,
        evidence_label="trivy",
        now_utc=now_utc,
        policy=policy,
        reasons=reasons,
    )

    counts: Counter[Severity] = Counter()
    cves_by_severity: dict[Severity, list[str]] = {sev: [] for sev in Severity}
    blocked_unfixed: list[str] = []

    for finding in report.findings:
        matched = next(
            (
                exc
                for exc in active_exceptions
                if exc.cve_id == finding.cve_id and exc.package_name == finding.package_name
            ),
            None,
        )
        if matched is not None:
            if finding.severity is Severity.CRITICAL and not policy.exceptions.allow_critical:
                reasons.append(
                    DecisionReason(
                        code="EXCEPTION_FORBIDDEN_SEVERITY",
                        gate=GateName.EXCEPTION,
                        message=(
                            f"Exception {matched.id} cannot waive CRITICAL vulnerability "
                            f"{finding.cve_id}"
                        ),
                        details={
                            "exception_id": matched.id,
                            "cve_id": finding.cve_id,
                            "package": finding.package_name,
                        },
                    )
                )
            else:
                if matched.id not in applied_exceptions:
                    applied_exceptions.append(matched.id)
                continue

        counts[finding.severity] += 1
        cves_by_severity[finding.severity].append(finding.cve_id)
        if (
            not finding.is_fixed
            and finding.severity in policy.vulnerability.fail_on_unfixed_severities
        ):
            blocked_unfixed.append(f"{finding.cve_id}:{finding.package_name}")

    if blocked_unfixed:
        reasons.append(
            DecisionReason(
                code="UNFIXED_VULN_BLOCKED",
                gate=GateName.VULNERABILITY,
                message=f"{len(blocked_unfixed)} unfixed vulnerability finding(s) violate policy",
                details={"findings": blocked_unfixed},
            )
        )

    for severity, limit in policy.vulnerability.max_allowed.items():
        actual_count = counts[severity]
        if actual_count > limit:
            reasons.append(
                DecisionReason(
                    code="VULN_THRESHOLD_EXCEEDED",
                    gate=GateName.VULNERABILITY,
                    message=(
                        f"Severity {severity.value} count ({actual_count}) exceeds "
                        f"allowed limit ({limit})"
                    ),
                    details={
                        "severity": severity.value,
                        "count": actual_count,
                        "max_allowed": limit,
                        "cve_ids": cves_by_severity[severity],
                    },
                )
            )


def _evaluate_provenance(
    *,
    evidence: ReleaseEvidence,
    policy: ReleasePolicy,
    now_utc: datetime,
    reasons: list[DecisionReason],
) -> None:
    prov = evidence.provenance
    if prov is None:
        if policy.provenance.required:
            reasons.append(
                DecisionReason(
                    code="PROVENANCE_MISSING",
                    gate=GateName.PROVENANCE,
                    message="Required SLSA build provenance is missing",
                )
            )
        return

    if prov.statement_type != "https://in-toto.io/Statement/v1":
        reasons.append(
            DecisionReason(
                code="PROVENANCE_INVALID_STATEMENT",
                gate=GateName.PROVENANCE,
                message=f"Unsupported in-toto statement type {prov.statement_type!r}",
                details={"actual": prov.statement_type},
            )
        )

    if prov.predicate_type not in policy.provenance.allowed_predicate_types:
        reasons.append(
            DecisionReason(
                code="PROVENANCE_INVALID_PREDICATE",
                gate=GateName.PROVENANCE,
                message=f"Provenance predicateType {prov.predicate_type!r} is not allowed",
                details={
                    "actual": prov.predicate_type,
                    "allowed": list(policy.provenance.allowed_predicate_types),
                },
            )
        )

    if policy.provenance.require_verified_signature and not prov.signature_verified:
        reasons.append(
            DecisionReason(
                code="PROVENANCE_UNVERIFIED_SIGNATURE",
                gate=GateName.PROVENANCE,
                message="Provenance cryptographic signature is not verified",
            )
        )

    if policy.require_digest_match and evidence.artifact.digest not in prov.subject_digests:
        reasons.append(
            DecisionReason(
                code="PROVENANCE_DIGEST_MISMATCH",
                gate=GateName.INTEGRITY,
                message="Provenance subject digest does not match candidate artifact digest",
                details={
                    "expected": evidence.artifact.digest,
                    "actual": list(prov.subject_digests),
                },
            )
        )

    if prov.git_commit != evidence.artifact.git_commit:
        reasons.append(
            DecisionReason(
                code="PROVENANCE_COMMIT_MISMATCH",
                gate=GateName.INTEGRITY,
                message="Provenance git commit does not match candidate artifact commit",
                details={
                    "expected": evidence.artifact.git_commit,
                    "actual": prov.git_commit,
                },
            )
        )

    if (
        policy.provenance.allowed_source_repos
        and prov.source_repository not in policy.provenance.allowed_source_repos
    ):
        reasons.append(
            DecisionReason(
                code="PROVENANCE_UNTRUSTED_SOURCE_REPO",
                gate=GateName.PROVENANCE,
                message=f"Provenance source repository {prov.source_repository!r} is not trusted",
                details={
                    "actual": prov.source_repository,
                    "allowed": list(policy.provenance.allowed_source_repos),
                },
            )
        )

    if (
        policy.provenance.allowed_builder_ids
        and prov.builder_id not in policy.provenance.allowed_builder_ids
    ):
        reasons.append(
            DecisionReason(
                code="PROVENANCE_UNTRUSTED_BUILDER",
                gate=GateName.PROVENANCE,
                message=f"Provenance builder {prov.builder_id!r} is not in allowlist",
                details={
                    "actual": prov.builder_id,
                    "allowed": list(policy.provenance.allowed_builder_ids),
                },
            )
        )

    _check_freshness(
        timestamp=prov.built_at,
        evidence_label="provenance",
        now_utc=now_utc,
        policy=policy,
        reasons=reasons,
    )


def evaluate_release(
    evidence: ReleaseEvidence,
    policy: ReleasePolicy,
    *,
    now: datetime,
) -> PolicyDecision:
    """Deterministically evaluate candidate release evidence against a policy.

    All gates run to completion so every blocking reason is reported. Any failure
    results in DecisionStatus.REJECTED (fail-closed).
    """
    if now.tzinfo is None:
        raise ValueError("Evaluation clock 'now' must be timezone-aware")
    now_utc = now.astimezone(UTC)

    reasons: list[DecisionReason] = []
    applied_exceptions: list[str] = []

    evidence_hashes: dict[str, str] = {}
    if evidence.sbom is not None:
        evidence_hashes["sbom"] = evidence.sbom.content_sha256
    if evidence.vulnerability_report is not None:
        evidence_hashes["trivy"] = evidence.vulnerability_report.content_sha256
    if evidence.provenance is not None:
        evidence_hashes["provenance"] = evidence.provenance.content_sha256

    _evaluate_sbom(evidence=evidence, policy=policy, now_utc=now_utc, reasons=reasons)
    _evaluate_vulnerabilities(
        evidence=evidence,
        policy=policy,
        now_utc=now_utc,
        reasons=reasons,
        applied_exceptions=applied_exceptions,
    )
    _evaluate_provenance(evidence=evidence, policy=policy, now_utc=now_utc, reasons=reasons)

    status = DecisionStatus.APPROVED if not reasons else DecisionStatus.REJECTED
    return PolicyDecision(
        decision=status,
        artifact=evidence.artifact,
        policy_version=policy.policy_version,
        evaluated_at=now_utc,
        reasons=tuple(reasons),
        applied_exceptions=tuple(applied_exceptions),
        evidence_hashes=evidence_hashes,
    )
