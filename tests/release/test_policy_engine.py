"""Tests for deterministic fail-closed release policy evaluation."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from release_guard_copilot.release.models import (
    ArtifactRef,
    DecisionStatus,
    ExceptionPolicyConfig,
    PolicyException,
    ProvenancePolicyConfig,
    ProvenanceSummary,
    ReleaseEvidence,
    ReleasePolicy,
    SbomComponent,
    SbomSummary,
    Severity,
    VulnerabilityFinding,
    VulnerabilityReport,
)
from release_guard_copilot.release.policy_engine import evaluate_release, load_policy

NOW = datetime(2026, 12, 26, 3, 0, tzinfo=UTC)
DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "f" * 64
COMMIT_A = "b" * 40
COMMIT_B = "c" * 40
HASH_SBOM = "sha256:" + "1" * 64
HASH_TRIVY = "sha256:" + "2" * 64
HASH_PROV = "sha256:" + "3" * 64
REPO_IMAGE = "ghcr.io/voducanh21/release-guard-copilot"
REPO_SOURCE = "https://github.com/voducanh21/release-guard-copilot"
BUILDER_ID = "https://github.com/actions/runner/github-hosted"


def _policy(
    *, exceptions: tuple[PolicyException, ...] = (), allow_critical: bool = False
) -> ReleasePolicy:
    return ReleasePolicy(
        provenance=ProvenancePolicyConfig(
            allowed_source_repos=(REPO_SOURCE,),
            allowed_builder_ids=(BUILDER_ID,),
        ),
        exceptions=ExceptionPolicyConfig(
            allow_critical=allow_critical,
            max_ttl_days=30,
            entries=exceptions,
        ),
    )


def _artifact() -> ArtifactRef:
    return ArtifactRef(
        repository=REPO_IMAGE,
        digest=DIGEST_A,
        git_commit=COMMIT_A,
        tag="v0.2.0",
    )


def _valid_evidence(
    *,
    sbom_digest: str | None = DIGEST_A,
    trivy_digests: tuple[str, ...] = (DIGEST_A,),
    findings: tuple[VulnerabilityFinding, ...] = (),
    prov_digests: tuple[str, ...] = (DIGEST_A,),
    prov_commit: str | None = COMMIT_A,
    prov_verified: bool = True,
    prov_repo: str | None = REPO_SOURCE,
    prov_builder: str | None = BUILDER_ID,
    timestamp: datetime = NOW - timedelta(minutes=10),
    sbom_components: tuple[SbomComponent, ...] | None = None,
) -> ReleaseEvidence:
    components = (
        (SbomComponent(name="fastapi", version="0.168.4", purl="pkg:pypi/fastapi@0.168.4"),)
        if sbom_components is None
        else sbom_components
    )
    return ReleaseEvidence(
        artifact=_artifact(),
        sbom=SbomSummary(
            bom_format="CycloneDX",
            spec_version="1.6",
            subject_name=REPO_IMAGE,
            subject_digest=sbom_digest,
            generated_at=timestamp,
            components=components,
            content_sha256=HASH_SBOM,
        ),
        vulnerability_report=VulnerabilityReport(
            schema_version=2,
            artifact_name=f"{REPO_IMAGE}@{DIGEST_A}",
            artifact_digests=trivy_digests,
            scanned_at=timestamp,
            findings=findings,
            content_sha256=HASH_TRIVY,
        ),
        provenance=ProvenanceSummary(
            statement_type="https://in-toto.io/Statement/v1",
            predicate_type="https://slsa.dev/provenance/v1",
            subject_digests=prov_digests,
            source_repository=prov_repo,
            git_commit=prov_commit,
            builder_id=prov_builder,
            workflow_ref="refs/tags/v0.2.0",
            built_at=timestamp,
            signature_verified=prov_verified,
            verifier="gh-attestation-verify" if prov_verified else None,
            content_sha256=HASH_PROV,
        ),
    )


def test_evaluate_release_approves_complete_verified_evidence() -> None:
    decision = evaluate_release(_valid_evidence(), _policy(), now=NOW)

    assert decision.decision is DecisionStatus.APPROVED
    assert decision.reasons == ()
    assert decision.applied_exceptions == ()
    assert decision.evidence_hashes == {
        "sbom": HASH_SBOM,
        "trivy": HASH_TRIVY,
        "provenance": HASH_PROV,
    }


def test_evaluate_release_rejects_naive_clock() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        evaluate_release(_valid_evidence(), _policy(), now=datetime(2026, 12, 26, 3, 0))


def test_evaluate_release_aggregates_missing_evidence_failures() -> None:
    evidence = ReleaseEvidence(artifact=_artifact())

    decision = evaluate_release(evidence, _policy(), now=NOW)
    codes = {reason.code for reason in decision.reasons}

    assert decision.decision is DecisionStatus.REJECTED
    assert {"SBOM_MISSING", "VULN_REPORT_MISSING", "PROVENANCE_MISSING"} <= codes


def test_evaluate_release_rejects_cross_artifact_digest_and_commit_mismatches() -> None:
    evidence = _valid_evidence(
        sbom_digest=DIGEST_B,
        trivy_digests=(DIGEST_B,),
        prov_digests=(DIGEST_B,),
        prov_commit=COMMIT_B,
    )

    decision = evaluate_release(evidence, _policy(), now=NOW)
    codes = {reason.code for reason in decision.reasons}

    assert decision.decision is DecisionStatus.REJECTED
    assert {
        "SBOM_DIGEST_MISMATCH",
        "TRIVY_DIGEST_MISMATCH",
        "PROVENANCE_DIGEST_MISMATCH",
        "PROVENANCE_COMMIT_MISMATCH",
    } <= codes


def test_evaluate_release_rejects_unverified_or_untrusted_provenance() -> None:
    evidence = _valid_evidence(
        prov_verified=False,
        prov_repo="https://github.com/attacker/fork",
        prov_builder="https://untrusted.example/runner",
    )

    decision = evaluate_release(evidence, _policy(), now=NOW)
    codes = {reason.code for reason in decision.reasons}

    assert decision.decision is DecisionStatus.REJECTED
    assert {
        "PROVENANCE_UNVERIFIED_SIGNATURE",
        "PROVENANCE_UNTRUSTED_SOURCE_REPO",
        "PROVENANCE_UNTRUSTED_BUILDER",
    } <= codes


def test_evaluate_release_rejects_empty_sbom_or_missing_purls() -> None:
    empty_sbom = _valid_evidence(sbom_components=())
    decision_empty = evaluate_release(empty_sbom, _policy(), now=NOW)
    assert decision_empty.decision is DecisionStatus.REJECTED
    assert "SBOM_INSUFFICIENT_COMPONENTS" in {r.code for r in decision_empty.reasons}

    no_purl = _valid_evidence(
        sbom_components=(
            SbomComponent(name="fastapi", version="0.168.4", component_type="library"),
        )
    )
    decision_purl = evaluate_release(no_purl, _policy(), now=NOW)
    assert decision_purl.decision is DecisionStatus.REJECTED
    assert "SBOM_MISSING_PURL" in {r.code for r in decision_purl.reasons}


def test_evaluate_release_allows_operating_system_sbom_node_without_purl() -> None:
    evidence = _valid_evidence(
        sbom_components=(
            SbomComponent(name="alpine", version="3.25.1", component_type="operating-system"),
            SbomComponent(
                name="fastapi",
                version="0.168.4",
                purl="pkg:pypi/fastapi@0.168.4",
                component_type="library",
            ),
        )
    )

    decision = evaluate_release(evidence, _policy(), now=NOW)

    assert decision.decision is DecisionStatus.APPROVED
    assert decision.reasons == ()


def test_evaluate_release_rejects_stale_and_future_evidence() -> None:
    stale = _valid_evidence(timestamp=NOW - timedelta(hours=25))
    decision_stale = evaluate_release(stale, _policy(), now=NOW)
    assert decision_stale.decision is DecisionStatus.REJECTED
    assert "EVIDENCE_STALE" in {r.code for r in decision_stale.reasons}

    future = _valid_evidence(timestamp=NOW + timedelta(minutes=10))
    decision_future = evaluate_release(future, _policy(), now=NOW)
    assert decision_future.decision is DecisionStatus.REJECTED
    assert "EVIDENCE_FUTURE_TIMESTAMP" in {r.code for r in decision_future.reasons}


def test_evaluate_release_blocks_high_and_unfixed_vulnerabilities() -> None:
    findings = (
        VulnerabilityFinding(
            cve_id="CVE-2026-1001",
            package_name="busybox",
            installed_version="1.38.0-r9",
            fixed_version=None,
            severity=Severity.HIGH,
            target="alpine",
            status="affected",
        ),
    )

    decision = evaluate_release(_valid_evidence(findings=findings), _policy(), now=NOW)
    codes = {reason.code for reason in decision.reasons}

    assert decision.decision is DecisionStatus.REJECTED
    assert {"VULN_THRESHOLD_EXCEEDED", "UNFIXED_VULN_BLOCKED"} <= codes


def test_evaluate_release_applies_valid_non_critical_exception() -> None:
    finding = VulnerabilityFinding(
        cve_id="CVE-2026-1001",
        package_name="busybox",
        installed_version="1.38.0-r9",
        fixed_version=None,
        severity=Severity.HIGH,
        target="alpine",
    )
    exc = PolicyException(
        id="EXC-2026-01",
        cve_id="CVE-2026-1001",
        package_name="busybox",
        artifact_digest=DIGEST_A,
        reason="Temporary waiver while waiting for Alpine patch",
        approver="sec-lead",
        created_at=NOW - timedelta(days=1),
        expires_at=NOW + timedelta(days=7),
    )

    decision = evaluate_release(
        _valid_evidence(findings=(finding,)),
        _policy(exceptions=(exc,)),
        now=NOW,
    )

    assert decision.decision is DecisionStatus.APPROVED
    assert decision.applied_exceptions == ("EXC-2026-01",)


def test_evaluate_release_rejects_expired_ttl_exceeded_and_critical_exceptions() -> None:
    high_finding = VulnerabilityFinding(
        cve_id="CVE-2026-2001",
        package_name="busybox",
        installed_version="1.38.0-r9",
        fixed_version="1.38.0-r12",
        severity=Severity.HIGH,
        target="alpine",
    )
    expired_exc = PolicyException(
        id="EXC-EXPIRED",
        cve_id="CVE-2026-2001",
        package_name="busybox",
        repository=REPO_IMAGE,
        reason="Old waiver",
        approver="sec-lead",
        created_at=NOW - timedelta(days=10),
        expires_at=NOW - timedelta(seconds=1),
    )
    decision_expired = evaluate_release(
        _valid_evidence(findings=(high_finding,)),
        _policy(exceptions=(expired_exc,)),
        now=NOW,
    )
    assert decision_expired.decision is DecisionStatus.REJECTED
    assert {"EXCEPTION_EXPIRED", "VULN_THRESHOLD_EXCEEDED"} <= {
        r.code for r in decision_expired.reasons
    }

    over_ttl_exc = PolicyException(
        id="EXC-LONG",
        cve_id="CVE-2026-2001",
        package_name="busybox",
        repository=REPO_IMAGE,
        reason="Too long waiver",
        approver="sec-lead",
        created_at=NOW - timedelta(days=1),
        expires_at=NOW + timedelta(days=45),
    )
    decision_ttl = evaluate_release(
        _valid_evidence(findings=(high_finding,)),
        _policy(exceptions=(over_ttl_exc,)),
        now=NOW,
    )
    assert decision_ttl.decision is DecisionStatus.REJECTED
    assert "EXCEPTION_TTL_EXCEEDED" in {r.code for r in decision_ttl.reasons}

    critical_finding = VulnerabilityFinding(
        cve_id="CVE-2026-9999",
        package_name="openssl",
        installed_version="3.0.0",
        fixed_version="3.0.1",
        severity=Severity.CRITICAL,
        target="alpine",
    )
    critical_exc = PolicyException(
        id="EXC-CRIT",
        cve_id="CVE-2026-9999",
        package_name="openssl",
        artifact_digest=DIGEST_A,
        reason="Attempted critical waiver",
        approver="sec-lead",
        created_at=NOW - timedelta(days=1),
        expires_at=NOW + timedelta(days=5),
    )
    decision_crit = evaluate_release(
        _valid_evidence(findings=(critical_finding,)),
        _policy(exceptions=(critical_exc,), allow_critical=False),
        now=NOW,
    )
    assert decision_crit.decision is DecisionStatus.REJECTED
    assert {"EXCEPTION_FORBIDDEN_SEVERITY", "VULN_THRESHOLD_EXCEEDED"} <= {
        r.code for r in decision_crit.reasons
    }


def test_default_policy_file_loads_and_validates() -> None:
    policy_path = Path("policies/release-policy.json")
    policy = load_policy(policy_path)

    assert policy.require_digest_match is True
    assert REPO_SOURCE in policy.provenance.allowed_source_repos
    assert policy.vulnerability.max_allowed[Severity.CRITICAL] == 0
    assert policy.vulnerability.max_allowed[Severity.HIGH] == 0
    assert policy.exceptions.allow_critical is False
