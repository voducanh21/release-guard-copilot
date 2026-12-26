"""Tests for Milestone 2 supply-chain domain models and policy schemas."""

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from release_guard_copilot.release.models import (
    ArtifactRef,
    ExceptionPolicyConfig,
    PolicyException,
    ProvenancePolicyConfig,
    ReleasePolicy,
    Severity,
    VulnerabilityPolicyConfig,
)

VALID_DIGEST = "sha256:" + "a" * 64
VALID_COMMIT = "b" * 40


def test_artifact_ref_accepts_valid_immutable_digest_and_commit() -> None:
    artifact = ArtifactRef(
        repository="ghcr.io/voducanh21/release-guard-copilot",
        digest=VALID_DIGEST,
        git_commit=VALID_COMMIT,
        tag="v0.1.0",
    )

    assert artifact.immutable_ref == f"ghcr.io/voducanh21/release-guard-copilot@{VALID_DIGEST}"


@pytest.mark.parametrize(
    "bad_digest",
    [
        "latest",
        "v0.1.0",
        "sha256:not-hex",
        "sha256:" + "a" * 63,
        "sha256:" + "A" * 64,
        "md5:" + "a" * 32,
        "",
    ],
)
def test_artifact_ref_rejects_mutable_tags_or_invalid_digests(bad_digest: str) -> None:
    with pytest.raises(ValidationError):
        ArtifactRef(
            repository="ghcr.io/voducanh21/release-guard-copilot",
            digest=bad_digest,
            git_commit=VALID_COMMIT,
        )


@pytest.mark.parametrize("bad_commit", ["main", "abc123", "z" * 40, "B" * 40])
def test_artifact_ref_rejects_invalid_git_commit(bad_commit: str) -> None:
    with pytest.raises(ValidationError):
        ArtifactRef(
            repository="ghcr.io/voducanh21/release-guard-copilot",
            digest=VALID_DIGEST,
            git_commit=bad_commit,
        )


def test_artifact_ref_accepts_registry_host_port_without_tag() -> None:
    artifact = ArtifactRef(
        repository="localhost:5000/release-guard-copilot",
        digest=VALID_DIGEST,
        git_commit=VALID_COMMIT,
    )

    assert artifact.immutable_ref == f"localhost:5000/release-guard-copilot@{VALID_DIGEST}"


def test_artifact_ref_rejects_repository_with_tag_or_digest_suffix() -> None:
    with pytest.raises(ValidationError, match="repository"):
        ArtifactRef(
            repository="ghcr.io/voducanh21/release-guard-copilot:latest",
            digest=VALID_DIGEST,
            git_commit=VALID_COMMIT,
        )

    with pytest.raises(ValidationError, match="repository"):
        ArtifactRef(
            repository=f"ghcr.io/voducanh21/release-guard-copilot@{VALID_DIGEST}",
            digest=VALID_DIGEST,
            git_commit=VALID_COMMIT,
        )


def test_policy_exception_requires_scope_and_future_expiry() -> None:
    now = datetime(2026, 12, 26, 0, 0, tzinfo=UTC)

    with pytest.raises(ValidationError, match="repository or artifact_digest"):
        PolicyException(
            id="EXC-001",
            cve_id="CVE-2026-0001",
            package_name="openssl",
            reason="Mitigated by network boundary",
            approver="sec-lead",
            created_at=now,
            expires_at=now + timedelta(days=7),
        )

    with pytest.raises(ValidationError, match="expires_at"):
        PolicyException(
            id="EXC-002",
            cve_id="CVE-2026-0001",
            package_name="openssl",
            repository="ghcr.io/voducanh21/release-guard-copilot",
            reason="Invalid expiry",
            approver="sec-lead",
            created_at=now,
            expires_at=now,
        )


def test_policy_exception_requires_timezone_aware_timestamps() -> None:
    naive = datetime(2026, 12, 26, 0, 0)

    with pytest.raises(ValidationError, match="timezone-aware"):
        PolicyException(
            id="EXC-003",
            cve_id="CVE-2026-0001",
            package_name="openssl",
            artifact_digest=VALID_DIGEST,
            reason="Mitigated",
            approver="sec-lead",
            created_at=naive,
            expires_at=naive + timedelta(days=1),
        )


def test_release_policy_defaults_are_fail_closed() -> None:
    policy = ReleasePolicy(
        provenance=ProvenancePolicyConfig(
            allowed_source_repos=("https://github.com/voducanh21/release-guard-copilot",),
        ),
    )

    assert policy.require_digest_match is True
    assert policy.sbom.required is True
    assert policy.sbom.allowed_formats == ("CycloneDX",)
    assert policy.vulnerability.required is True
    assert policy.vulnerability.max_allowed[Severity.CRITICAL] == 0
    assert policy.vulnerability.max_allowed[Severity.HIGH] == 0
    assert Severity.CRITICAL in policy.vulnerability.fail_on_unfixed_severities
    assert Severity.HIGH in policy.vulnerability.fail_on_unfixed_severities
    assert policy.provenance.required is True
    assert policy.provenance.require_verified_signature is True
    assert policy.exceptions.allow_critical is False


def test_release_policy_rejects_negative_thresholds() -> None:
    with pytest.raises(ValidationError):
        VulnerabilityPolicyConfig(max_allowed={Severity.HIGH: -1})

    with pytest.raises(ValidationError):
        ExceptionPolicyConfig(max_ttl_days=0)
