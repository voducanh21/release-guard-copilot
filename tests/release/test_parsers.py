"""Tests for CycloneDX SBOM, Trivy JSON, and SLSA v1 provenance parsers."""

import json

import pytest

from release_guard_copilot.release.models import Severity
from release_guard_copilot.release.parsers import (
    EvidenceParseError,
    parse_cyclonedx_sbom,
    parse_provenance_verification,
    parse_trivy_report,
)

DIGEST_HEX = "a" * 64
VALID_DIGEST = f"sha256:{DIGEST_HEX}"
VALID_COMMIT = "b" * 40


def test_parse_cyclonedx_sbom_extracts_trivy_repo_digest_and_components() -> None:
    payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "timestamp": "2026-12-26T02:00:00Z",
            "component": {
                "type": "container",
                "name": "ghcr.io/voducanh21/release-guard-copilot",
                "properties": [
                    {
                        "name": "aquasecurity:trivy:RepoDigest",
                        "value": f"ghcr.io/voducanh21/release-guard-copilot@{VALID_DIGEST}",
                    }
                ],
            },
        },
        "components": [
            {
                "type": "library",
                "name": "fastapi",
                "version": "0.168.4",
                "purl": "pkg:pypi/fastapi@0.168.4",
            },
            {
                "type": "library",
                "name": "uvicorn",
                "version": "0.58.0",
                "purl": "pkg:pypi/uvicorn@0.58.0",
            },
        ],
    }

    summary = parse_cyclonedx_sbom(json.dumps(payload))

    assert summary.bom_format == "CycloneDX"
    assert summary.spec_version == "1.6"
    assert summary.subject_name == "ghcr.io/voducanh21/release-guard-copilot"
    assert summary.subject_digest == VALID_DIGEST
    assert summary.generated_at is not None
    assert len(summary.components) == 2
    assert summary.components[0].purl == "pkg:pypi/fastapi@0.168.4"
    assert summary.content_sha256.startswith("sha256:")


def test_parse_cyclonedx_sbom_falls_back_to_component_sha256_hash() -> None:
    payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "component": {
                "name": "release-guard-copilot",
                "hashes": [{"alg": "SHA-256", "content": DIGEST_HEX}],
            }
        },
        "components": [
            {"name": "fastapi", "version": "0.168.4", "purl": "pkg:pypi/fastapi@0.168.4"}
        ],
    }

    summary = parse_cyclonedx_sbom(json.dumps(payload))

    assert summary.subject_digest == VALID_DIGEST


def test_parse_cyclonedx_sbom_rejects_malformed_json_or_missing_required_fields() -> None:
    with pytest.raises(EvidenceParseError, match="Invalid JSON"):
        parse_cyclonedx_sbom("{not-json")

    with pytest.raises(EvidenceParseError, match="bomFormat"):
        parse_cyclonedx_sbom(json.dumps({"specVersion": "1.6"}))


def test_parse_trivy_report_extracts_digests_and_findings() -> None:
    payload = {
        "SchemaVersion": 2,
        "CreatedAt": "2026-12-26T02:05:00Z",
        "ArtifactName": f"ghcr.io/voducanh21/release-guard-copilot@{VALID_DIGEST}",
        "Metadata": {
            "ImageID": "sha256:" + "c" * 64,
            "RepoDigests": [f"ghcr.io/voducanh21/release-guard-copilot@{VALID_DIGEST}"],
        },
        "Results": [
            {
                "Target": "release-guard-copilot (alpine 3.25.1)",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2026-124747",
                        "PkgName": "busybox",
                        "InstalledVersion": "1.38.0-r9",
                        "FixedVersion": "1.38.0-r12",
                        "Severity": "HIGH",
                        "Status": "fixed",
                    },
                    {
                        "VulnerabilityID": "CVE-2026-99999",
                        "PkgName": "libfoo",
                        "InstalledVersion": "1.0.0",
                        "Severity": "CRITICAL",
                        "Status": "affected",
                    },
                ],
            },
            {
                "Target": "app/.venv/lib/python3.12/site-packages/fastapi/METADATA",
            },
        ],
    }

    report = parse_trivy_report(json.dumps(payload))

    assert report.schema_version == 2
    assert VALID_DIGEST in report.artifact_digests
    assert report.scanned_at is not None
    assert len(report.findings) == 2
    assert report.findings[0].severity is Severity.HIGH
    assert report.findings[0].is_fixed is True
    assert report.findings[1].severity is Severity.CRITICAL
    assert report.findings[1].is_fixed is False


def test_parse_trivy_report_rejects_invalid_schema() -> None:
    with pytest.raises(EvidenceParseError, match="SchemaVersion"):
        parse_trivy_report(json.dumps({"Results": []}))


def test_parse_provenance_from_gh_attestation_verify_json() -> None:
    gh_verify_output = [
        {
            "verificationResult": {
                "signature": {
                    "certificate": {"issuer": "https://token.actions.githubusercontent.com"}
                },
                "verifiedTimestamps": [{"timestamp": "2026-12-26T02:04:00Z"}],
                "statement": {
                    "_type": "https://in-toto.io/Statement/v1",
                    "subject": [
                        {
                            "name": "ghcr.io/voducanh21/release-guard-copilot",
                            "digest": {"sha256": DIGEST_HEX},
                        }
                    ],
                    "predicateType": "https://slsa.dev/provenance/v1",
                    "predicate": {
                        "buildDefinition": {
                            "buildType": "https://actions.github.io/buildtypes/workflow/v1",
                            "externalParameters": {
                                "workflow": {
                                    "repository": "https://github.com/voducanh21/release-guard-copilot",
                                    "ref": "refs/tags/v0.2.0",
                                }
                            },
                            "resolvedDependencies": [
                                {
                                    "uri": "git+https://github.com/voducanh21/release-guard-copilot@refs/tags/v0.2.0",
                                    "digest": {"gitCommit": VALID_COMMIT},
                                }
                            ],
                        },
                        "runDetails": {
                            "builder": {"id": "https://github.com/actions/runner/github-hosted"},
                            "metadata": {"finishedOn": "2026-12-26T02:03:55Z"},
                        },
                    },
                },
            }
        }
    ]

    summary = parse_provenance_verification(json.dumps(gh_verify_output))

    assert summary.statement_type == "https://in-toto.io/Statement/v1"
    assert summary.predicate_type == "https://slsa.dev/provenance/v1"
    assert summary.subject_digests == (VALID_DIGEST,)
    assert summary.source_repository == "https://github.com/voducanh21/release-guard-copilot"
    assert summary.git_commit == VALID_COMMIT
    assert summary.builder_id == "https://github.com/actions/runner/github-hosted"
    assert summary.workflow_ref == "refs/tags/v0.2.0"
    assert summary.built_at is not None
    assert summary.signature_verified is True
    assert summary.verifier == "gh-attestation-verify"


def test_parse_raw_unsigned_in_toto_statement_marks_signature_unverified() -> None:
    raw_statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "app", "digest": {"sha256": DIGEST_HEX}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "externalParameters": {
                    "workflow": {
                        "repository": "https://github.com/voducanh21/release-guard-copilot"
                    }
                },
                "resolvedDependencies": [{"uri": "git+...", "digest": {"gitCommit": VALID_COMMIT}}],
            },
            "runDetails": {"builder": {"id": "https://github.com/actions/runner/github-hosted"}},
        },
    }

    summary = parse_provenance_verification(json.dumps(raw_statement))

    assert summary.signature_verified is False
    assert summary.verifier is None
    assert summary.subject_digests == (VALID_DIGEST,)


def test_parse_provenance_envelope_respects_explicit_verified_flag() -> None:
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "app", "digest": {"sha256": DIGEST_HEX}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "externalParameters": {
                    "workflow": {
                        "repository": "https://github.com/voducanh21/release-guard-copilot"
                    }
                },
                "resolvedDependencies": [{"uri": "git+...", "digest": {"gitCommit": VALID_COMMIT}}],
            },
            "runDetails": {"builder": {"id": "https://github.com/actions/runner"}},
        },
    }

    verified = parse_provenance_verification(
        json.dumps({"verified": True, "verifier": "gh-attestation-verify", "statement": statement})
    )
    unverified = parse_provenance_verification(
        json.dumps({"verified": False, "verifier": "gh-attestation-verify", "statement": statement})
    )

    assert verified.signature_verified is True
    assert verified.verifier == "gh-attestation-verify"
    assert unverified.signature_verified is False


def test_parse_provenance_rejects_empty_or_invalid_payload() -> None:
    with pytest.raises(EvidenceParseError, match="(?i)attestation"):
        parse_provenance_verification(json.dumps([]))

    with pytest.raises(EvidenceParseError, match="statement"):
        parse_provenance_verification(json.dumps({"verified": True}))
