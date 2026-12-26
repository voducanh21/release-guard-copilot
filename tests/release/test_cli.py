"""Tests for the release-guard CLI entrypoint."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from release_guard_copilot.cli import main

NOW = datetime(2026, 12, 26, 3, 0, tzinfo=UTC)
DIGEST_HEX = "a" * 64
DIGEST_A = f"sha256:{DIGEST_HEX}"
DIGEST_B = "sha256:" + "f" * 64
COMMIT_A = "b" * 40
REPO_IMAGE = "ghcr.io/voducanh21/release-guard-copilot"
REPO_SOURCE = "https://github.com/voducanh21/release-guard-copilot"


def _write_valid_bundle(
    tmp_path: Path, *, trivy_vulns: list[dict[str, object]] | None = None
) -> dict[str, Path]:
    sbom_path = tmp_path / "sbom.cdx.json"
    trivy_path = tmp_path / "trivy.json"
    prov_path = tmp_path / "provenance.json"
    policy_path = tmp_path / "policy.json"

    sbom_path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {
                    "timestamp": "2026-12-26T02:55:00Z",
                    "component": {
                        "type": "container",
                        "name": REPO_IMAGE,
                        "properties": [
                            {
                                "name": "aquasecurity:trivy:RepoDigest",
                                "value": f"{REPO_IMAGE}@{DIGEST_A}",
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
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    trivy_path.write_text(
        json.dumps(
            {
                "SchemaVersion": 2,
                "CreatedAt": "2026-12-26T02:56:00Z",
                "ArtifactName": f"{REPO_IMAGE}@{DIGEST_A}",
                "Metadata": {"RepoDigests": [f"{REPO_IMAGE}@{DIGEST_A}"]},
                "Results": [
                    {
                        "Target": "alpine",
                        "Vulnerabilities": trivy_vulns or [],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    prov_path.write_text(
        json.dumps(
            [
                {
                    "verificationResult": {
                        "signature": {
                            "certificate": {"issuer": "https://token.actions.githubusercontent.com"}
                        },
                        "verifiedTimestamps": [{"timestamp": "2026-12-26T02:54:00Z"}],
                        "statement": {
                            "_type": "https://in-toto.io/Statement/v1",
                            "subject": [{"name": REPO_IMAGE, "digest": {"sha256": DIGEST_HEX}}],
                            "predicateType": "https://slsa.dev/provenance/v1",
                            "predicate": {
                                "buildDefinition": {
                                    "externalParameters": {
                                        "workflow": {
                                            "repository": REPO_SOURCE,
                                            "ref": "refs/tags/v0.2.0",
                                        }
                                    },
                                    "resolvedDependencies": [
                                        {
                                            "uri": f"git+{REPO_SOURCE}@refs/tags/v0.2.0",
                                            "digest": {"gitCommit": COMMIT_A},
                                        }
                                    ],
                                },
                                "runDetails": {
                                    "builder": {
                                        "id": "https://github.com/actions/runner/github-hosted"
                                    },
                                    "metadata": {"finishedOn": "2026-12-26T02:54:00Z"},
                                },
                            },
                        },
                    }
                }
            ]
        ),
        encoding="utf-8",
    )

    policy_path.write_text(
        json.dumps(
            {
                "policy_version": "1.0.0",
                "require_digest_match": True,
                "max_evidence_age_hours": 24,
                "provenance": {
                    "required": True,
                    "require_verified_signature": True,
                    "allowed_source_repos": [REPO_SOURCE],
                    "allowed_builder_ids": ["https://github.com/actions/runner/github-hosted"],
                },
            }
        ),
        encoding="utf-8",
    )

    return {
        "sbom": sbom_path,
        "trivy": trivy_path,
        "provenance": prov_path,
        "policy": policy_path,
    }


def test_cli_evaluate_returns_0_when_approved_and_writes_decision_and_store(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bundle = _write_valid_bundle(tmp_path)
    out_path = tmp_path / "decision.json"
    store_path = tmp_path / "releases.jsonl"

    exit_code = main(
        [
            "evaluate",
            "--repository",
            REPO_IMAGE,
            "--digest",
            DIGEST_A,
            "--git-commit",
            COMMIT_A,
            "--tag",
            "v0.2.0",
            "--sbom",
            str(bundle["sbom"]),
            "--trivy",
            str(bundle["trivy"]),
            "--provenance",
            str(bundle["provenance"]),
            "--policy",
            str(bundle["policy"]),
            "--out",
            str(out_path),
            "--store",
            str(store_path),
            "--release-id",
            "rel-0.2.0",
        ],
        now=NOW,
    )

    assert exit_code == 0
    stdout_payload = json.loads(capsys.readouterr().out)
    assert stdout_payload["decision"] == "APPROVED"
    assert json.loads(out_path.read_text(encoding="utf-8"))["decision"] == "APPROVED"

    manifest_path = tmp_path / "release-manifest.json"
    promote_code = main(
        [
            "promote",
            "--store",
            str(store_path),
            "--release-id",
            "rel-0.2.0",
            "--actor",
            "release-bot",
            "--out",
            str(manifest_path),
        ],
        now=NOW,
    )
    assert promote_code == 0
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["immutable_ref"] == f"{REPO_IMAGE}@{DIGEST_A}"
    assert manifest["state"] == "RELEASED"


def test_cli_evaluate_returns_1_when_rejected_and_blocks_promote(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bundle = _write_valid_bundle(
        tmp_path,
        trivy_vulns=[
            {
                "VulnerabilityID": "CVE-2026-5555",
                "PkgName": "openssl",
                "InstalledVersion": "3.0.0",
                "FixedVersion": "3.0.1",
                "Severity": "HIGH",
            }
        ],
    )
    store_path = tmp_path / "releases.jsonl"

    exit_code = main(
        [
            "evaluate",
            "--repository",
            REPO_IMAGE,
            "--digest",
            DIGEST_A,
            "--git-commit",
            COMMIT_A,
            "--sbom",
            str(bundle["sbom"]),
            "--trivy",
            str(bundle["trivy"]),
            "--provenance",
            str(bundle["provenance"]),
            "--policy",
            str(bundle["policy"]),
            "--store",
            str(store_path),
            "--release-id",
            "rel-bad",
        ],
        now=NOW,
    )

    assert exit_code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["decision"] == "REJECTED"
    assert any(r["code"] == "VULN_THRESHOLD_EXCEEDED" for r in payload["reasons"])

    promote_code = main(
        [
            "promote",
            "--store",
            str(store_path),
            "--release-id",
            "rel-bad",
            "--actor",
            "release-bot",
        ],
        now=NOW,
    )
    assert promote_code == 1


def test_cli_evaluate_returns_2_on_corrupt_evidence_or_invalid_digest(
    tmp_path: Path,
) -> None:
    bundle = _write_valid_bundle(tmp_path)
    bad_sbom = tmp_path / "broken.json"
    bad_sbom.write_text("{broken", encoding="utf-8")

    exit_corrupt = main(
        [
            "evaluate",
            "--repository",
            REPO_IMAGE,
            "--digest",
            DIGEST_A,
            "--git-commit",
            COMMIT_A,
            "--sbom",
            str(bad_sbom),
            "--trivy",
            str(bundle["trivy"]),
            "--provenance",
            str(bundle["provenance"]),
            "--policy",
            str(bundle["policy"]),
        ],
        now=NOW,
    )
    assert exit_corrupt == 2

    exit_bad_digest = main(
        [
            "evaluate",
            "--repository",
            REPO_IMAGE,
            "--digest",
            "latest",
            "--git-commit",
            COMMIT_A,
            "--policy",
            str(bundle["policy"]),
        ],
        now=NOW,
    )
    assert exit_bad_digest == 2
