"""Deterministic parsers for CycloneDX SBOM, Trivy JSON, and SLSA v1 provenance."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from urllib.parse import unquote

from release_guard_copilot.release.models import (
    ProvenanceSummary,
    SbomComponent,
    SbomSummary,
    Severity,
    VulnerabilityFinding,
    VulnerabilityReport,
)

_SHA256_RE = re.compile(r"sha256:[0-9a-f]{64}")


class EvidenceParseError(ValueError):
    """Raised when a supply-chain evidence payload is malformed or incomplete."""


def sha256_bytes(data: bytes) -> str:
    """Return a canonical sha256:<64-hex> digest of raw bytes."""
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def _to_bytes(raw: bytes | str) -> bytes:
    return raw if isinstance(raw, bytes) else raw.encode("utf-8")


def _load_json(raw: bytes | str) -> tuple[object, str]:
    data = _to_bytes(raw)
    digest = sha256_bytes(data)
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvidenceParseError(f"Invalid JSON evidence payload: {exc}") from exc
    return parsed, digest


def _parse_timestamp(raw_value: object) -> datetime | None:
    if not isinstance(raw_value, str) or not raw_value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(raw_value.strip())
    except ValueError as exc:
        raise EvidenceParseError(f"Invalid ISO-8601 timestamp: {raw_value!r}") from exc
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _extract_sha256_digest(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = unquote(value).strip().lower()
    match = _SHA256_RE.search(normalized)
    if match:
        return match.group(0)
    return None


def _extract_sbom_subject_digest(component: dict[str, object]) -> str | None:
    properties = component.get("properties")
    repo_digest: str | None = None
    image_id: str | None = None
    if isinstance(properties, list):
        for prop in properties:
            if not isinstance(prop, dict):
                continue
            prop_name = prop.get("name")
            prop_value = prop.get("value")
            if prop_name == "aquasecurity:trivy:RepoDigest":
                repo_digest = _extract_sha256_digest(prop_value)
            elif prop_name == "aquasecurity:trivy:ImageID":
                image_id = _extract_sha256_digest(prop_value)

    if repo_digest:
        return repo_digest

    hashes = component.get("hashes")
    if isinstance(hashes, list):
        for entry in hashes:
            if not isinstance(entry, dict):
                continue
            alg = str(entry.get("alg", "")).strip().upper()
            content = entry.get("content")
            if alg in {"SHA-256", "SHA256"} and isinstance(content, str):
                candidate = f"sha256:{content.strip().lower()}"
                if _SHA256_RE.fullmatch(candidate):
                    return candidate

    if image_id:
        return image_id

    return _extract_sha256_digest(component.get("purl"))


def parse_cyclonedx_sbom(raw: bytes | str) -> SbomSummary:
    """Parse a CycloneDX JSON SBOM into a normalized SbomSummary."""
    payload, content_sha256 = _load_json(raw)
    if not isinstance(payload, dict):
        raise EvidenceParseError("CycloneDX SBOM root must be a JSON object")

    bom_format = payload.get("bomFormat")
    spec_version = payload.get("specVersion")
    if not isinstance(bom_format, str) or not bom_format.strip():
        raise EvidenceParseError("CycloneDX SBOM missing required string field 'bomFormat'")
    if not isinstance(spec_version, str) or not spec_version.strip():
        raise EvidenceParseError("CycloneDX SBOM missing required string field 'specVersion'")

    metadata = payload.get("metadata")
    generated_at: datetime | None = None
    subject_name: str | None = None
    subject_digest: str | None = None

    if isinstance(metadata, dict):
        generated_at = _parse_timestamp(metadata.get("timestamp"))
        component = metadata.get("component")
        if isinstance(component, dict):
            raw_name = component.get("name")
            if isinstance(raw_name, str) and raw_name.strip():
                subject_name = raw_name.strip()
            subject_digest = _extract_sbom_subject_digest(component)

    raw_components = payload.get("components", [])
    if not isinstance(raw_components, list):
        raise EvidenceParseError("CycloneDX SBOM field 'components' must be a list")

    components: list[SbomComponent] = []
    for item in raw_components:
        if not isinstance(item, dict):
            raise EvidenceParseError("CycloneDX SBOM component entries must be objects")
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise EvidenceParseError("CycloneDX SBOM component missing 'name'")
        components.append(
            SbomComponent(
                name=name.strip(),
                version=str(item["version"]).strip() if item.get("version") is not None else None,
                purl=str(item["purl"]).strip() if isinstance(item.get("purl"), str) else None,
                component_type=str(item["type"]).strip()
                if isinstance(item.get("type"), str)
                else None,
            )
        )

    return SbomSummary(
        bom_format=bom_format.strip(),
        spec_version=spec_version.strip(),
        subject_name=subject_name,
        subject_digest=subject_digest,
        generated_at=generated_at,
        components=tuple(components),
        content_sha256=content_sha256,
    )


def _normalize_severity(raw_severity: object) -> Severity:
    if not isinstance(raw_severity, str):
        return Severity.UNKNOWN
    try:
        return Severity(raw_severity.strip().upper())
    except ValueError:
        return Severity.UNKNOWN


def parse_trivy_report(raw: bytes | str) -> VulnerabilityReport:
    """Parse a Trivy JSON report into a normalized VulnerabilityReport."""
    payload, content_sha256 = _load_json(raw)
    if not isinstance(payload, dict):
        raise EvidenceParseError("Trivy report root must be a JSON object")

    schema_version = payload.get("SchemaVersion")
    if (
        isinstance(schema_version, bool)
        or not isinstance(schema_version, int)
        or schema_version < 2
    ):
        raise EvidenceParseError("Trivy report missing valid integer 'SchemaVersion' >= 2")

    artifact_name_raw = payload.get("ArtifactName")
    artifact_name = artifact_name_raw.strip() if isinstance(artifact_name_raw, str) else None
    scanned_at = _parse_timestamp(payload.get("CreatedAt"))

    digests: list[str] = []

    def _add_digest(candidate: object) -> None:
        extracted = _extract_sha256_digest(candidate)
        if extracted and extracted not in digests:
            digests.append(extracted)

    metadata = payload.get("Metadata")
    if isinstance(metadata, dict):
        repo_digests = metadata.get("RepoDigests")
        if isinstance(repo_digests, list):
            for entry in repo_digests:
                _add_digest(entry)
        _add_digest(metadata.get("ImageID"))
    _add_digest(artifact_name)

    raw_results = payload.get("Results", [])
    if raw_results is None:
        raw_results = []
    if not isinstance(raw_results, list):
        raise EvidenceParseError("Trivy report field 'Results' must be a list")

    findings: list[VulnerabilityFinding] = []
    for result in raw_results:
        if not isinstance(result, dict):
            raise EvidenceParseError("Trivy result entries must be objects")
        target = str(result.get("Target", "unknown"))
        vulns = result.get("Vulnerabilities")
        if vulns is None:
            continue
        if not isinstance(vulns, list):
            raise EvidenceParseError("Trivy 'Vulnerabilities' field must be a list or null")
        for vuln in vulns:
            if not isinstance(vuln, dict):
                raise EvidenceParseError("Trivy vulnerability entries must be objects")
            cve_id = vuln.get("VulnerabilityID")
            pkg_name = vuln.get("PkgName")
            installed = vuln.get("InstalledVersion")
            if not isinstance(cve_id, str) or not isinstance(pkg_name, str):
                raise EvidenceParseError(
                    "Trivy vulnerability missing 'VulnerabilityID' or 'PkgName'"
                )
            fixed_raw = vuln.get("FixedVersion")
            fixed_version = (
                fixed_raw.strip() if isinstance(fixed_raw, str) and fixed_raw.strip() else None
            )
            status_raw = vuln.get("Status")
            findings.append(
                VulnerabilityFinding(
                    cve_id=cve_id.strip(),
                    package_name=pkg_name.strip(),
                    installed_version=str(installed).strip() if installed is not None else "",
                    fixed_version=fixed_version,
                    severity=_normalize_severity(vuln.get("Severity")),
                    target=target,
                    status=status_raw.strip() if isinstance(status_raw, str) else None,
                )
            )

    return VulnerabilityReport(
        schema_version=schema_version,
        artifact_name=artifact_name,
        artifact_digests=tuple(digests),
        scanned_at=scanned_at,
        findings=tuple(findings),
        content_sha256=content_sha256,
    )


def _unwrap_provenance_payload(
    payload: object,
) -> tuple[dict[str, object], bool, str | None, datetime | None]:
    if isinstance(payload, list):
        if not payload:
            raise EvidenceParseError("Attestation verification array is empty")
        first = payload[0]
        if not isinstance(first, dict):
            raise EvidenceParseError("Attestation verification entry must be an object")
        verification_result = first.get("verificationResult")
        if not isinstance(verification_result, dict):
            raise EvidenceParseError("Attestation entry missing 'verificationResult'")
        statement = verification_result.get("statement")
        if not isinstance(statement, dict):
            raise EvidenceParseError("Attestation verificationResult missing 'statement'")
        has_signature = isinstance(verification_result.get("signature"), dict) and bool(
            verification_result["signature"]
        )
        verified_timestamps = verification_result.get("verifiedTimestamps")
        verified_ts: datetime | None = None
        if isinstance(verified_timestamps, list) and verified_timestamps:
            first_ts = verified_timestamps[0]
            if isinstance(first_ts, dict):
                verified_ts = _parse_timestamp(first_ts.get("timestamp"))
        return statement, has_signature, "gh-attestation-verify", verified_ts

    if not isinstance(payload, dict):
        raise EvidenceParseError("Provenance payload must be a JSON object or verification list")

    if "statement" in payload or "verified" in payload:
        statement = payload.get("statement")
        if not isinstance(statement, dict):
            raise EvidenceParseError("Verification envelope missing 'statement' object")
        verified = payload.get("verified") is True
        verifier_raw = payload.get("verifier")
        verifier = verifier_raw.strip() if isinstance(verifier_raw, str) else None
        return statement, verified, verifier, None

    if "_type" in payload and "predicateType" in payload:
        return payload, False, None, None

    raise EvidenceParseError("Unrecognized provenance or attestation verification payload")


def parse_provenance_verification(raw: bytes | str) -> ProvenanceSummary:
    """Parse SLSA v1 provenance and external verification status.

    Raw unsigned in-toto statements are parsed with signature_verified=False so
    that the policy engine never treats unverified JSON as cryptographically signed.
    """
    payload, content_sha256 = _load_json(raw)
    statement, signature_verified, verifier, verified_ts = _unwrap_provenance_payload(payload)

    statement_type = statement.get("_type")
    predicate_type = statement.get("predicateType")
    if not isinstance(statement_type, str) or not isinstance(predicate_type, str):
        raise EvidenceParseError("in-toto statement missing '_type' or 'predicateType'")

    subjects = statement.get("subject")
    subject_digests: list[str] = []
    if isinstance(subjects, list):
        for entry in subjects:
            if not isinstance(entry, dict):
                continue
            digest_map = entry.get("digest")
            if isinstance(digest_map, dict) and isinstance(digest_map.get("sha256"), str):
                candidate = f"sha256:{digest_map['sha256'].strip().lower()}"
                if _SHA256_RE.fullmatch(candidate) and candidate not in subject_digests:
                    subject_digests.append(candidate)

    predicate = statement.get("predicate")
    source_repository: str | None = None
    workflow_ref: str | None = None
    git_commit: str | None = None
    builder_id: str | None = None
    built_at: datetime | None = verified_ts

    if isinstance(predicate, dict):
        build_def = predicate.get("buildDefinition")
        if isinstance(build_def, dict):
            ext_params = build_def.get("externalParameters")
            if isinstance(ext_params, dict):
                workflow = ext_params.get("workflow")
                if isinstance(workflow, dict):
                    repo_raw = workflow.get("repository")
                    ref_raw = workflow.get("ref")
                    if isinstance(repo_raw, str) and repo_raw.strip():
                        source_repository = repo_raw.strip()
                    if isinstance(ref_raw, str) and ref_raw.strip():
                        workflow_ref = ref_raw.strip()

            resolved = build_def.get("resolvedDependencies")
            if isinstance(resolved, list):
                for dep in resolved:
                    if not isinstance(dep, dict):
                        continue
                    dep_digest = dep.get("digest")
                    if isinstance(dep_digest, dict):
                        commit_raw = dep_digest.get("gitCommit") or dep_digest.get("sha1")
                        if isinstance(commit_raw, str) and commit_raw.strip():
                            git_commit = commit_raw.strip().lower()
                            break

        run_details = predicate.get("runDetails")
        if isinstance(run_details, dict):
            builder = run_details.get("builder")
            if isinstance(builder, dict) and isinstance(builder.get("id"), str):
                builder_id = builder["id"].strip()
            run_meta = run_details.get("metadata")
            if isinstance(run_meta, dict):
                finished = _parse_timestamp(run_meta.get("finishedOn"))
                started = _parse_timestamp(run_meta.get("startedOn"))
                built_at = finished or started or built_at

    return ProvenanceSummary(
        statement_type=statement_type.strip(),
        predicate_type=predicate_type.strip(),
        subject_digests=tuple(subject_digests),
        source_repository=source_repository,
        git_commit=git_commit,
        builder_id=builder_id,
        workflow_ref=workflow_ref,
        built_at=built_at,
        signature_verified=signature_verified,
        verifier=verifier,
        content_sha256=content_sha256,
    )
