"""Immutable Pydantic v2 domain models for supply-chain gates and release policies."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Annotated

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

DIGEST_PATTERN = r"^sha256:[0-9a-f]{64}$"
GIT_COMMIT_PATTERN = r"^[0-9a-f]{40}$"

Sha256Digest = Annotated[str, StringConstraints(pattern=DIGEST_PATTERN)]
GitCommitSha = Annotated[str, StringConstraints(pattern=GIT_COMMIT_PATTERN)]


class Severity(StrEnum):
    """Normalized vulnerability severities."""

    UNKNOWN = "UNKNOWN"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class DecisionStatus(StrEnum):
    """Deterministic release gate outcome."""

    APPROVED = "APPROVED"
    REJECTED = "REJECTED"


class GateName(StrEnum):
    """Logical supply-chain gate identifiers."""

    INTEGRITY = "integrity"
    FRESHNESS = "freshness"
    SBOM = "sbom"
    VULNERABILITY = "vulnerability"
    EXCEPTION = "exception"
    PROVENANCE = "provenance"


class ArtifactRef(BaseModel):
    """Immutable artifact identity anchored by a SHA-256 digest and Git commit."""

    model_config = ConfigDict(frozen=True)

    repository: str
    digest: Sha256Digest
    git_commit: GitCommitSha
    tag: str | None = None

    @field_validator("repository")
    @classmethod
    def _validate_repository(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("repository must be non-empty")
        if "@" in cleaned:
            raise ValueError("repository must not include a digest suffix")
        if ":" in cleaned.rsplit("/", maxsplit=1)[-1]:
            raise ValueError("repository must not include a mutable tag suffix")
        return cleaned

    @property
    def immutable_ref(self) -> str:
        """Return the canonical digest-pinned OCI artifact reference."""
        return f"{self.repository}@{self.digest}"


class SbomComponent(BaseModel):
    """Normalized component entry from an SBOM document."""

    model_config = ConfigDict(frozen=True)

    name: str
    version: str | None = None
    purl: str | None = None
    component_type: str | None = None


class SbomSummary(BaseModel):
    """Parsed and validated summary of a CycloneDX SBOM artifact."""

    model_config = ConfigDict(frozen=True)

    bom_format: str
    spec_version: str
    subject_name: str | None = None
    subject_digest: str | None = None
    generated_at: datetime | None = None
    components: tuple[SbomComponent, ...] = ()
    content_sha256: Sha256Digest


class VulnerabilityFinding(BaseModel):
    """Normalized vulnerability finding extracted from a scanner report."""

    model_config = ConfigDict(frozen=True)

    cve_id: str
    package_name: str
    installed_version: str
    fixed_version: str | None = None
    severity: Severity
    target: str
    status: str | None = None

    @property
    def is_fixed(self) -> bool:
        """Return True when an upstream fixed version is available."""
        return self.fixed_version is not None and self.fixed_version.strip() != ""


class VulnerabilityReport(BaseModel):
    """Parsed Trivy vulnerability scan report."""

    model_config = ConfigDict(frozen=True)

    schema_version: int
    artifact_name: str | None = None
    artifact_digests: tuple[str, ...] = ()
    scanned_at: datetime | None = None
    findings: tuple[VulnerabilityFinding, ...] = ()
    content_sha256: Sha256Digest


class ProvenanceSummary(BaseModel):
    """Parsed in-toto SLSA v1 provenance and external verification state."""

    model_config = ConfigDict(frozen=True)

    statement_type: str
    predicate_type: str
    subject_digests: tuple[str, ...] = ()
    source_repository: str | None = None
    git_commit: str | None = None
    builder_id: str | None = None
    workflow_ref: str | None = None
    built_at: datetime | None = None
    signature_verified: bool = False
    verifier: str | None = None
    content_sha256: Sha256Digest


class PolicyException(BaseModel):
    """Time-bounded, scoped, approver-attributed vulnerability exception."""

    model_config = ConfigDict(frozen=True)

    id: str = Field(min_length=1)
    cve_id: str = Field(min_length=1)
    package_name: str = Field(min_length=1)
    repository: str | None = None
    artifact_digest: Sha256Digest | None = None
    reason: str = Field(min_length=1)
    approver: str = Field(min_length=1)
    created_at: datetime
    expires_at: datetime

    @model_validator(mode="after")
    def _validate_exception(self) -> PolicyException:
        if not self.repository and not self.artifact_digest:
            raise ValueError("PolicyException must scope to a repository or artifact_digest")
        if self.created_at.tzinfo is None or self.expires_at.tzinfo is None:
            raise ValueError("PolicyException timestamps must be timezone-aware")
        if self.expires_at <= self.created_at:
            raise ValueError("PolicyException expires_at must be strictly after created_at")
        return self


class SbomPolicyConfig(BaseModel):
    """Policy rules governing SBOM verification."""

    model_config = ConfigDict(frozen=True)

    required: bool = True
    allowed_formats: tuple[str, ...] = ("CycloneDX",)
    min_spec_version: str = "1.4"
    min_components: int = Field(default=1, ge=0)
    require_purl: bool = True


class VulnerabilityPolicyConfig(BaseModel):
    """Policy rules governing vulnerability thresholds and unfixed CVEs."""

    model_config = ConfigDict(frozen=True)

    required: bool = True
    max_allowed: dict[Severity, int] = Field(
        default_factory=lambda: {
            Severity.CRITICAL: 0,
            Severity.HIGH: 0,
        }
    )
    fail_on_unfixed_severities: tuple[Severity, ...] = (Severity.CRITICAL, Severity.HIGH)

    @field_validator("max_allowed")
    @classmethod
    def _validate_non_negative_limits(cls, value: dict[Severity, int]) -> dict[Severity, int]:
        for severity, limit in value.items():
            if limit < 0:
                raise ValueError(f"max_allowed for {severity} must be >= 0")
        return value


class ProvenancePolicyConfig(BaseModel):
    """Policy rules governing SLSA provenance and signature verification."""

    model_config = ConfigDict(frozen=True)

    required: bool = True
    require_verified_signature: bool = True
    allowed_predicate_types: tuple[str, ...] = ("https://slsa.dev/provenance/v1",)
    allowed_source_repos: tuple[str, ...] = ()
    allowed_builder_ids: tuple[str, ...] = (
        "https://github.com/actions/runner/github-hosted",
        "https://github.com/actions/runner",
    )


class ExceptionPolicyConfig(BaseModel):
    """Governance rules for temporary vulnerability exceptions."""

    model_config = ConfigDict(frozen=True)

    allow_critical: bool = False
    max_ttl_days: int = Field(default=30, ge=1)
    entries: tuple[PolicyException, ...] = ()


class ReleasePolicy(BaseModel):
    """Top-level declarative release policy evaluated by the policy engine."""

    model_config = ConfigDict(frozen=True)

    policy_version: str = "1.0.0"
    require_digest_match: bool = True
    max_evidence_age_hours: int = Field(default=24, ge=1)
    max_clock_skew_minutes: int = Field(default=5, ge=0)
    sbom: SbomPolicyConfig = Field(default_factory=SbomPolicyConfig)
    vulnerability: VulnerabilityPolicyConfig = Field(default_factory=VulnerabilityPolicyConfig)
    provenance: ProvenancePolicyConfig = Field(default_factory=ProvenancePolicyConfig)
    exceptions: ExceptionPolicyConfig = Field(default_factory=ExceptionPolicyConfig)


class DecisionReason(BaseModel):
    """Machine-readable explanation for a gate failure."""

    model_config = ConfigDict(frozen=True)

    code: str
    gate: GateName
    message: str
    details: dict[str, object] = Field(default_factory=dict)


class PolicyDecision(BaseModel):
    """Structured deterministic release evaluation result."""

    model_config = ConfigDict(frozen=True)

    decision: DecisionStatus
    artifact: ArtifactRef
    policy_version: str
    evaluated_at: datetime
    reasons: tuple[DecisionReason, ...] = ()
    applied_exceptions: tuple[str, ...] = ()
    evidence_hashes: dict[str, Sha256Digest] = Field(default_factory=dict)


class ReleaseEvidence(BaseModel):
    """Collected supply-chain evidence bundle for a single candidate artifact."""

    model_config = ConfigDict(frozen=True)

    artifact: ArtifactRef
    sbom: SbomSummary | None = None
    vulnerability_report: VulnerabilityReport | None = None
    provenance: ProvenanceSummary | None = None
