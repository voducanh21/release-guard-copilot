# Release Policy and Controlled-Release Specification

This document defines the Milestone 2 supply-chain policy schema, deterministic gate rules, exception governance, and controlled-release lifecycle enforced by `release-guard`.

---

## 1. Artifact Identity & Integrity

- Every candidate artifact is identified exclusively by an immutable `ArtifactRef`:
  - `repository`: OCI repository without a tag or digest suffix (e.g., `ghcr.io/voducanh21/release-guard-copilot`).
  - `digest`: Lowercase SHA-256 digest matching `^sha256:[0-9a-f]{64}$`.
  - `git_commit`: 40-character lowercase Git commit SHA.
  - `tag`: Optional display metadata only; never trusted as artifact identity.
- When `require_digest_match` is `true` (default), the SBOM subject digest, Trivy report digest, and verified SLSA provenance subject digest must all match `ArtifactRef.digest`, and the provenance Git commit must match `ArtifactRef.git_commit`.

---

## 2. Policy Schema (`policies/release-policy.json`)

| Field | Default | Meaning |
| --- | --- | --- |
| `policy_version` | `"1.0.0"` | Version recorded in every `PolicyDecision` for auditability. |
| `require_digest_match` | `true` | Enforce cross-artifact digest consistency across SBOM, Trivy, and provenance. |
| `max_evidence_age_hours` | `24` | Reject evidence older than this window relative to evaluation time. |
| `max_clock_skew_minutes` | `5` | Reject evidence timestamps further in the future than this skew limit. |
| `sbom.required` | `true` | Require CycloneDX SBOM presence. |
| `sbom.allowed_formats` | `["CycloneDX"]` | Allowed SBOM `bomFormat` values. |
| `sbom.min_spec_version` | `"1.4"` | Minimum accepted CycloneDX `specVersion`. |
| `sbom.min_components` | `1` | Minimum component inventory size. |
| `sbom.require_purl` | `true` | Require a non-empty `purl` on every package component (excluding CycloneDX `operating-system` metadata nodes). |
| `vulnerability.required` | `true` | Require Trivy JSON report presence. |
| `vulnerability.max_allowed` | `{"CRITICAL": 0, "HIGH": 0}` | Maximum non-exempt findings allowed per severity. |
| `vulnerability.fail_on_unfixed_severities` | `["CRITICAL", "HIGH"]` | Block unfixed vulnerabilities at these severities unless covered by a valid exception. |
| `provenance.required` | `true` | Require SLSA provenance evidence. |
| `provenance.require_verified_signature` | `true` | Require external cryptographic verification (`gh attestation verify`). Raw unsigned statements always fail. |
| `provenance.allowed_predicate_types` | `["https://slsa.dev/provenance/v1"]` | Accepted in-toto provenance predicates. |
| `provenance.allowed_source_repos` | `["https://github.com/voducanh21/release-guard-copilot"]` | Trusted source repository allowlist. |
| `provenance.allowed_builder_ids` | GitHub Actions hosted runners | Trusted SLSA builder IDs. |
| `exceptions.allow_critical` | `false` | Disallow waiving `CRITICAL` CVEs by default. |
| `exceptions.max_ttl_days` | `30` | Maximum allowed lifetime (`expires_at - created_at`) for any exception. |

---

## 3. Machine-Readable Decision Reason Codes

The policy engine evaluates every gate without short-circuiting and returns `APPROVED` **only** when zero reasons are produced. Any failure yields `REJECTED`.

| Gate | Code | Condition |
| --- | --- | --- |
| `integrity` | `SBOM_DIGEST_MISMATCH` | SBOM digest differs from `ArtifactRef.digest` |
| `integrity` | `TRIVY_DIGEST_MISMATCH` | Trivy report does not contain `ArtifactRef.digest` |
| `integrity` | `PROVENANCE_DIGEST_MISMATCH` | Provenance subject digests do not include `ArtifactRef.digest` |
| `integrity` | `PROVENANCE_COMMIT_MISMATCH` | Provenance `gitCommit` differs from `ArtifactRef.git_commit` |
| `freshness` | `EVIDENCE_STALE` | Evidence timestamp exceeds `max_evidence_age_hours` |
| `freshness` | `EVIDENCE_FUTURE_TIMESTAMP` | Evidence timestamp exceeds `max_clock_skew_minutes` in the future |
| `sbom` | `SBOM_MISSING` | Required SBOM not supplied |
| `sbom` | `SBOM_INVALID_FORMAT` | SBOM format not in `allowed_formats` |
| `sbom` | `SBOM_UNSUPPORTED_SPEC_VERSION` | SBOM `specVersion` below `min_spec_version` |
| `sbom` | `SBOM_INSUFFICIENT_COMPONENTS` | Component count below `min_components` |
| `sbom` | `SBOM_MISSING_PURL` | One or more components omit a package URL (`purl`) |
| `vulnerability` | `VULN_REPORT_MISSING` | Required Trivy report not supplied |
| `vulnerability` | `VULN_THRESHOLD_EXCEEDED` | Non-exempt findings exceed `max_allowed` for a severity |
| `vulnerability` | `UNFIXED_VULN_BLOCKED` | Unfixed finding violates `fail_on_unfixed_severities` |
| `exception` | `EXCEPTION_EXPIRED` | Exception `expires_at <= evaluation_time` |
| `exception` | `EXCEPTION_TTL_EXCEEDED` | Exception TTL exceeds `max_ttl_days` |
| `exception` | `EXCEPTION_FORBIDDEN_SEVERITY` | Exception attempts to waive a `CRITICAL` CVE while `allow_critical=false` |
| `provenance` | `PROVENANCE_MISSING` | Required provenance not supplied |
| `provenance` | `PROVENANCE_INVALID_STATEMENT` | Statement `_type` is not `https://in-toto.io/Statement/v1` |
| `provenance` | `PROVENANCE_INVALID_PREDICATE` | `predicateType` not in `allowed_predicate_types` |
| `provenance` | `PROVENANCE_UNVERIFIED_SIGNATURE` | Cryptographic signature not verified externally |
| `provenance` | `PROVENANCE_UNTRUSTED_SOURCE_REPO` | Source repository not in `allowed_source_repos` |
| `provenance` | `PROVENANCE_UNTRUSTED_BUILDER` | Builder ID not in `allowed_builder_ids` |

---

## 4. Exception Governance

Silent vulnerability suppression (`--ignore-unfixed`, undocumented `.trivyignore` entries) is prohibited. Any temporary exception must be declared in `policies/release-policy.json` (reviewed via Pull Request) with:

- `id`, `cve_id`, `package_name`
- Explicit scope (`repository` and/or `artifact_digest`)
- `reason` and `approver`
- Timezone-aware `created_at` and `expires_at` (`expires_at - created_at <= max_ttl_days`)

Once `expires_at` passes, the gate automatically fails closed with `EXCEPTION_EXPIRED`.

---

## 5. Controlled-Release Lifecycle

Allowed state transitions enforced by `ReleaseController`:

```text
CANDIDATE ──► APPROVED ──► RELEASED ──► ROLLED_BACK (terminal)
    │            │            └──► SUPERSEDED (terminal)
    │            ├──► REVOKED (terminal)
    │            └──► SUPERSEDED (terminal)
    └──► EVALUATED_REJECTED (terminal)
```

### Enforced Invariants

1. **No promotion without approval**: `CANDIDATE`, `EVALUATED_REJECTED`, and `REVOKED` records can never transition to `RELEASED`.
2. **Digest binding**: A `PolicyDecision` can only be attached to a `CANDIDATE` with the exact same `repository` and `digest`.
3. **Immutable retries**: Rejected releases are terminal; retrying after a CVE fix or reviewed exception creates a new `release_id` and new audit entry, preserving prior rejections.
4. **Verified rollback targets only**: `rollback` requires a `target_release_id` from the same repository that previously passed policy evaluation (`APPROVED`, `RELEASED`, or `SUPERSEDED`) and was never `REVOKED`.
5. **Append-only audit log**: `JsonlReleaseStore` appends every transition snapshot with `evidence_hashes` and `policy_version` to a JSON Lines file without overwriting history.
