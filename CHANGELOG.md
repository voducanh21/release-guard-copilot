# Changelog

All notable changes to `release-guard-copilot` are documented in this file.
For a complete file-by-file breakdown by milestone, see [docs/milestone-summary.md](docs/milestone-summary.md).

---

## [0.4.0] — Milestone 4: Production-Like Observability, Kubernetes & Policy-as-Code (Unreleased)

### Added
- Secret-safe structured JSON HTTP access logging middleware (`X-Request-ID` propagation/generation) and stdlib Prometheus `GET /metrics` RED exposition (`src/release_guard_copilot/observability.py`) with zero new runtime dependencies.
- Local pinned observability stack (`deploy/observability/docker-compose.yml`, `prometheus/prometheus.yml`, `prometheus/alerts.yml`, Grafana datasource/dashboard provisioning and `release-guard-red.json`).
- Hardened Kustomize Kubernetes manifests (`deploy/k8s/base/`: `namespace.yaml`, `serviceaccount.yaml`, `deployment-stable.yaml`, `deployment-canary.yaml`, `service.yaml`, `networkpolicy.yaml`, `kustomization.yaml`) and read-only canary check runbook (`scripts/canary-check.sh`).
- Kyverno admission `ClusterPolicy` manifests (`deploy/policies/kyverno/`: `require-image-digest.yaml`, `require-non-root-hardened.yaml`, `verify-image-signature-template.yaml`).
- Offline tests for observability (`tests/test_observability.py`) and static manifest/policy validation (`tests/test_deploy_manifests.py`), plus Milestone 4 documentation (`docs/kubernetes-observability.md`, `docs/milestone-4-plan.md`, `docs/milestone-4-report.md`).

### Changed
- `src/release_guard_copilot/app.py`: Wired `ObservabilityMiddleware` and `GET /metrics` per app instance without affecting M1–M3 endpoints or chaos token protections.
- `pyproject.toml` & `uv.lock`: Added `pyyaml` to dev dependencies only for offline YAML manifest validation in `pytest`.
- `README.md`: Updated architecture, module layout, local observability/K8s/Kyverno commands, and roadmap.

---

## [0.3.0] — Milestone 3: Evidence-Based AI Incident Co-Pilot (`13002d0`)

### Added
- Read-only telemetry and Milestone 2 release audit correlation (`src/release_guard_copilot/incident/correlator.py`, `models.py`) assigning hash-anchored `EV-*` evidence IDs.
- Untrusted log sanitization and secret redaction (`sanitizer.py`) plus `<UNTRUSTED_EVIDENCE_DATA>` prompt framing.
- Strict fail-closed guardrail engine (`guardrails.py`) blocking uncited/hallucinated claims, unverified or revoked rollback targets, auto-execution, stale-data speculation, and secret leaks.
- Pluggable `TriageAdvisor` seam (`advisor.py`) with offline `DeterministicRuleAdvisor` (default) and optional opt-in HTTPS-only `HttpLlmAdvisor` (OpenAI-compatible and Gemini REST via stdlib `http.client.HTTPSConnection`, zero new dependencies).
- Read-only HTTP probe helper (`probe.py`) and default SLO policy (`policies/slo-policy.json`).
- Incident co-pilot documentation (`docs/incident-copilot.md`) and 23 deterministic offline tests (`tests/incident/`, total 107 passing tests).

### Changed
- `README.md`: Updated architecture overview, module layout, CLI workflows, and roadmap to cover Milestones 1–3.
- `src/release_guard_copilot/cli.py`: Extended `release-guard` CLI with `triage` and `probe` subcommands.

### Security
- Enforced read-only operation and mandatory human approval (`requires_human_approval=True`, `executed=False`) for all rollback recommendations.
- Verified with Gitleaks (`git` & `dir`: 0 leaks), Trivy (`fs` & `image`: 0 HIGH/CRITICAL), Ruff, and live end-to-end M1+M2+M3 rehearsal.

---

## [0.2.0] — Milestone 2: Supply-Chain Gates & Controlled Releases (`9d555b7`)

### Added
- Immutable supply-chain domain models and CycloneDX SBOM, Trivy JSON, and SLSA v1 / `gh attestation verify` parsers (`src/release_guard_copilot/release/models.py`, `parsers.py`).
- Deterministic, fail-closed release policy engine (`policy_engine.py`) with cross-artifact SHA-256 digest matching, evidence freshness checks, vulnerability thresholds, unfixed CVE blocking, and time-bounded non-CRITICAL exception governance (`policies/release-policy.json`).
- Controlled-release lifecycle state machine (`lifecycle.py`) and append-only audit store (`store.py`: `InMemoryReleaseStore`, `JsonlReleaseStore`) blocking unverified promotions and unverified/revoked rollback targets.
- `release-guard` CLI (`src/release_guard_copilot/cli.py`) supporting `evaluate`, `promote`, `rollback`, and `inspect`.
- Separated-privilege release workflow (`.github/workflows/release-gate.yml`) pushing tagged/manual builds to GHCR, attaching CycloneDX SBOM + Trivy JSON + SLSA v1 attestations (`actions/attest-build-provenance`), and gating promotion on `release-guard evaluate`.
- Release policy specification (`docs/release-policy.md`) and 48 deterministic tests (`tests/release/`).

### Changed
- `pyproject.toml`: Added `[project.scripts]` entrypoint for `release-guard` with zero new dependencies (`uv.lock` unchanged).

### Security
- Pinned all 16 third-party actions in `release-gate.yml` to live-verified 40-character commit SHAs with job-scoped least-privilege permissions.
- Rehearsed `release-guard evaluate` against real Trivy CycloneDX 1.7 SBOM and Trivy JSON output, excluding CycloneDX `operating-system` metadata nodes from `require_purl` while preserving strict package PURL checks.

---

## [0.1.0] — Milestone 1: Secure Application Foundation (`f6cc6dd`)

### Added
- Hardened FastAPI sample service (`src/release_guard_copilot/app.py`, `config.py`, `schemas.py`) with `GET /healthz`, `GET /work`, and gated `GET /chaos`.
- `pyproject.toml` and locked `uv.lock` with separated runtime (`fastapi`, `uvicorn`) and dev (`pytest`, `httpx`, `ruff`) dependencies.
- Multi-stage non-root Alpine `Dockerfile` (`appuser` UID `10001`, `apk upgrade --no-cache`, Python stdlib `HEALTHCHECK`) and `.dockerignore`.
- Least-privilege, SHA-pinned CI workflows (`.github/workflows/ci.yml`, `security.yml`) integrating Ruff, `pytest`, Docker smoke test, checksum-verified official Gitleaks `v8.30.1` CLI, and Trivy (`fs` & `image`).
- 36 deterministic `pytest` + `TestClient` tests using an injected async sleeper seam (`tests/test_*.py`) and initial English `README.md`.

### Security
- Enforced fail-closed `/chaos` controls (`CHAOS_ENABLED=false` default, `ENVIRONMENT=production` hard-deny, startup failure if `CHAOS_TOKEN` is missing, `SecretStr` masking, constant-time `hmac.compare_digest` verification, and `MAX_LATENCY_MS <= 5000`).
- Remediated base-image CVEs by adopting `python:3.12-alpine` + `apk upgrade --no-cache` (achieving 0 HIGH / 0 CRITICAL Trivy findings without suppressions).
