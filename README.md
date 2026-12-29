# Release Guard Co-Pilot

**Autonomous Release Guard & Incident Co-Pilot** — Milestone 1 (Secure Application Foundation), Milestone 2 (Supply-Chain Gates & Controlled Releases), Milestone 3 (Evidence-Based AI Incident Co-Pilot), and Milestone 4 (Production-Like Observability, Kubernetes & Policy-as-Code).

This repository combines a hardened FastAPI service with passive RED observability (`/metrics` + secret-safe JSON access logs), a deterministic supply-chain release policy engine, an auditable controlled-release CLI (`release-guard`), a read-only evidence-grounded incident triage co-pilot, a local Prometheus/Grafana stack, hardened Kubernetes canary manifests, and Kyverno admission policies.

---

## Project Overview

Release Guard Co-Pilot is built incrementally across four milestones:

1. **Milestone 1 — Secure Application Foundation (Complete)**: Hardened FastAPI service, deterministic tests, non-root container, least-privilege CI, Gitleaks, and Trivy scanning.
2. **Milestone 2 — Supply-Chain Gates & Controlled Releases (Complete)**: CycloneDX SBOM validation, Trivy JSON vulnerability gating with time-bounded exception governance, immutable OCI digest identity, SLSA v1 build provenance verification via GitHub Artifact Attestations, deterministic release policy engine, and controlled-release lifecycle CLI.
3. **Milestone 3 — Evidence-Based AI Incident Co-Pilot (Complete)**: Read-only telemetry correlation against Milestone 2 release audit trails, secret/log sanitization, pluggable `TriageAdvisor` (offline deterministic default + optional opt-in HTTPS REST LLM), and fail-closed citation & rollback-target guardrails.
4. **Milestone 4 — Production-Like Observability, Kubernetes & Policy-as-Code (Current)**: Secret-safe structured JSON request logging + stdlib Prometheus `/metrics`, pinned local Prometheus/Grafana Docker Compose stack, hardened Kustomize stable/canary Kubernetes manifests + NetworkPolicies + canary runbook (`scripts/canary-check.sh`), and Kyverno admission `ClusterPolicy` manifests.

---

## Architecture Overview

```text
Application Runtime (Milestone 1)           Supply-Chain Release Gate (Milestone 2)
─────────────────────────────────           ───────────────────────────────────────
HTTP Client / TestClient                    Docker Build (GHCR immutable sha256 digest)
        │                                      ├── Trivy -> CycloneDX SBOM JSON
        ▼                                      ├── Trivy -> Vulnerability JSON
FastAPI App (create_app)                       └── GitHub Attestations -> SLSA v1
   ├── GET /healthz                                         │
   ├── GET /work                                            ▼ (gh attestation verify)
   └── GET /chaos [fail-closed]             release-guard CLI / release/ package
         ├── CHAOS_ENABLED=true                ├── parsers.py       (SBOM/Trivy/SLSA)
         ├── ENVIRONMENT != production         ├── policy_engine.py (APPROVED/REJECTED)
         └── X-Chaos-Token (compare_digest)    ├── lifecycle.py     (state machine)
                                               └── store.py         (append-only JSONL)
```

### Module Layout

- `src/release_guard_copilot/config.py`: Immutable Pydantic `Settings` with fail-fast startup validation (`MAX_LATENCY_MS <= 5000`, `CHAOS_TOKEN` required whenever `CHAOS_ENABLED=true`, `SecretStr` masking).
- `src/release_guard_copilot/schemas.py`, `observability.py`, & `app.py`: FastAPI application factory `create_app(settings=..., sleeper=...)` with `/healthz`, `/metrics`, `/work`, gated `/chaos`, and secret-safe structured JSON access logging.
- `src/release_guard_copilot/release/`:
  - `models.py`: Immutable domain models (`ArtifactRef`, `SbomSummary`, `VulnerabilityReport`, `ProvenanceSummary`, `PolicyException`, `ReleasePolicy`, `PolicyDecision`, `DecisionReason`).
  - `parsers.py`: Deterministic parsers for CycloneDX JSON, Trivy JSON, and SLSA v1 / `gh attestation verify` JSON.
  - `policy_engine.py`: Pure, fail-closed `evaluate_release(evidence, policy, *, now)` engine.
  - `store.py` & `lifecycle.py`: Controlled-release state machine (`ReleaseController`) and append-only audit store (`InMemoryReleaseStore`, `JsonlReleaseStore`).
- `src/release_guard_copilot/incident/`:
  - `models.py`: Immutable telemetry, SLO, evidence (`EV-*`), proposal, guardrail violation, and `TriageReport` models.
  - `sanitizer.py`: Secret redaction and untrusted log truncation/sanitization.
  - `correlator.py`: Read-only correlation of `TelemetrySnapshot` with Milestone 2 `ReleaseStore` (`releases.jsonl`).
  - `advisor.py`: `TriageAdvisor` seam with offline `DeterministicRuleAdvisor` (default) and optional opt-in HTTPS `HttpLlmAdvisor` (OpenAI-compatible / Gemini REST, zero vendor SDK).
  - `guardrails.py`: Fail-closed citation, verified rollback target, human-approval, abstention, and secret-leak validator.
  - `probe.py`: Read-only HTTP probe helper producing `TelemetrySnapshot` JSON.
- `src/release_guard_copilot/cli.py`: `release-guard` CLI (`evaluate`, `promote`, `rollback`, `inspect`, `triage`, `probe`).
- `policies/release-policy.json` & `policies/slo-policy.json`: Default fail-closed release and SLO policies (see [docs/release-policy.md](docs/release-policy.md) and [docs/incident-copilot.md](docs/incident-copilot.md)).
- `deploy/observability/`: Pinned local Docker Compose stack (`app`, Prometheus `v3.17.0` with SLO `alerts.yml`, Grafana `12.0.0` with provisioned RED dashboard).
- `deploy/k8s/base/` & `scripts/canary-check.sh`: Hardened Kustomize stable/canary Kubernetes manifests, default-deny `NetworkPolicy`, and read-only canary verification runbook.
- `deploy/policies/kyverno/`: Kyverno `ClusterPolicy` admission controls (immutable `@sha256` digest, non-root hardened Pod security, and keyless Cosign verification template). See [docs/kubernetes-observability.md](docs/kubernetes-observability.md).
- `tests/`: Deterministic offline `pytest` suite covering M1–M4 (no external services required).

### Configuration Environment Variables (FastAPI App)

| Variable | Default | Constraints / Notes |
| --- | --- | --- |
| `APP_NAME` | `release-guard-copilot` | Service name returned by `/healthz`. |
| `APP_VERSION` | `0.1.0` | Service version returned by `/healthz`. |
| `ENVIRONMENT` | `development` | When set to `production` (case-insensitive), `/chaos` is always rejected with HTTP `403`. |
| `MAX_LATENCY_MS` | `5000` | Must satisfy `0 <= MAX_LATENCY_MS <= 5000`. |
| `WORK_DEFAULT_LATENCY_MS` | `0` | Must satisfy `0 <= WORK_DEFAULT_LATENCY_MS <= MAX_LATENCY_MS`. |
| `CHAOS_ENABLED` | `false` | Fail-closed by default. Accepts `true/false/1/0/yes/no`. |
| `CHAOS_DEFAULT_LATENCY_MS` | `250` | Must satisfy `0 <= CHAOS_DEFAULT_LATENCY_MS <= MAX_LATENCY_MS`. |
| `CHAOS_TOKEN` | unset | **Required and non-empty** whenever `CHAOS_ENABLED=true`; otherwise startup fails immediately. Never logged or echoed. |

---

## Prerequisites

- **Python**: `>= 3.12`
- **uv**: `0.13.x` (lockfile and virtual environment management)
- **Docker**: Docker Engine / Docker Desktop (for container builds and containerized scans)
- **Security & attestation tools** (native CLI or Docker):
  - `gitleaks` `v8.30.1` (or container `ghcr.io/gitleaks/gitleaks:v8.30.1`)
  - `trivy` (or container `aquasec/trivy`)
  - `gh` CLI (for verifying GitHub Artifact Attestations on GHCR images)

---

## Local Setup

Install locked dependencies into `.venv`:

```bash
uv sync --frozen
```

Start the FastAPI server locally (chaos remains disabled by default):

```bash
uv run uvicorn release_guard_copilot.app:app --host 127.0.0.1 --port 8000
```

---

## Running Tests

Run the full deterministic test suite (Milestone 1 + Milestone 2, no external services required):

```bash
uv run pytest -v
```

Run linting and formatting checks with Ruff:

```bash
uv run ruff check .
uv run ruff format --check .
```

---

## Running Docker

Build the hardened multi-stage Alpine image (`apk upgrade --no-cache`, non-root `appuser` UID `10001`, built-in Python stdlib `HEALTHCHECK`):

```bash
docker build -t release-guard-copilot:local .
```

Run the container locally (with chaos disabled by default):

```bash
docker run --rm -p 127.0.0.1:8000:8000 --name release-guard-copilot release-guard-copilot:local
```

Verify container health and non-root execution from another terminal:

```bash
curl -fsS http://127.0.0.1:8000/healthz
docker exec release-guard-copilot id
```

---

## API Examples

### Health Check (`GET /healthz`)

```bash
curl -s http://127.0.0.1:8000/healthz
# {"status":"ok","service":"release-guard-copilot","version":"0.1.0"}
```

### Normal Workload (`GET /work`)

```bash
curl -s http://127.0.0.1:8000/work
# {"status":"completed","result":"work-complete","latency_ms":0}

curl -s "http://127.0.0.1:8000/work?latency_ms=100"
# {"status":"completed","result":"work-complete","latency_ms":100}
```

---

## Chaos Testing Examples

By default, `GET /chaos` is disabled and rejects all requests with HTTP `403`:

```bash
curl -i "http://127.0.0.1:8000/chaos?mode=healthy"
# HTTP/1.1 403 Forbidden
# {"detail":"Chaos endpoint is disabled"}
```

To enable chaos locally (non-production only), set both `CHAOS_ENABLED=true` and a non-empty `CHAOS_TOKEN`:

```bash
export ENVIRONMENT=development
export CHAOS_ENABLED=true
export CHAOS_TOKEN="$(openssl rand -hex 24)"

uv run uvicorn release_guard_copilot.app:app --host 127.0.0.1 --port 8000
```

> Startup fails immediately if `CHAOS_ENABLED=true` without a non-empty `CHAOS_TOKEN`.
> When `ENVIRONMENT=production`, `/chaos` always returns HTTP `403` even with a valid token.

```bash
# Healthy (200 OK)
curl -s -H "X-Chaos-Token: ${CHAOS_TOKEN}" "http://127.0.0.1:8000/chaos?mode=healthy"

# High latency (200 OK, bounded by MAX_LATENCY_MS <= 5000)
curl -s -H "X-Chaos-Token: ${CHAOS_TOKEN}" "http://127.0.0.1:8000/chaos?mode=high_latency&latency_ms=300"

# Simulated 5xx error (500 Internal Server Error)
curl -i -H "X-Chaos-Token: ${CHAOS_TOKEN}" "http://127.0.0.1:8000/chaos?mode=error_5xx"

# Unsupported mode (422 Unprocessable Content)
curl -i -H "X-Chaos-Token: ${CHAOS_TOKEN}" "http://127.0.0.1:8000/chaos?mode=unknown"
```

---

## Supply-Chain Release Gate & CLI (`release-guard`)

Milestone 2 introduces the `release-guard` CLI to evaluate supply-chain evidence deterministically and enforce controlled-release transitions. See [docs/release-policy.md](docs/release-policy.md) for the complete policy schema, reason codes, exception rules, and state machine.

### 1. Generate Local SBOM & Trivy JSON Evidence

```bash
mkdir -p .tmp-evidence

# Generate CycloneDX SBOM from the built container image
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v "$(pwd)/.tmp-evidence:/out" \
  aquasec/trivy:latest image --format cyclonedx --output /out/sbom.cdx.json release-guard-copilot:local

# Generate raw Trivy vulnerability report JSON (no --ignore-unfixed suppression)
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v "$(pwd)/.tmp-evidence:/out" \
  aquasec/trivy:latest image --format json --output /out/trivy-report.json release-guard-copilot:local
```

### 2. Verify SLSA Provenance (Published GHCR Releases)

When `.github/workflows/release-gate.yml` runs on a `v*.*.*` tag or manual `workflow_dispatch`, it pushes the image to GHCR, attaches a signed SLSA v1 attestation via `actions/attest-build-provenance`, and verifies it in a separate read-only job:

```bash
gh attestation verify "oci://ghcr.io/voducanh21/release-guard-copilot@sha256:<digest>" \
  --repo voducanh21/release-guard-copilot \
  --format json > .tmp-evidence/provenance-verified.json
```

### 3. Evaluate Policy & Manage Controlled Release Lifecycle

Exit codes: `0` = `APPROVED`/success, `1` = `REJECTED`/lifecycle violation, `2` = invalid input or parse error.

```bash
# Evaluate candidate evidence and record CANDIDATE -> APPROVED/EVALUATED_REJECTED
uv run release-guard evaluate \
  --repository ghcr.io/voducanh21/release-guard-copilot \
  --digest "sha256:<64-hex>" \
  --git-commit "<40-hex-commit>" \
  --tag v0.2.0 \
  --sbom .tmp-evidence/sbom.cdx.json \
  --trivy .tmp-evidence/trivy-report.json \
  --provenance .tmp-evidence/provenance-verified.json \
  --policy policies/release-policy.json \
  --out .tmp-evidence/decision.json \
  --store .tmp-evidence/releases.jsonl \
  --release-id rel-v0.2.0

# Promote an APPROVED release to RELEASED and emit an immutable manifest
uv run release-guard promote \
  --store .tmp-evidence/releases.jsonl \
  --release-id rel-v0.2.0 \
  --actor release-bot \
  --out .tmp-evidence/release-manifest.json

# Roll back an active RELEASED artifact to a previously verified release
uv run release-guard rollback \
  --store .tmp-evidence/releases.jsonl \
  --release-id rel-v0.2.0 \
  --target-release-id rel-v0.1.0 \
  --actor oncall \
  --reason "Elevated 5xx rate observed after rollout"

# Inspect audit records
uv run release-guard inspect --store .tmp-evidence/releases.jsonl
```

---

## Evidence-Based Incident Triage Co-Pilot (`release-guard triage` & `probe`)

Milestone 3 connects Milestone 1 telemetry with Milestone 2 release audit history under strict read-only evidence guardrails. See [docs/incident-copilot.md](docs/incident-copilot.md) for guardrail violation codes, SLO policy fields, and optional LLM configuration.

```bash
# 1. Collect a read-only telemetry snapshot from a running Milestone 1 service
uv run release-guard probe \
  --base-url http://127.0.0.1:8000 \
  --samples 10 \
  --out .tmp-evidence/telemetry.json

# 2. Run offline deterministic triage correlated with Milestone 2 releases.jsonl
uv run release-guard triage \
  --telemetry .tmp-evidence/telemetry.json \
  --store .tmp-evidence/releases.jsonl \
  --slo policies/slo-policy.json \
  --out .tmp-evidence/triage-report.json

# 3. Optional opt-in LLM advisor (same strict citation & rollback guardrails enforced)
export COPILOT_LLM_PROVIDER=gemini
export COPILOT_LLM_MODEL=gemini-2.5-flash
export COPILOT_LLM_API_KEY="<your-api-key>"
uv run release-guard triage \
  --telemetry .tmp-evidence/telemetry.json \
  --store .tmp-evidence/releases.jsonl \
  --advisor llm
```

Exit codes for `triage`: `0` = verified report (`TRIAGED` or `INSUFFICIENT_EVIDENCE`), `1` = `GUARDRAIL_REJECTED` (fail-closed on hallucinated citations, unverified rollback targets, auto-execution attempts, or secret leaks), `2` = input/config error.

---

## Observability Stack, Kubernetes & Kyverno (Milestone 4)

See [docs/kubernetes-observability.md](docs/kubernetes-observability.md) for full details.

```bash
# Local Prometheus + Grafana RED observability stack (localhost-only ports)
docker compose -f deploy/observability/docker-compose.yml up --build -d

# Render hardened Kubernetes stable + canary manifests offline
kubectl kustomize deploy/k8s/base

# Run read-only canary SLO check against a local/port-forwarded endpoint
CANARY_URL=http://127.0.0.1:8000 ./scripts/canary-check.sh

# Scan Kubernetes and Docker Compose manifests with Trivy
trivy config --severity HIGH,CRITICAL --exit-code 1 deploy/
```

---

## Security Scanning Commands

CI runs Gitleaks and Trivy with **no suppressed findings** (`.github/workflows/security.yml`, `.github/workflows/ci.yml`, and `.github/workflows/release-gate.yml`). All third-party GitHub Actions are pinned to verified 40-character commit SHAs with least-privilege permissions.

### Gitleaks (Official CLI / Container, pinned `v8.30.1`)

CI downloads `gitleaks_8.30.1_linux_x64.tar.gz` directly from the official GitHub release and verifies its SHA-256 digest (`551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`) before scanning the full Git history (`fetch-depth: 0`):

```bash
# Scan Git commit history:
gitleaks git --redact --verbose .

# Scan working directory (including uncommitted changes):
gitleaks dir --redact --verbose .

# Using the official pinned container image:
docker run --rm -v "$(pwd):/repo:ro" -w /repo \
  ghcr.io/gitleaks/gitleaks:v8.30.1 git --redact --verbose .
```

### Trivy (Filesystem & Container Image)

```bash
# Filesystem scan (vulnerabilities, misconfigurations, secrets):
trivy fs --scanners vuln,misconfig,secret --severity HIGH,CRITICAL --exit-code 1 .

# Container image scan (after building release-guard-copilot:local):
trivy image --severity HIGH,CRITICAL --exit-code 1 release-guard-copilot:local

# Containerized Trivy fallback:
docker run --rm -v "$(pwd):/repo:ro" -w /repo \
  aquasec/trivy:latest fs --scanners vuln,misconfig,secret --severity HIGH,CRITICAL --exit-code 1 .
```

---

## Current Milestone and Future Roadmap

- **Milestone 1 — Secure Application Foundation (Complete)**
  - FastAPI service (`/healthz`, `/work`, gated `/chaos`).
  - Deterministic `pytest` + `TestClient` tests and Ruff linting/formatting via `uv`.
  - Hardened non-root multi-stage Alpine Docker image.
  - Least-privilege, SHA-pinned GitHub Actions CI with Gitleaks and Trivy.
- **Milestone 2 — Supply-Chain Gates & Controlled Releases (Complete)**
  - CycloneDX SBOM parsing and digest validation.
  - Trivy JSON vulnerability gate with time-bounded, non-CRITICAL exception governance.
  - Immutable OCI digest artifact identity and SLSA v1 provenance verification (`actions/attest-build-provenance`).
  - Deterministic policy engine, append-only audit store, controlled-release state machine, and `release-guard` CLI.
  - Least-privilege `.github/workflows/release-gate.yml` workflow with separated build/attest and verify/promote jobs.
- **Milestone 3 — Evidence-Based AI Incident Co-Pilot (Complete)**
  - Read-only telemetry correlation against Milestone 2 release audit trails (`correlator.py`).
  - Secret redaction and prompt-injection-resistant evidence framing (`sanitizer.py`).
  - Pluggable `TriageAdvisor` seam (`DeterministicRuleAdvisor` offline default + optional opt-in HTTPS `HttpLlmAdvisor`).
  - Fail-closed citation, verified rollback-digest, human-approval, abstention, and secret-leak guardrails (`guardrails.py`).
  - End-to-end `release-guard probe` and `release-guard triage` CLI commands.
- **Milestone 4 — Production-Like Observability, Kubernetes & Policy-as-Code (Current)**
  - Secret-safe structured JSON request logging (`X-Request-ID`) and stdlib Prometheus `GET /metrics` RED exposition (`observability.py`).
  - Local pinned Prometheus + Grafana observability stack with SLO alerts and RED dashboard (`deploy/observability/`).
  - Hardened Kustomize stable/canary Kubernetes manifests, default-deny `NetworkPolicy`, and read-only canary triage runbook (`deploy/k8s/base/`, `scripts/canary-check.sh`).
  - Kyverno admission `ClusterPolicy` manifests for immutable digests, hardened non-root pods, and keyless Cosign verification template (`deploy/policies/kyverno/`).
