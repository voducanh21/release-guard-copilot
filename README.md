# Release Guard Co-Pilot

Milestone 1 — **Secure Application Foundation** for an Autonomous Release Guard & Incident Co-Pilot.

This repository provides a minimal, production-minded FastAPI service with deterministic automated tests, locked `uv` dependencies, a non-root multi-stage Docker build, least-privilege SHA-pinned GitHub Actions CI, and integrated Gitleaks + Trivy security scanning.

---

## Project Overview

Release Guard Co-Pilot is being built in incremental milestones to eventually deliver:

1. Security and software supply-chain gates.
2. Controlled releases and deterministic rollback.
3. An AI incident triage assistant with strict evidence-based guardrails.

**Milestone 1** establishes the core application and security baseline only—without Kubernetes, Terraform, Prometheus, Grafana, or LLM integrations.

---

## Architecture Overview

```text
HTTP Client / TestClient
        │
        ▼
FastAPI App (create_app)  ◀──  Settings.from_env() [startup validation]
   ├── GET /healthz            Health probe (HTTP 200)
   ├── GET /work               Deterministic workload with bounded latency
   └── GET /chaos              Gated fault injection (fail-closed by default)
          │
          ├── Guard 1: CHAOS_ENABLED=true required (default: false -> 403)
          ├── Guard 2: ENVIRONMENT != "production" enforced (production -> 403)
          └── Guard 3: X-Chaos-Token verified with hmac.compare_digest (-> 403)
```

### Module Layout

- `src/release_guard_copilot/config.py`: Immutable Pydantic `Settings` with fail-fast startup validation (`MAX_LATENCY_MS <= 5000`, `CHAOS_TOKEN` required whenever `CHAOS_ENABLED=true`, `SecretStr` masking so the token is never logged or exposed).
- `src/release_guard_copilot/schemas.py`: Explicit request/response Pydantic schemas and `ChaosMode` enum.
- `src/release_guard_copilot/app.py`: `create_app(settings=..., sleeper=...)` application factory with an injectable async sleeper seam for deterministic, non-flaky latency tests.
- `tests/`: Deterministic `pytest` + FastAPI `TestClient` suite covering endpoints, schemas, latency bounds, startup validation, and every chaos security control.

### Configuration Environment Variables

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
- **Security scanners** (native CLI or Docker):
  - `gitleaks` `v8.30.1` (or container `ghcr.io/gitleaks/gitleaks:v8.30.1`)
  - `trivy` (or container `aquasec/trivy`)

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

Run the full deterministic test suite (no external services required):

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

Build the production-oriented multi-stage image (non-root user `appuser`, UID `10001`, built-in Python stdlib `HEALTHCHECK`):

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
```

Example response (`200 OK`):

```json
{"status":"ok","service":"release-guard-copilot","version":"0.1.0"}
```

### Normal Workload (`GET /work`)

```bash
curl -s http://127.0.0.1:8000/work
```

Example response (`200 OK`):

```json
{"status":"completed","result":"work-complete","latency_ms":0}
```

With bounded test latency (`0 <= latency_ms <= MAX_LATENCY_MS`):

```bash
curl -s "http://127.0.0.1:8000/work?latency_ms=100"
```

Example response (`200 OK`):

```json
{"status":"completed","result":"work-complete","latency_ms":100}
```

---

## Chaos Testing Examples

By default, `GET /chaos` is disabled and rejects all requests with HTTP `403`:

```bash
curl -i "http://127.0.0.1:8000/chaos?mode=healthy"
# HTTP/1.1 403 Forbidden
# {"detail":"Chaos endpoint is disabled"}
```

To enable chaos locally (non-production only), you **must** supply both `CHAOS_ENABLED=true` and a non-empty `CHAOS_TOKEN` (never hardcode tokens in code or commit them):

```bash
export ENVIRONMENT=development
export CHAOS_ENABLED=true
export CHAOS_TOKEN="$(openssl rand -hex 24)"

uv run uvicorn release_guard_copilot.app:app --host 127.0.0.1 --port 8000
```

> If `CHAOS_ENABLED=true` is set without a non-empty `CHAOS_TOKEN`, application startup fails fast with a validation error.
> If `ENVIRONMENT=production` is set, `/chaos` always returns HTTP `403` even when `CHAOS_ENABLED=true` and a valid `X-Chaos-Token` is sent.

### Supported Chaos Modes

1. **`healthy` (`200 OK`)**:

```bash
curl -s -H "X-Chaos-Token: ${CHAOS_TOKEN}" \
  "http://127.0.0.1:8000/chaos?mode=healthy"
# {"status":"ok","mode":"healthy","latency_ms":0}
```

2. **`high_latency` (`200 OK`, uses `CHAOS_DEFAULT_LATENCY_MS` or optional bounded `latency_ms`)**:

```bash
curl -s -H "X-Chaos-Token: ${CHAOS_TOKEN}" \
  "http://127.0.0.1:8000/chaos?mode=high_latency&latency_ms=300"
# {"status":"degraded","mode":"high_latency","latency_ms":300}
```

3. **`error_5xx` (`500 Internal Server Error`)**:

```bash
curl -i -H "X-Chaos-Token: ${CHAOS_TOKEN}" \
  "http://127.0.0.1:8000/chaos?mode=error_5xx"
# HTTP/1.1 500 Internal Server Error
# {"status":"error","mode":"error_5xx","detail":"Simulated 5xx chaos error"}
```

4. **Unsupported mode (`422 Unprocessable Content`)**:

```bash
curl -i -H "X-Chaos-Token: ${CHAOS_TOKEN}" \
  "http://127.0.0.1:8000/chaos?mode=unknown"
# HTTP/1.1 422 Unprocessable Content
```

5. **Missing or invalid token (`403 Forbidden`)**:

```bash
curl -i "http://127.0.0.1:8000/chaos?mode=healthy"
# HTTP/1.1 403 Forbidden
# {"detail":"Invalid or missing chaos token"}
```

---

## Security Scanning Commands

CI runs Gitleaks and Trivy with **no suppressed findings** (`.github/workflows/security.yml` and `.github/workflows/ci.yml`). All third-party GitHub Actions are pinned to verified 40-character commit SHAs with least-privilege `contents: read` permissions.

### Gitleaks (Official CLI / Container, pinned `v8.30.1`)

CI downloads `gitleaks_8.30.1_linux_x64.tar.gz` directly from the official GitHub release and verifies its SHA-256 digest (`551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`) before scanning the full Git history (`fetch-depth: 0`):

```bash
# Using native Gitleaks v8.30.1 CLI (Git history):
gitleaks git --redact --verbose .

# Scan working directory before the first Git commit exists:
gitleaks dir --redact --verbose .

# Using the official pinned container image (Git history):
docker run --rm -v "$(pwd):/repo:ro" -w /repo \
  ghcr.io/gitleaks/gitleaks:v8.30.1 git --redact --verbose .
```

### Trivy (Filesystem & Container Image)

```bash
# Filesystem scan (vulnerabilities, misconfigurations, secrets):
trivy fs --scanners vuln,misconfig,secret --severity HIGH,CRITICAL --exit-code 1 .

# Container image scan (after building release-guard-copilot:local):
trivy image --severity HIGH,CRITICAL --exit-code 1 release-guard-copilot:local

# Containerized Trivy fallback (if Trivy CLI is not installed locally):
docker run --rm -v "$(pwd):/repo:ro" -w /repo \
  aquasec/trivy:latest fs --scanners vuln,misconfig,secret --severity HIGH,CRITICAL --exit-code 1 .
```

---

## Current Milestone and Future Roadmap

- **Milestone 1 — Secure Application Foundation (Current)**
  - FastAPI service (`/healthz`, `/work`, gated `/chaos`).
  - Deterministic `pytest` + `TestClient` tests and Ruff linting/formatting via `uv`.
  - Non-root multi-stage Docker packaging.
  - Least-privilege, SHA-pinned GitHub Actions CI with Gitleaks and Trivy.
- **Milestone 2 — Supply-Chain Gates & Controlled Releases (Planned)**
  - SBOM generation, artifact signing/provenance, policy gates, observability hooks, and deterministic progressive delivery / rollback orchestration.
- **Milestone 3 — Evidence-Based AI Incident Co-Pilot (Planned)**
  - Read-only telemetry correlation and incident triage assistant bound by strict evidence citations and human-approved remediation guardrails.
