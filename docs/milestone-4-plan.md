# Milestone 4 Implementation Plan — Production-Like Observability, Kubernetes & Policy-as-Code

## Objective

Extend `release-guard-copilot` with passive observability (structured JSON logging + Prometheus `/metrics`), a local pinned Docker Compose observability stack, hardened Kubernetes stable/canary deployment manifests, Kyverno admission policies, and offline static validation + `trivy config` security checks — while preserving 100% of Milestone 1–3 tests, security controls, and offline CI speed.

## Key Design Decisions

1. **Zero New Runtime Dependencies (`observability.py`)**: Implement Prometheus text exposition (`0.0.4`) and RED metrics (request counters, error counters, latency histogram buckets, in-flight gauge) using Python stdlib inside a per-app `MetricsCollector` instance. Avoids global registry leakage across `pytest` tests and keeps `uv.lock` and container vulnerability surface unchanged.
2. **Secret-Safe Structured JSON Logging**: Add FastAPI HTTP middleware emitting one JSON line per request (`timestamp`, `request_id`, `method`, `path`, `status_code`, `duration_ms`), propagating/generating `X-Request-ID`, and scrubbing query/path/headers through `sanitize_log_excerpt` so `X-Chaos-Token` or credentials are never logged.
3. **Pinned Local Observability Stack (`deploy/observability/`)**: `docker-compose.yml` with pinned `prom/prometheus:v3.17.0` and `grafana/grafana:12.0.0`, Prometheus scraping `/metrics` + SLO alert rules (`alerts.yml`), and provisioned Grafana datasource + RED dashboard JSON.
4. **Hardened Kubernetes + Canary (`deploy/k8s/base/` + `scripts/canary-check.sh`)**: Kustomize-ready manifests with `automountServiceAccountToken: false`, `runAsNonRoot: true`, `runAsUser: 10001`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, resource requests/limits, `/healthz` probes, default-deny `NetworkPolicy`, and a read-only canary evaluation + deterministic rollback runbook script (`scripts/canary-check.sh`).
5. **Policy-as-Code (`deploy/policies/kyverno/`)**: Three Kyverno `ClusterPolicy` manifests enforcing immutable `@sha256:` image digests, non-root hardened pod security contexts, and a keyless Cosign signature verification template scoped to `ghcr.io/voducanh21/release-guard-copilot`.

## Execution Phases

1. **Phase 1 — Passive Observability**: `src/release_guard_copilot/observability.py`, wire middleware + `GET /metrics` into `app.py`, add deterministic `tests/test_observability.py`.
2. **Phase 2 — Local Observability Stack**: `deploy/observability/docker-compose.yml`, `prometheus/prometheus.yml`, `prometheus/alerts.yml`, `grafana/provisioning/...`, `grafana/dashboards/release-guard-red.json`.
3. **Phase 3 — Hardened Kubernetes & Canary**: `deploy/k8s/base/` (`kustomization.yaml`, `namespace.yaml`, `serviceaccount.yaml`, `deployment-stable.yaml`, `deployment-canary.yaml`, `service.yaml`, `networkpolicy.yaml`) and `scripts/canary-check.sh`.
4. **Phase 4 — Kyverno Admission Policies**: `deploy/policies/kyverno/require-image-digest.yaml`, `require-non-root-hardened.yaml`, `verify-image-signature-template.yaml`.
5. **Phase 5 — Static Validation, Security Scans & Docs**: `tests/test_deploy_manifests.py`, `docs/kubernetes-observability.md`, update `README.md` + `CHANGELOG.md`, run `ruff`, `pytest`, `kubectl kustomize` (offline render), `docker build`, `gitleaks`, `trivy fs`, `trivy config deploy/`, `trivy image`, and write `docs/milestone-4-report.md`.
