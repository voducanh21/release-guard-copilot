# Milestone 4 — Handoff & Verification Report

## Summary

Milestone 4 (**Production-Like Observability, Kubernetes & Policy-as-Code**) has been implemented and verified end-to-end without introducing new runtime dependencies (`pyproject.toml` runtime dependencies remain `fastapi` and `uvicorn`; `pyyaml==6.0.5` was added strictly to the `dev` dependency group for offline manifest validation tests).

All 107 Milestone 1–3 tests continue to pass alongside 10 new Milestone 4 tests (**117/117 passing**).

## Files Created & Modified

### Created
- [docs/milestone-4-plan.md](../docs/milestone-4-plan.md) — Concise Milestone 4 architecture and phased implementation plan.
- [docs/kubernetes-observability.md](../docs/kubernetes-observability.md) — Operations guide for `/metrics`, structured JSON logging, Docker Compose observability stack, hardened Kubernetes canary manifests, `scripts/canary-check.sh`, and Kyverno policies.
- [docs/milestone-4-report.md](../docs/milestone-4-report.md) — This verification and handoff report.
- [src/release_guard_copilot/observability.py](../src/release_guard_copilot/observability.py) — Per-app thread-safe stdlib Prometheus `0.0.4` RED metrics collector (`http_requests_total`, `http_request_errors_total`, `http_requests_in_flight`, `http_request_duration_seconds`) and secret-safe structured JSON HTTP access logging middleware (`X-Request-ID` propagation/validation, unmatched path cardinality protection).
- [tests/test_observability.py](../tests/test_observability.py) — 5 offline deterministic tests for `/metrics` format, counter increments on `/work` and `/chaos`, `X-Request-ID` propagation, secret-safe JSON logging, and per-app metric isolation.
- [tests/test_deploy_manifests.py](../tests/test_deploy_manifests.py) — 5 offline static validation tests verifying YAML/JSON syntax across `deploy/`, pinned container versions, hardened pod/container `securityContext` fields, Prometheus/Grafana config consistency, and Kyverno policies.
- [deploy/observability/docker-compose.yml](../deploy/observability/docker-compose.yml) — Local observability stack running the app alongside pinned `prom/prometheus:v3.17.0` and `grafana/grafana:12.0.0` (localhost-bound ports, hardened containers, anonymous Grafana Viewer with zero hardcoded credentials).
- [deploy/observability/prometheus/prometheus.yml](../deploy/observability/prometheus/prometheus.yml) — Prometheus scrape configuration targeting `app:8000/metrics`.
- [deploy/observability/prometheus/alerts.yml](../deploy/observability/prometheus/alerts.yml) — Prometheus alert rules (`ReleaseGuardHigh5xxRate`, `ReleaseGuardHighP95Latency`).
- [deploy/observability/grafana/provisioning/datasources/prometheus.yml](../deploy/observability/grafana/provisioning/datasources/prometheus.yml) — Provisioned Prometheus datasource.
- [deploy/observability/grafana/provisioning/dashboards/dashboards.yml](../deploy/observability/grafana/provisioning/dashboards/dashboards.yml) — Provisioned Grafana dashboard provider.
- [deploy/observability/grafana/dashboards/release-guard-red.json](../deploy/observability/grafana/dashboards/release-guard-red.json) — RED dashboard (Request Rate, 5xx Error Rate, Latency p95/p99, In-Flight Requests).
- [deploy/k8s/base/kustomization.yaml](../deploy/k8s/base/kustomization.yaml) — Kustomize entrypoint bundling the Kubernetes base resources.
- [deploy/k8s/base/namespace.yaml](../deploy/k8s/base/namespace.yaml) — `release-guard` namespace with Pod Security Standards (`restricted`) labels.
- [deploy/k8s/base/serviceaccount.yaml](../deploy/k8s/base/serviceaccount.yaml) — Dedicated ServiceAccount with `automountServiceAccountToken: false`.
- [deploy/k8s/base/deployment-stable.yaml](../deploy/k8s/base/deployment-stable.yaml) — Hardened stable Deployment (`@sha256:` immutable digest placeholder, non-root UID `10001`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `RuntimeDefault` seccomp, CPU/memory/ephemeral-storage requests & limits, `/healthz` probes).
- [deploy/k8s/base/deployment-canary.yaml](../deploy/k8s/base/deployment-canary.yaml) — Hardened canary Deployment (`track: canary`, single replica, matching security posture).
- [deploy/k8s/base/service.yaml](../deploy/k8s/base/service.yaml) — ClusterIP Services (`release-guard-copilot`, `release-guard-copilot-stable`, `release-guard-copilot-canary`).
- [deploy/k8s/base/networkpolicy.yaml](../deploy/k8s/base/networkpolicy.yaml) — Default-deny ingress/egress `NetworkPolicy` allowing only explicit ingress/monitoring traffic to port `8000` and DNS egress.
- [deploy/policies/kyverno/require-image-digest.yaml](../deploy/policies/kyverno/require-image-digest.yaml) — Kyverno `ClusterPolicy` enforcing immutable `@sha256:` image digests (`validationFailureAction: Enforce`).
- [deploy/policies/kyverno/require-non-root-hardened.yaml](../deploy/policies/kyverno/require-non-root-hardened.yaml) — Kyverno `ClusterPolicy` enforcing non-root execution, read-only root filesystem, no privilege escalation, and dropped `ALL` capabilities.
- [deploy/policies/kyverno/verify-image-signature-template.yaml](../deploy/policies/kyverno/verify-image-signature-template.yaml) — Keyless Cosign `verifyImages` `ClusterPolicy` template scoped to `ghcr.io/voducanh21/release-guard-copilot*` (`Audit` mode by default for staged rollout).
- [scripts/canary-check.sh](../scripts/canary-check.sh) — Read-only canary verification script chaining `release-guard probe` and `release-guard triage` and printing manual rollback commands on breach without mutating cluster or release state.

### Modified
- [src/release_guard_copilot/app.py](../src/release_guard_copilot/app.py) — Registered `ObservabilityMiddleware` and `GET /metrics` endpoint inside `create_app()`.
- [pyproject.toml](../pyproject.toml) & [uv.lock](../uv.lock) — Added dev-only `pyyaml>=6.0.2,<7.0.0` (locked to `6.0.5`) for offline YAML validation in `pytest`.
- [README.md](../README.md) — Documented `/metrics`, observability stack, Kubernetes/Kyverno manifests, and updated Milestone 4 roadmap status.
- [CHANGELOG.md](../CHANGELOG.md) — Added Milestone 4 changelog section.

## Verification Results (Exact Commands & Outcomes)

| Check | Exact Command | Exit Code | Observed Outcome |
| --- | --- | --- | --- |
| Linting & formatting | `uv run ruff check . && uv run ruff format --check .` | `0` | `All checks passed!`, `45 files already formatted` |
| Automated tests (M1–M4) | `uv run pytest -v` | `0` | `117 passed, 1 warning in 1.89s` (107 M1–M3 + 5 observability + 5 deploy manifest tests) |
| Canary script syntax | `bash -n scripts/canary-check.sh` | `0` | Valid bash syntax |
| Kustomize manifest render | `kubectl kustomize deploy/k8s/base >/dev/null` | `0` | All base Kubernetes manifests render cleanly |
| Docker Compose validation | `docker compose -f deploy/observability/docker-compose.yml config >/dev/null` | `0` | Valid Compose v2 configuration |
| Docker image build | `docker build -t release-guard-copilot:local .` | `0` | Multi-stage Alpine image built (`20/20 FINISHED`) |
| Container runtime smoke test | `docker run --rm -d --name rgc-m4-smoke -p 127.0.0.1:18080:8000 release-guard-copilot:local && sleep 2 && curl -fsS -H "X-Request-ID: smoke-m4-001" -i http://127.0.0.1:18080/work && curl -fsS http://127.0.0.1:18080/metrics \| head -n 25 && docker rm -f rgc-m4-smoke` | `0` | `GET /work` returned HTTP `200` echoing `x-request-id: smoke-m4-001`; `GET /metrics` returned Prometheus `0.0.4` RED counters, gauge, and histogram; container removed cleanly |
| Gitleaks directory scan | `docker run --rm -v /home/ducanh/projects/release-guard-copilot:/repo:ro -w /repo ghcr.io/gitleaks/gitleaks:v8.30.1 dir --redact --verbose .` | `0` | `scanned ~1040749 bytes (1.04 MB) in 149ms`, `no leaks found` |
| Trivy filesystem scan | `docker run --rm -v /home/ducanh/projects/release-guard-copilot:/repo:ro -w /repo aquasec/trivy:latest fs --scanners vuln,misconfig,secret --severity HIGH,CRITICAL --exit-code 1 .` | `0` | `uv.lock`: `0` vulns; `Dockerfile`: `0` misconfigs; 9 K8s/Kyverno YAML files: `0` misconfigs; Secrets: `0` |
| Trivy deploy config scan | `docker run --rm -v /home/ducanh/projects/release-guard-copilot:/repo:ro -w /repo aquasec/trivy:latest config --severity HIGH,CRITICAL --exit-code 1 deploy/` | `0` | All 9 detected Kubernetes/Kyverno manifests: `0` HIGH/CRITICAL misconfigurations |
| Trivy container image scan | `docker run --rm -v /var/run/docker.sock:/var/run/docker.sock:ro aquasec/trivy:latest image --severity HIGH,CRITICAL --exit-code 1 release-guard-copilot:local` | `0` | `alpine 3.25.1` (38 OS pkgs): `0` HIGH/CRITICAL; all 16 Python runtime packages + `pip`: `0` HIGH/CRITICAL |

## Not Executed / Skipped Locally

- **Live Kubernetes & Kyverno admission testing**: No local Kubernetes cluster (`kind` / `k3d` / `minikube`) or Kyverno controller is installed on this host, and no system binaries were installed per constraints. All Kubernetes and Kyverno manifests were validated statically via `tests/test_deploy_manifests.py`, `kubectl kustomize deploy/k8s/base`, and `trivy config --severity HIGH,CRITICAL --exit-code 1 deploy/`.
- **Live Docker Compose stack bring-up (`prometheus` + `grafana` containers)**: Compose configuration was validated via `docker compose -f deploy/observability/docker-compose.yml config` and Prometheus/Grafana config files were validated via `pytest`, but `docker compose up` was not left running to avoid pulling additional large monitoring images or leaving background containers running.
- **Git mutations (`git add`, `git commit`, `git tag`, `git push`)**: Intentionally not run per constraints; all changes remain cleanly in the working tree for review.

## Suggested Git Commands for Review & Commit

```bash
git status
git diff --stat
git add CHANGELOG.md README.md pyproject.toml uv.lock \
  src/release_guard_copilot/app.py \
  src/release_guard_copilot/observability.py \
  tests/test_observability.py \
  tests/test_deploy_manifests.py \
  deploy/ scripts/canary-check.sh \
  docs/kubernetes-observability.md \
  docs/milestone-4-plan.md \
  docs/milestone-4-report.md
git commit -m "feat(m4): add observability, hardened k8s canary manifests, and kyverno policies"
```
