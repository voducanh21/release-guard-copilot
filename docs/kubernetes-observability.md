# Kubernetes, Observability, and Policy-as-Code Guide (Milestone 4)

This guide covers Milestone 4 passive observability (`/metrics` + structured JSON logging), the local Prometheus/Grafana Docker Compose stack, hardened Kubernetes stable/canary manifests, canary triage checks, and Kyverno admission policies.

---

## 1. Passive Application Observability

Every HTTP request handled by `release-guard-copilot` passes through `ObservabilityMiddleware` (`src/release_guard_copilot/observability.py`):

- **Structured JSON access logs** (`release_guard_copilot.http` logger): emits `timestamp`, `event`, `request_id`, `method`, `path`, `status_code`, and `duration_ms`. Request headers (`X-Chaos-Token`, `Authorization`) and query strings are never logged.
- **`X-Request-ID` propagation**: accepts validated incoming `X-Request-ID` headers (`^[A-Za-z0-9._-]{1,128}$`) or generates a UUID4 hex ID and returns it in the response header.
- **Prometheus `GET /metrics`** (`text/plain; version=0.0.4; charset=utf-8`):
  - `http_requests_total{method,path,status}` (counter; unmatched paths normalized to `__unmatched__` to prevent cardinality explosions)
  - `http_request_errors_total{method,path,status}` (counter for HTTP 5xx responses)
  - `http_requests_in_flight` (gauge)
  - `http_request_duration_seconds` (histogram with cumulative `_bucket`, `_sum`, `_count`)

Implemented using Python stdlib inside a per-app `MetricsCollector` instance—zero extra runtime dependencies and zero global registry leakage across tests.

---

## 2. Local Observability Stack (`deploy/observability/`)

Start the pinned local stack (`app`, `prom/prometheus:v3.17.0`, `grafana/grafana:12.0.0`):

```bash
docker compose -f deploy/observability/docker-compose.yml up --build -d
```

Local loopback URLs (bound strictly to `127.0.0.1`):
- FastAPI service: `http://127.0.0.1:8000/healthz` and `http://127.0.0.1:8000/metrics`
- Prometheus UI & SLO alerts (`alerts.yml`): `http://127.0.0.1:9090/alerts`
- Grafana RED dashboard (`Release Guard Co-Pilot — RED Overview`, read-only anonymous viewer): `http://127.0.0.1:3000`

Stop and clean up:

```bash
docker compose -f deploy/observability/docker-compose.yml down -v
```

---

## 3. Hardened Kubernetes & Canary Manifests (`deploy/k8s/base/`)

The Kustomize base enforces restricted Pod Security Standards:

- `namespace.yaml`: `pod-security.kubernetes.io/enforce: restricted`.
- `serviceaccount.yaml`: `automountServiceAccountToken: false`.
- `deployment-stable.yaml` (2 replicas) and `deployment-canary.yaml` (1 replica):
  - Immutable `@sha256:` digest image reference (replace the placeholder digest with the verified digest emitted in `release-manifest.json`).
  - `runAsNonRoot: true`, `runAsUser: 10001`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault`, `/tmp` `emptyDir` mount, explicit CPU/memory/ephemeral-storage requests & limits, `/healthz` liveness & readiness probes.
  - `ENVIRONMENT=production` and `CHAOS_ENABLED=false`.
- `service.yaml`: shared `release-guard-copilot` ClusterIP service (routes across stable + canary) and dedicated `release-guard-copilot-canary` service for direct canary probing.
- `networkpolicy.yaml`: `default-deny-all` ingress/egress plus explicit allow rules for port `8000` and cluster DNS (`53`).

Render manifests locally with Kustomize:

```bash
kubectl kustomize deploy/k8s/base
```

### Canary Verification & Human-Approved Rollback Runbook

Run the read-only canary check script against a port-forwarded or local canary URL:

```bash
CANARY_URL=http://127.0.0.1:8000 \
SAMPLES=10 \
RELEASE_STORE=.tmp-evidence/releases.jsonl \
./scripts/canary-check.sh
```

If an SLO breach occurs, `scripts/canary-check.sh` exits non-zero and prints the exact verified `release-guard rollback` command for human review and execution—it never rolls back automatically.

---

## 4. Kyverno Admission Policies (`deploy/policies/kyverno/`)

| Policy | Mode | Guarantee |
| --- | --- | --- |
| `require-image-digest.yaml` | `Enforce` | Rejects pods in `release-guard` using mutable tags without an immutable `@sha256:` digest. |
| `require-non-root-hardened.yaml` | `Enforce` | Enforces `automountServiceAccountToken: false`, `runAsNonRoot: true`, `RuntimeDefault` seccomp, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, and `capabilities.drop: ["ALL"]`. |
| `verify-image-signature-template.yaml` | `Audit` *(template)* | Keyless Cosign OIDC verification template scoped to `ghcr.io/voducanh21/release-guard-copilot@sha256:*` built by `.github/workflows/release-gate.yml`. Switch to `Enforce` once Cosign signing is enabled in CI and Kyverno is deployed in the target cluster. |

Validate all deployment and policy manifests statically with Trivy:

```bash
trivy config --severity HIGH,CRITICAL --exit-code 1 deploy/
```
