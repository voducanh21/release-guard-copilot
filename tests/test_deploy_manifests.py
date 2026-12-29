"""Offline static validation tests for Milestone 4 deploy/ manifests and configs."""

from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

DEPLOY_DIR = Path("deploy")
DIGEST_IMAGE_RE = re.compile(r"^[^:\s]+@sha256:[0-9a-f]{64}$")


def _load_yaml_docs(path: Path) -> list[dict[str, object]]:
    raw = path.read_text(encoding="utf-8")
    docs = [doc for doc in yaml.safe_load_all(raw) if doc is not None]
    assert docs, f"Expected at least one YAML document in {path}"
    for doc in docs:
        assert isinstance(doc, dict), f"YAML document in {path} must be a mapping"
    return docs


def test_all_deploy_yaml_and_json_files_parse_cleanly() -> None:
    yaml_files = sorted(list(DEPLOY_DIR.rglob("*.yml")) + list(DEPLOY_DIR.rglob("*.yaml")))
    json_files = sorted(DEPLOY_DIR.rglob("*.json"))

    assert len(yaml_files) >= 12
    assert len(json_files) >= 1

    for path in yaml_files:
        _load_yaml_docs(path)

    for path in json_files:
        parsed = json.loads(path.read_text(encoding="utf-8"))
        assert isinstance(parsed, dict)


def test_docker_compose_pins_images_and_hardens_containers() -> None:
    compose_path = DEPLOY_DIR / "observability" / "docker-compose.yml"
    compose = _load_yaml_docs(compose_path)[0]
    services = compose["services"]
    assert isinstance(services, dict)
    assert {"app", "prometheus", "grafana"} <= set(services.keys())

    for name, svc in services.items():
        assert isinstance(svc, dict)
        image = str(svc.get("image", ""))
        assert image, f"Service {name} must specify an image"
        assert not image.endswith(":latest"), f"Service {name} must not use :latest ({image})"
        assert svc.get("read_only") is True, f"Service {name} must enable read_only"
        assert "no-new-privileges:true" in svc.get("security_opt", [])
        assert "ALL" in svc.get("cap_drop", [])
        for port in svc.get("ports", []):
            assert str(port).startswith("127.0.0.1:"), f"Service {name} port must bind localhost"


def test_prometheus_and_grafana_configs_are_consistent() -> None:
    prom_cfg = _load_yaml_docs(DEPLOY_DIR / "observability" / "prometheus" / "prometheus.yml")[0]
    scrape_configs = prom_cfg["scrape_configs"]
    assert isinstance(scrape_configs, list) and scrape_configs
    job = scrape_configs[0]
    assert job["metrics_path"] == "/metrics"

    alerts = _load_yaml_docs(DEPLOY_DIR / "observability" / "prometheus" / "alerts.yml")[0]
    groups = alerts["groups"]
    assert isinstance(groups, list) and groups
    alert_names = {rule["alert"] for rule in groups[0]["rules"]}
    assert {"ReleaseGuardHigh5xxErrorRate", "ReleaseGuardHighP95Latency"} <= alert_names

    dashboard_path = (
        DEPLOY_DIR / "observability" / "grafana" / "dashboards" / "release-guard-red.json"
    )
    dashboard = json.loads(dashboard_path.read_text(encoding="utf-8"))
    titles = {panel["title"] for panel in dashboard["panels"]}
    assert any("Request Rate" in t for t in titles)
    assert any("5xx Error Rate" in t for t in titles)
    assert any("Latency" in t for t in titles)


def test_kubernetes_deployments_enforce_digest_and_hardened_security_context() -> None:
    k8s_base = DEPLOY_DIR / "k8s" / "base"

    sa_doc = _load_yaml_docs(k8s_base / "serviceaccount.yaml")[0]
    assert sa_doc["automountServiceAccountToken"] is False

    ns_doc = _load_yaml_docs(k8s_base / "namespace.yaml")[0]
    assert ns_doc["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "restricted"

    for dep_name in ("deployment-stable.yaml", "deployment-canary.yaml"):
        dep = _load_yaml_docs(k8s_base / dep_name)[0]
        assert dep["kind"] == "Deployment"
        pod_spec = dep["spec"]["template"]["spec"]
        assert pod_spec["automountServiceAccountToken"] is False

        pod_sc = pod_spec["securityContext"]
        assert pod_sc["runAsNonRoot"] is True
        assert pod_sc["runAsUser"] == 10001
        assert pod_sc["seccompProfile"]["type"] == "RuntimeDefault"

        containers = pod_spec["containers"]
        assert len(containers) == 1
        container = containers[0]
        assert DIGEST_IMAGE_RE.fullmatch(container["image"]), (
            f"{dep_name} image must use immutable @sha256 digest"
        )
        sc = container["securityContext"]
        assert sc["allowPrivilegeEscalation"] is False
        assert sc["readOnlyRootFilesystem"] is True
        assert sc["runAsNonRoot"] is True
        assert "ALL" in sc["capabilities"]["drop"]
        assert "requests" in container["resources"] and "limits" in container["resources"]
        assert container["livenessProbe"]["httpGet"]["path"] == "/healthz"
        assert container["readinessProbe"]["httpGet"]["path"] == "/healthz"

    netpol_docs = _load_yaml_docs(k8s_base / "networkpolicy.yaml")
    default_deny = next(d for d in netpol_docs if d["metadata"]["name"] == "default-deny-all")
    assert set(default_deny["spec"]["policyTypes"]) == {"Ingress", "Egress"}


def test_kyverno_cluster_policies_enforce_supply_chain_and_hardening() -> None:
    kyverno_dir = DEPLOY_DIR / "policies" / "kyverno"

    digest_pol = _load_yaml_docs(kyverno_dir / "require-image-digest.yaml")[0]
    assert digest_pol["kind"] == "ClusterPolicy"
    assert digest_pol["spec"]["validationFailureAction"] == "Enforce"

    hardened_pol = _load_yaml_docs(kyverno_dir / "require-non-root-hardened.yaml")[0]
    assert hardened_pol["kind"] == "ClusterPolicy"
    assert hardened_pol["spec"]["validationFailureAction"] == "Enforce"

    sig_pol = _load_yaml_docs(kyverno_dir / "verify-image-signature-template.yaml")[0]
    assert sig_pol["kind"] == "ClusterPolicy"
    verify_images = sig_pol["spec"]["rules"][0]["verifyImages"]
    assert (
        "ghcr.io/voducanh21/release-guard-copilot@sha256:*" in verify_images[0]["imageReferences"]
    )
    assert verify_images[0]["verifyDigest"] is True
