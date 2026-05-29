from __future__ import annotations

from pathlib import Path

from devsecops.engine import scan_path
from devsecops.scanners.iac import IaCScanner

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def test_terraform_public_bucket():
    result = scan_path(EXAMPLES, scanners=["iac"])
    assert any(f.rule_id == "TF001" for f in result.findings)


def test_terraform_open_sg():
    result = scan_path(EXAMPLES, scanners=["iac"])
    assert any(f.rule_id == "TF002" for f in result.findings)


def test_kubernetes_privileged():
    result = scan_path(EXAMPLES, scanners=["iac"])
    rule_ids = {f.rule_id for f in result.findings}
    assert "K8S002" in rule_ids
    assert "K8S003" in rule_ids
    assert "K8S005" in rule_ids


def test_clean_k8s_no_findings(tmp_path):
    (tmp_path / "deploy.yaml").write_text("""\
apiVersion: apps/v1
kind: Deployment
metadata: { name: ok }
spec:
  template:
    spec:
      containers:
        - name: app
          image: registry/app:1.2.3
          securityContext:
            runAsNonRoot: true
            allowPrivilegeEscalation: false
          resources:
            limits: { cpu: "500m", memory: "256Mi" }
""", encoding="utf-8")
    findings = IaCScanner().scan_path(tmp_path)
    assert all(f.rule_id not in {"K8S001", "K8S002", "K8S004", "K8S005", "K8S006"} for f in findings)
