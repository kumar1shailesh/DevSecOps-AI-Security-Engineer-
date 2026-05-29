from __future__ import annotations

import re
from pathlib import Path

import yaml

from devsecops.config import scanner_config
from devsecops.models import Compliance, Finding, ScanCategory, Severity
from devsecops.scanners.base import BaseScanner


class IaCScanner(BaseScanner):
    name = "iac"
    category = ScanCategory.IAC

    def scan_path(self, root: Path) -> list[Finding]:
        cfg = scanner_config(self.name)
        if cfg.get("enabled") is False:
            return []
        findings: list[Finding] = []
        for path in self.walk(root):
            if path.suffix == ".tf":
                findings.extend(self._scan_terraform(path))
            elif path.suffix in {".yaml", ".yml"}:
                findings.extend(self._scan_kubernetes(path))
        return findings

    # ------------------------------------------------------------------ Terraform
    def _scan_terraform(self, path: Path) -> list[Finding]:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            return []

        out: list[Finding] = []

        # We use a lightweight regex pass rather than full HCL parsing — works
        # without the python-hcl2 dependency and catches the most common slips.
        if re.search(r'acl\s*=\s*"public-read(-write)?"', text):
            out.append(self.make_finding(
                rule_id="TF001",
                title="S3 bucket ACL set to public-read(-write)",
                severity=Severity.CRITICAL,
                description="An `aws_s3_bucket` resource declares a public ACL, exposing all "
                            "objects to anonymous read (and possibly write).",
                fix_guidance="Remove the ACL setting and rely on a bucket policy plus the "
                             "`aws_s3_bucket_public_access_block` resource set to all-deny.",
                file_path=str(path),
                evidence='acl = "public-read"',
                compliance=Compliance(cwe=["CWE-732"], cis=["CIS AWS 2.1.5"]),
            ))

        for m in re.finditer(r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]', text):
            out.append(self.make_finding(
                rule_id="TF002",
                title="Security group allows 0.0.0.0/0",
                severity=Severity.HIGH,
                description="Security group rule grants inbound access from any IP. "
                            "This is appropriate only for explicitly public endpoints (HTTPS/443).",
                fix_guidance="Restrict `cidr_blocks` to known corporate CIDRs or a load-balancer SG.",
                file_path=str(path),
                line=text[:m.start()].count("\n") + 1,
                evidence=m.group(0),
                compliance=Compliance(cwe=["CWE-284"], cis=["CIS AWS 5.2"]),
            ))

        if re.search(r'publicly_accessible\s*=\s*true', text):
            out.append(self.make_finding(
                rule_id="TF003",
                title="RDS instance publicly_accessible=true",
                severity=Severity.CRITICAL,
                description="`publicly_accessible=true` exposes the RDS endpoint to the public internet.",
                fix_guidance="Set `publicly_accessible=false` and reach the DB via a bastion / VPC peer.",
                file_path=str(path),
                evidence="publicly_accessible = true",
                compliance=Compliance(cwe=["CWE-284"]),
            ))

        if re.search(r'(aws_ebs_volume|encrypted\s*=\s*false)', text) \
                and "encrypted = false" in text:
            out.append(self.make_finding(
                rule_id="TF004",
                title="EBS volume encryption disabled",
                severity=Severity.HIGH,
                description="EBS volumes must be encrypted at rest.",
                fix_guidance="Set `encrypted = true` and reference a KMS key.",
                file_path=str(path),
                evidence="encrypted = false",
                compliance=Compliance(cis=["CIS AWS 2.2.1"]),
            ))

        if re.search(r'"Action"\s*:\s*"\*"|Action\s*=\s*"\*"', text):
            out.append(self.make_finding(
                rule_id="TF006",
                title="IAM policy with wildcard Action",
                severity=Severity.HIGH,
                description="IAM policy grants `Action: *` — least-privilege violation.",
                fix_guidance="Enumerate specific actions (e.g. `s3:GetObject`).",
                file_path=str(path),
                evidence='Action = "*"',
                compliance=Compliance(cwe=["CWE-732"]),
            ))

        return [f for f in out if f is not None]

    # ----------------------------------------------------------------- Kubernetes
    def _scan_kubernetes(self, path: Path) -> list[Finding]:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            return []
        out: list[Finding] = []
        try:
            docs = list(yaml.safe_load_all(text))
        except yaml.YAMLError:
            return []
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            kind = str(doc.get("kind", ""))
            if kind not in {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job"}:
                continue
            out.extend(self._scan_pod_spec(doc, str(path), kind))
        return [f for f in out if f is not None]

    def _scan_pod_spec(self, doc: dict, file_path: str, kind: str) -> list[Finding]:
        spec = (doc.get("spec") or {}).get("template", {}).get("spec") or doc.get("spec") or {}
        if not isinstance(spec, dict):
            return []
        containers = spec.get("containers") or []
        out: list[Finding] = []

        if spec.get("hostNetwork"):
            out.append(self.make_finding(
                rule_id="K8S003",
                title="hostNetwork=true",
                severity=Severity.HIGH,
                description=f"{kind} mounts the node host network — escape risk on compromise.",
                fix_guidance="Remove `hostNetwork: true`. Use a Service of type ClusterIP / LB instead.",
                file_path=file_path,
                evidence="hostNetwork: true",
                compliance=Compliance(cis=["CIS K8s 5.2.4"]),
            ))

        for c in containers:
            if not isinstance(c, dict):
                continue
            sc = (c.get("securityContext") or {})
            image = str(c.get("image", ""))
            name = c.get("name", "?")

            if sc.get("privileged"):
                out.append(self.make_finding(
                    rule_id="K8S002",
                    title=f"Container '{name}' is privileged",
                    severity=Severity.CRITICAL,
                    description="Privileged containers have full host access. Equivalent to root on the node.",
                    fix_guidance="Set `securityContext.privileged: false` and drop capabilities instead.",
                    file_path=file_path,
                    evidence=f"container={name} privileged=true",
                    compliance=Compliance(cis=["CIS K8s 5.2.1"]),
                ))

            if not sc.get("runAsNonRoot", False) and sc.get("runAsUser", 1) == 0:
                out.append(self.make_finding(
                    rule_id="K8S001",
                    title=f"Container '{name}' runs as root",
                    severity=Severity.HIGH,
                    description="securityContext does not enforce runAsNonRoot.",
                    fix_guidance="Set `securityContext.runAsNonRoot: true` and a numeric `runAsUser`.",
                    file_path=file_path,
                    evidence=f"container={name}",
                    compliance=Compliance(cis=["CIS K8s 5.2.6"]),
                ))
            elif "runAsNonRoot" not in sc:
                out.append(self.make_finding(
                    rule_id="K8S001",
                    title=f"Container '{name}' does not enforce runAsNonRoot",
                    severity=Severity.MEDIUM,
                    description="securityContext.runAsNonRoot is not set; defaults are unsafe.",
                    fix_guidance="Set `securityContext.runAsNonRoot: true`.",
                    file_path=file_path,
                    evidence=f"container={name}",
                    compliance=Compliance(cis=["CIS K8s 5.2.6"]),
                ))

            if sc.get("allowPrivilegeEscalation", True):
                out.append(self.make_finding(
                    rule_id="K8S006",
                    title=f"Container '{name}' allows privilege escalation",
                    severity=Severity.HIGH,
                    description="allowPrivilegeEscalation defaults to true and was not set to false.",
                    fix_guidance="Set `securityContext.allowPrivilegeEscalation: false`.",
                    file_path=file_path,
                    evidence=f"container={name}",
                    compliance=Compliance(cis=["CIS K8s 5.2.5"]),
                ))

            if image.endswith(":latest") or ":" not in image:
                out.append(self.make_finding(
                    rule_id="K8S005",
                    title=f"Container '{name}' uses :latest tag",
                    severity=Severity.MEDIUM,
                    description="Using :latest (or no tag) defeats supply-chain pinning and rollback.",
                    fix_guidance="Pin to an immutable tag or, preferably, a digest (image@sha256:...).",
                    file_path=file_path,
                    evidence=f"image={image}",
                ))

            if not (c.get("resources") or {}).get("limits"):
                out.append(self.make_finding(
                    rule_id="K8S004",
                    title=f"Container '{name}' has no resource limits",
                    severity=Severity.MEDIUM,
                    description="Missing CPU/memory limits allows noisy-neighbor and DoS conditions.",
                    fix_guidance="Set `resources.limits.cpu` and `resources.limits.memory`.",
                    file_path=file_path,
                    evidence=f"container={name}",
                ))

            for env in c.get("env") or []:
                if isinstance(env, dict) and env.get("value") and (
                    "secret" in (env.get("name") or "").lower()
                    or "token" in (env.get("name") or "").lower()
                    or "password" in (env.get("name") or "").lower()
                ):
                    out.append(self.make_finding(
                        rule_id="K8S007",
                        title=f"Secret-named env '{env.get('name')}' has a plain value",
                        severity=Severity.MEDIUM,
                        description="Container env vars named like secrets must come from a Secret resource.",
                        fix_guidance="Use `valueFrom.secretKeyRef` instead of a literal `value`.",
                        file_path=file_path,
                        evidence=f"env={env.get('name')}",
                    ))
        return out
