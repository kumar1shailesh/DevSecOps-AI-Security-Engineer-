from __future__ import annotations

import re
from pathlib import Path

from devsecops.config import scanner_config
from devsecops.models import Compliance, Finding, ScanCategory, Severity
from devsecops.scanners.base import BaseScanner


class ContainerScanner(BaseScanner):
    """Heuristic Dockerfile linter — covers the highest-signal checks."""

    name = "container"
    category = ScanCategory.CONTAINER

    def scan_path(self, root: Path) -> list[Finding]:
        cfg = scanner_config(self.name)
        if cfg.get("enabled") is False:
            return []
        findings: list[Finding] = []
        for path in self.walk(root):
            if path.name.lower() in {"dockerfile"} or path.name.lower().startswith("dockerfile."):
                findings.extend(self._scan(path))
        return findings

    def scan_content(self, content: str, filename: str) -> list[Finding]:
        return self._scan_text(content, filename)

    def _scan(self, path: Path) -> list[Finding]:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            return []
        return self._scan_text(text, str(path))

    def _scan_text(self, text: str, file_path: str) -> list[Finding]:
        out: list[Finding] = []
        has_user = False
        for lineno, raw in enumerate(text.splitlines(), start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            upper = line.upper()

            if upper.startswith("FROM "):
                image = line.split(None, 1)[1].split()[0]
                if ":latest" in image or ":" not in image.split("@")[0]:
                    out.append(self.make_finding(
                        rule_id="CONT001",
                        title="Base image uses :latest (or no) tag",
                        severity=Severity.MEDIUM,
                        description="Using :latest breaks supply-chain pinning. Builds are not reproducible.",
                        fix_guidance="Pin to a specific tag or, preferably, a digest (`image@sha256:...`).",
                        file_path=file_path,
                        line=lineno,
                        evidence=line,
                    ))
                if image.lower().startswith(("debian", "ubuntu")) and ":" not in image:
                    out.append(self.make_finding(
                        rule_id="CONT002",
                        title="Full distro base image",
                        severity=Severity.LOW,
                        description="Large base images carry more CVEs and increase attack surface.",
                        fix_guidance="Prefer `-slim` or distroless / alpine variants where possible.",
                        file_path=file_path,
                        line=lineno,
                        evidence=line,
                    ))

            if upper.startswith("USER "):
                target = line.split(None, 1)[1].strip()
                if target in {"root", "0"}:
                    out.append(self.make_finding(
                        rule_id="CONT003",
                        title="Explicit USER root",
                        severity=Severity.HIGH,
                        description="Image runs as root by USER directive.",
                        fix_guidance="Create a non-root user (`useradd -u 10001 app`) and `USER app`.",
                        file_path=file_path,
                        line=lineno,
                        evidence=line,
                        compliance=Compliance(cis=["CIS Docker 4.1"]),
                    ))
                else:
                    has_user = True

            if upper.startswith("ADD "):
                # ADD allows remote URLs / archive extraction — RUN curl + COPY is auditable.
                out.append(self.make_finding(
                    rule_id="CONT005",
                    title="ADD used instead of COPY",
                    severity=Severity.LOW,
                    description="`ADD` silently extracts archives and fetches remote URLs.",
                    fix_guidance="Use `COPY` for local files; `RUN curl ... && sha256sum ...` for remote.",
                    file_path=file_path,
                    line=lineno,
                    evidence=line,
                ))

            if re.search(r"\bcurl\s+[^|]*\|\s*(bash|sh)\b", line):
                out.append(self.make_finding(
                    rule_id="CONT006",
                    title="Pipe-to-shell install in image",
                    severity=Severity.HIGH,
                    description="`curl ... | bash` skips integrity checks and pins.",
                    fix_guidance="Download, verify sha256, then execute.",
                    file_path=file_path,
                    line=lineno,
                    evidence=line[:200],
                ))

            if re.search(r"--no-check-certificate|--insecure\b", line):
                out.append(self.make_finding(
                    rule_id="CONT007",
                    title="TLS verification disabled in build",
                    severity=Severity.HIGH,
                    description="Build step disables TLS verification — supply-chain risk.",
                    fix_guidance="Trust the system CA; remove the insecure flag.",
                    file_path=file_path,
                    line=lineno,
                    evidence=line[:200],
                ))

            if re.search(r"(?i)(api[_\-]?key|password|token)\s*=", line) and "ENV" in upper:
                out.append(self.make_finding(
                    rule_id="CONT008",
                    title="Secret-looking ENV declared in Dockerfile",
                    severity=Severity.HIGH,
                    description="Secrets baked into image layers persist forever and leak via `docker history`.",
                    fix_guidance="Inject secrets at runtime via env-from-secret or mounted files.",
                    file_path=file_path,
                    line=lineno,
                    evidence=line[:200],
                ))

        if not has_user:
            out.append(self.make_finding(
                rule_id="CONT004",
                title="No non-root USER set",
                severity=Severity.MEDIUM,
                description="Image runs as root by default. Container escape becomes node-root.",
                fix_guidance="Add `USER nonroot` after creating a dedicated UID.",
                file_path=file_path,
                evidence="(no USER directive)",
                compliance=Compliance(cis=["CIS Docker 4.1"]),
            ))
        return [f for f in out if f is not None]
