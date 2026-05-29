from __future__ import annotations

import json
import re
from pathlib import Path

from devsecops.config import scanner_config
from devsecops.models import Compliance, Finding, ScanCategory, Severity
from devsecops.scanners.base import BaseScanner

# Tiny offline vuln database. Each entry mirrors the shape of an OSV record so
# the scanner can be swapped to a real OSV lookup later without changing call
# sites.
_VULN_DB: dict[str, list[dict]] = {
    "requests": [
        {"id": "CVE-2023-32681", "introduced": "2.0.0", "fixed": "2.31.0",
         "severity": Severity.MEDIUM,
         "summary": "requests <2.31.0 leaks Proxy-Authorization to redirected hosts."},
    ],
    "django": [
        {"id": "CVE-2024-39614", "introduced": "0", "fixed": "4.2.14",
         "severity": Severity.HIGH,
         "summary": "Django < 4.2.14 DoS via get_supported_language_variant."},
    ],
    "flask": [
        {"id": "CVE-2023-30861", "introduced": "0", "fixed": "2.2.5",
         "severity": Severity.HIGH,
         "summary": "Flask < 2.2.5 caches set-cookie response on shared servers."},
    ],
    "pyyaml": [
        {"id": "CVE-2020-14343", "introduced": "0", "fixed": "5.4",
         "severity": Severity.HIGH,
         "summary": "PyYAML < 5.4 yaml.load arbitrary code execution."},
    ],
    "cryptography": [
        {"id": "CVE-2023-50782", "introduced": "0", "fixed": "42.0.0",
         "severity": Severity.HIGH,
         "summary": "Bleichenbacher timing oracle in PKCS#1v1.5 decryption."},
    ],
    "fastapi": [
        {"id": "CVE-2024-24762", "introduced": "0", "fixed": "0.109.1",
         "severity": Severity.MEDIUM,
         "summary": "FastAPI < 0.109.1 ReDoS via Content-Type parsing."},
    ],
    "lodash": [
        {"id": "CVE-2020-8203", "introduced": "0", "fixed": "4.17.20",
         "severity": Severity.HIGH,
         "summary": "lodash prototype pollution via zipObjectDeep."},
    ],
}


class SCAScanner(BaseScanner):
    name = "sca"
    category = ScanCategory.SCA

    def scan_path(self, root: Path) -> list[Finding]:
        cfg = scanner_config(self.name)
        if cfg.get("enabled") is False:
            return []
        findings: list[Finding] = []
        for path in self.walk(root):
            if path.name in {"requirements.txt"}:
                findings.extend(self._scan_requirements(path))
            elif path.name == "package.json":
                findings.extend(self._scan_package_json(path))
            elif path.name == "pyproject.toml":
                findings.extend(self._scan_pyproject(path))
        return findings

    def _scan_requirements(self, path: Path) -> list[Finding]:
        out: list[Finding] = []
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            return []
        for lineno, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r"([A-Za-z0-9_.\-]+)\s*([<>=!~]+)\s*([0-9A-Za-z.\-]+)", line)
            if not m:
                continue
            pkg, op, ver = m.group(1).lower(), m.group(2), m.group(3)
            out.extend(self._check(pkg, ver, op, str(path), lineno))
        return out

    def _scan_pyproject(self, path: Path) -> list[Finding]:
        out: list[Finding] = []
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            return []
        for lineno, line in enumerate(text.splitlines(), start=1):
            m = re.search(r'"([A-Za-z0-9_.\-]+)\s*[<>=!~]+\s*([0-9A-Za-z.\-]+)', line)
            if not m:
                continue
            out.extend(self._check(m.group(1).lower(), m.group(2), ">=", str(path), lineno))
        return out

    def _scan_package_json(self, path: Path) -> list[Finding]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        out: list[Finding] = []
        for section in ("dependencies", "devDependencies"):
            for pkg, ver in (data.get(section) or {}).items():
                # Strip caret/tilde
                clean = re.sub(r"^[\^~>=<]+", "", str(ver))
                out.extend(self._check(pkg.lower(), clean, "==", str(path)))
        return out

    def _check(
        self, pkg: str, version: str, op: str, file_path: str, line: int | None = None
    ) -> list[Finding]:
        vulns = _VULN_DB.get(pkg)
        if not vulns:
            return []
        out: list[Finding] = []
        for v in vulns:
            if _version_lt(version, v["fixed"]):
                f = self.make_finding(
                    rule_id=v["id"],
                    title=f"{pkg} {version} is vulnerable: {v['id']}",
                    severity=v["severity"],
                    description=(
                        f"{v['summary']} Installed: {pkg}{op}{version}. "
                        f"First fixed in {v['fixed']}."
                    ),
                    fix_guidance=f"Upgrade {pkg} to >= {v['fixed']}.",
                    file_path=file_path,
                    line=line,
                    evidence=f"{pkg}{op}{version}",
                    compliance=Compliance(cwe=["CWE-1035"], owasp=["A06:2021"]),
                )
                if f:
                    out.append(f)
        return out


def _version_lt(a: str, b: str) -> bool:
    """Loose semver-ish comparison sufficient for the offline test DB."""
    def split(v: str):
        parts = re.split(r"[.\-+]", v)
        out = []
        for p in parts:
            try:
                out.append(int(p))
            except ValueError:
                out.append(p)
        return out
    aa, bb = split(a), split(b)
    for x, y in zip(aa, bb):
        if isinstance(x, int) and isinstance(y, int):
            if x != y:
                return x < y
        else:
            if str(x) != str(y):
                return str(x) < str(y)
    return len(aa) < len(bb)
