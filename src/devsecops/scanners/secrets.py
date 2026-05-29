from __future__ import annotations

import re
from pathlib import Path

from devsecops.config import custom_secret_patterns, scanner_config
from devsecops.models import Compliance, Finding, ScanCategory, Severity
from devsecops.rules.secret_patterns import SECRET_PATTERNS
from devsecops.scanners.base import BaseScanner

_DEFAULT_EXTS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".java", ".go", ".rb", ".rs",
    ".json", ".yaml", ".yml", ".env", ".toml", ".md", ".ini", ".conf",
    ".tf", ".sh", ".ps1", ".gradle", ".properties",
}


class SecretsScanner(BaseScanner):
    name = "secrets"
    category = ScanCategory.SECRETS

    def __init__(self) -> None:
        self._patterns = [
            (rid, title, sev, re.compile(pat))
            for rid, title, sev, pat in SECRET_PATTERNS
        ]
        for entry in custom_secret_patterns():
            try:
                rid = str(entry["id"])
                title = str(entry["title"])
                sev = Severity(str(entry.get("severity", "high")).lower())
                pat = re.compile(str(entry["pattern"]))
                self._patterns.append((rid, title, sev, pat))
            except (KeyError, ValueError, re.error):
                continue

    def scan_path(self, root: Path) -> list[Finding]:
        cfg = scanner_config(self.name)
        if cfg.get("enabled") is False:
            return []
        out: list[Finding] = []
        for path in self.walk(root):
            if path.suffix not in _DEFAULT_EXTS:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            out.extend(self.scan_content(text, str(path)))
        return out

    def scan_content(self, content: str, filename: str) -> list[Finding]:
        out: list[Finding] = []
        for lineno, line in enumerate(content.splitlines(), start=1):
            stripped = line.lstrip()
            if stripped.startswith("#") and ("example" in line.lower() or "placeholder" in line.lower()):
                continue
            for rid, title, sev, pat in self._patterns:
                if not pat.search(line):
                    continue
                f = self.make_finding(
                    rule_id=rid,
                    title=f"{title} in source",
                    severity=sev,
                    description=(
                        f"Detected pattern matching {title}. Hardcoded credentials in "
                        "source code can be exfiltrated by anyone with repo read access."
                    ),
                    fix_guidance=(
                        "Move the secret to an environment variable or secrets manager. "
                        "Rotate the credential — assume it is already compromised."
                    ),
                    file_path=filename,
                    line=lineno,
                    evidence=line.strip()[:200],
                    compliance=Compliance(cwe=["CWE-798"], owasp=["A07:2021"]),
                )
                if f:
                    out.append(f)
        return out
