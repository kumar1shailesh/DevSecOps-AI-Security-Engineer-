from __future__ import annotations

import re
from pathlib import Path

from devsecops.config import scanner_config
from devsecops.models import Compliance, Finding, ScanCategory
from devsecops.rules.sast_rules import RULES_BY_EXT
from devsecops.scanners.base import BaseScanner


class SASTScanner(BaseScanner):
    name = "sast"
    category = ScanCategory.SAST

    def __init__(self) -> None:
        self._compiled: dict[str, list[tuple]] = {}
        for ext, rules in RULES_BY_EXT.items():
            self._compiled[ext] = [
                (rid, title, sev, re.compile(pat), cwe)
                for rid, title, sev, pat, cwe in rules
            ]

    def scan_path(self, root: Path) -> list[Finding]:
        cfg = scanner_config(self.name)
        if cfg.get("enabled") is False:
            return []
        findings: list[Finding] = []
        for path in self.walk(root):
            if path.suffix not in self._compiled:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            findings.extend(self._scan_text(text, str(path), path.suffix))
        return findings

    def scan_content(self, content: str, filename: str) -> list[Finding]:
        ext = Path(filename).suffix
        if ext not in self._compiled:
            return []
        return self._scan_text(content, filename, ext)

    def _scan_text(self, text: str, file_path: str, ext: str) -> list[Finding]:
        out: list[Finding] = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            for rid, title, sev, pat, cwe in self._compiled[ext]:
                m = pat.search(line)
                if not m:
                    continue
                f = self.make_finding(
                    rule_id=rid,
                    title=title,
                    severity=sev,
                    description=(
                        f"Pattern matched in {file_path}:{lineno}. Static analysis "
                        f"indicates a likely instance of {title.lower()}."
                    ),
                    fix_guidance=_fix_for(rid),
                    file_path=file_path,
                    line=lineno,
                    evidence=line.strip()[:200],
                    compliance=Compliance(cwe=[cwe]) if cwe else None,
                )
                if f:
                    out.append(f)
        return out


_FIX_HINTS = {
    "PY001": "Replace eval() with ast.literal_eval() or a dedicated parser.",
    "PY002": "Replace exec() — use a typed dispatch table instead of dynamic code.",
    "PY003": "Use subprocess.run([...], shell=False) with an argv list.",
    "PY004": "Replace os.system with subprocess.run([...]) and validate args.",
    "PY005": "Use json/yaml.safe_load. Never unpickle untrusted data.",
    "PY006": "Pass `Loader=yaml.SafeLoader` or use `yaml.safe_load`.",
    "PY007": "Use SHA-256/SHA-3 via `hashlib.sha256` for any security-sensitive hashing.",
    "PY008": "Re-enable certificate verification. Pin the certificate in the trust store if needed.",
    "PY009": "Disable Flask debug mode in any non-developer build.",
    "PY010": "Set DEBUG=False outside local development; use environment variables.",
    "JS001": "Replace eval(). Use JSON.parse for data and explicit dispatch for code.",
    "JS002": "Use child_process.execFile with a fixed binary and an argv array.",
    "JS003": "Replace document.write with safe DOM APIs (textContent / appendChild).",
    "JS004": "Use textContent or a sanitizer (DOMPurify) for HTML inserts.",
    "JS005": "Never set NODE_TLS_REJECT_UNAUTHORIZED=0. Trust the system CA store.",
    "JS006": "Reject the 'none' JWT algorithm. Enforce an explicit allowlist (HS256, RS256).",
    "JV001": "Pass commands as a String[] argv to Runtime.exec, never a concatenated string.",
    "JV002": "Avoid Java serialization. Prefer JSON via Jackson with type allowlists.",
    "JV003": "Use SHA-256 or SHA-3 via MessageDigest.getInstance(\"SHA-256\").",
    "JV004": "Move passwords to a secrets manager. Never embed literals.",
    "GO001": "Pass arguments as separate args, never concatenated.",
    "GO002": "Use crypto/rand for security-sensitive randomness.",
    "GO003": "Set InsecureSkipVerify to false. Configure the system CA pool.",
}


def _fix_for(rule_id: str) -> str:
    return _FIX_HINTS.get(rule_id, "Refer to OWASP/CWE guidance for this rule id.")
