from __future__ import annotations

from abc import ABC
from pathlib import Path

from devsecops.config import is_rule_disabled, severity_override
from devsecops.models import Compliance, Finding, ScanCategory, Severity

_SKIP_DIRS = {".venv", "venv", "node_modules", ".git", "__pycache__", "dist", "build"}


class BaseScanner(ABC):
    name: str = "base"
    category: ScanCategory = ScanCategory.SAST

    def scan_path(self, root: Path) -> list[Finding]:
        return []

    def scan_content(self, content: str, filename: str) -> list[Finding]:
        return []

    def make_finding(
        self,
        *,
        rule_id: str,
        title: str,
        severity: Severity,
        description: str,
        fix_guidance: str,
        file_path: str,
        line: int | None = None,
        evidence: str = "",
        compliance: Compliance | None = None,
    ) -> Finding | None:
        if is_rule_disabled(rule_id):
            return None
        override = severity_override(rule_id)
        if override:
            try:
                severity = Severity(str(override).lower())
            except ValueError:
                pass
        return Finding(
            rule_id=rule_id,
            title=title,
            severity=severity,
            category=self.category,
            description=description,
            fix_guidance=fix_guidance,
            file_path=file_path,
            line=line,
            evidence=evidence[:300],
            compliance=compliance or Compliance(),
        )

    @staticmethod
    def walk(root: Path):
        for p in root.rglob("*"):
            if not p.is_file():
                continue
            if any(part in _SKIP_DIRS for part in p.parts):
                continue
            yield p
