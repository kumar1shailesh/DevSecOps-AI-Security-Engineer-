from __future__ import annotations

import time
from pathlib import Path

from devsecops.config import scanner_config
from devsecops.models import Finding, ScanResult
from devsecops.policy import evaluate_policy
from devsecops.scanners import ALL_SCANNERS

_SKIP_DIRS = {".venv", "venv", "node_modules", ".git", "__pycache__", "dist", "build"}


def _resolve(names: list[str]) -> list[str]:
    if not names or "all" in names:
        return [n for n in ALL_SCANNERS if scanner_config(n).get("enabled", True)]
    return [n for n in names if n in ALL_SCANNERS]


def _count_files(root: Path) -> int:
    n = 0
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        if any(part in _SKIP_DIRS for part in p.parts):
            continue
        n += 1
    return n


def scan_path(root: str | Path, scanners: list[str] | None = None) -> ScanResult:
    started = time.time()
    root_path = Path(root).resolve()
    if not root_path.exists():
        raise FileNotFoundError(f"path not found: {root_path}")
    if root_path.is_file():
        root_path = root_path.parent

    findings: list[Finding] = []
    for name in _resolve(scanners or []):
        scanner = ALL_SCANNERS[name]()
        findings.extend(scanner.scan_path(root_path))

    findings.sort(key=lambda f: (-f.rank(), f.category.value, f.file_path, f.line or 0))
    result = ScanResult.from_findings(findings, _count_files(root_path), time.time() - started)
    result.policy_violations = evaluate_policy(result)
    return result


def scan_content(
    content: str,
    filename: str = "<inline>",
    scanners: list[str] | None = None,
) -> ScanResult:
    started = time.time()
    findings: list[Finding] = []
    for name in _resolve(scanners or []):
        scanner = ALL_SCANNERS[name]()
        findings.extend(scanner.scan_content(content, filename))
    findings.sort(key=lambda f: (-f.rank(), f.line or 0))
    result = ScanResult.from_findings(findings, 1, time.time() - started)
    result.policy_violations = evaluate_policy(result)
    return result
