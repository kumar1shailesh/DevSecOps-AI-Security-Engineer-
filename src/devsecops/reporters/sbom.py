from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path


def _read_requirements(path: Path) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return out
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"([A-Za-z0-9_.\-]+)\s*[<>=!~]+\s*([0-9A-Za-z.\-]+)", line)
        if m:
            out.append((m.group(1).lower(), m.group(2)))
    return out


def _read_package_json(path: Path) -> list[tuple[str, str]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    out: list[tuple[str, str]] = []
    for section in ("dependencies", "devDependencies"):
        for pkg, ver in (data.get(section) or {}).items():
            out.append((pkg.lower(), re.sub(r"^[\^~>=<]+", "", str(ver))))
    return out


def to_cyclonedx_sbom(root: str | Path) -> str:
    """Produce a CycloneDX 1.5 SBOM for the discovered Python/JS dependencies.

    Scope is intentionally narrow — this is portfolio-grade, not a replacement
    for `syft` or `cdxgen`. Wire those in for production builds.
    """
    root_path = Path(root)
    components: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for p in root_path.rglob("requirements.txt"):
        for name, ver in _read_requirements(p):
            if (name, ver) in seen:
                continue
            seen.add((name, ver))
            components.append({
                "type": "library",
                "bom-ref": f"pkg:pypi/{name}@{ver}",
                "name": name,
                "version": ver,
                "purl": f"pkg:pypi/{name}@{ver}",
            })
    for p in root_path.rglob("package.json"):
        if "node_modules" in p.parts:
            continue
        for name, ver in _read_package_json(p):
            if (name, ver) in seen:
                continue
            seen.add((name, ver))
            components.append({
                "type": "library",
                "bom-ref": f"pkg:npm/{name}@{ver}",
                "name": name,
                "version": ver,
                "purl": f"pkg:npm/{name}@{ver}",
            })

    return json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [{"vendor": "devsecops-ai-security", "name": "sbom"}],
            "component": {
                "type": "application",
                "name": Path(root_path).name or "scan-target",
            },
        },
        "components": components,
    }, indent=2)
