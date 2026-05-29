from __future__ import annotations

from devsecops.models import ScanResult, Severity

_ICON = {
    Severity.CRITICAL: "[CRITICAL]",
    Severity.HIGH: "[HIGH]",
    Severity.MEDIUM: "[MEDIUM]",
    Severity.LOW: "[LOW]",
    Severity.INFO: "[INFO]",
}


def to_markdown(result: ScanResult) -> str:
    lines: list[str] = []
    s = result.summary
    lines.append("# DevSecOps + AI Security Scan Report")
    lines.append("")
    lines.append(f"**Total findings:** {s.total}  ")
    lines.append(f"**Files scanned:** {s.files_scanned}  ")
    lines.append(f"**Duration:** {s.duration_seconds}s  ")
    lines.append("**Severity breakdown:** "
                 + ", ".join(f"{k}={v}" for k, v in sorted(s.by_severity.items())))
    lines.append("**Category breakdown:** "
                 + ", ".join(f"{k}={v}" for k, v in sorted(s.by_category.items())))
    lines.append("")

    if result.policy_violations:
        lines.append("## Policy violations")
        for v in result.policy_violations:
            lines.append(f"- {v}")
        lines.append("")

    if not result.findings:
        lines.append("_No findings._")
        return "\n".join(lines)

    for f in result.findings:
        lines.append(f"## {_ICON[f.severity]} {f.rule_id} — {f.title}")
        loc = f"`{f.file_path}`" + (f":{f.line}" if f.line else "")
        lines.append(f"- **Location:** {loc}")
        lines.append(f"- **Category:** `{f.category.value}`")
        if f.compliance.cwe or f.compliance.owasp or f.compliance.owasp_llm or f.compliance.cis:
            tags = []
            for t in f.compliance.cwe: tags.append(t)
            for t in f.compliance.owasp: tags.append(f"OWASP:{t}")
            for t in f.compliance.owasp_llm: tags.append(f"OWASP-LLM:{t}")
            for t in f.compliance.cis: tags.append(t)
            lines.append(f"- **Mappings:** {', '.join(tags)}")
        if f.evidence:
            lines.append(f"- **Evidence:** `{f.evidence}`")
        lines.append("")
        lines.append(f.description)
        lines.append("")
        lines.append(f"**Fix:** {f.fix_guidance}")
        lines.append("")
    return "\n".join(lines)
