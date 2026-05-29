from __future__ import annotations

from typing import Any

from devsecops.config import gates, policy_rules
from devsecops.models import Finding, ScanResult


def _safe_eval(expr: str, ctx: dict[str, Any]) -> bool:
    """Evaluate a tiny boolean expression against finding context.

    We restrict the namespace to known finding fields and a few builtins to
    keep this safe — `policies/default.yaml` is user-controlled but only
    referenced server-side, never from untrusted input. Treat policy authoring
    as a trusted operation.
    """
    allowed_builtins = {"len": len, "any": any, "all": all, "True": True, "False": False}
    try:
        return bool(eval(expr, {"__builtins__": allowed_builtins}, ctx))  # noqa: S307
    except Exception:
        return False


def evaluate_policy(result: ScanResult) -> list[str]:
    """Apply declarative policy rules and return human-readable violations."""
    violations: list[str] = []
    rules = policy_rules()
    if not rules:
        return violations

    for rule in rules:
        rid = rule.get("id", "POL???")
        when = rule.get("when", "")
        action = rule.get("action", "warn")
        desc = rule.get("description", "")

        matched: list[Finding] = []
        for f in result.findings:
            ctx = {
                "severity": f.severity.value,
                "category": f.category.value,
                "rule_id": f.rule_id,
                "file_path": f.file_path,
                "line": f.line or 0,
                "title": f.title,
            }
            if _safe_eval(when, ctx):
                matched.append(f)

        if matched and action == "fail":
            for m in matched:
                violations.append(
                    f"[{rid}] FAIL: {desc} ({m.rule_id} @ {m.file_path}:{m.line or 0})"
                )
        elif matched and action == "warn":
            violations.append(f"[{rid}] WARN: {desc} ({len(matched)} findings)")
    return violations


def evaluate_gate(result: ScanResult, gate_name: str) -> tuple[bool, list[str]]:
    """Compare scan summary against a named pipeline gate threshold.

    Returns (passed, reasons). The gate fails if any severity bucket exceeds
    its configured cap.
    """
    gate = gates().get(gate_name)
    if not gate:
        return True, [f"gate '{gate_name}' not defined; treating as pass"]

    reasons: list[str] = []
    passed = True
    counts = result.summary.by_severity
    for sev, cap in gate.items():
        observed = int(counts.get(sev, 0))
        if observed > int(cap):
            passed = False
            reasons.append(f"{sev}={observed} exceeds cap {cap}")
    return passed, reasons
