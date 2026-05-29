from __future__ import annotations

import json
from pathlib import Path

from devsecops.models import ScanResult, Severity

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def to_sarif(result: ScanResult, tool_name: str = "devsecops-ai-security") -> str:
    rules: dict[str, dict] = {}
    sarif_results: list[dict] = []

    for f in result.findings:
        if f.rule_id not in rules:
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.fix_guidance},
                "defaultConfiguration": {"level": _SARIF_LEVEL[f.severity]},
                "properties": {
                    "severity": f.severity.value,
                    "category": f.category.value,
                    "cwe": f.compliance.cwe,
                    "owasp": f.compliance.owasp,
                    "owasp_llm": f.compliance.owasp_llm,
                    "cis": f.compliance.cis,
                },
            }

        sarif_results.append({
            "ruleId": f.rule_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f.description},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": Path(f.file_path).as_posix()},
                    "region": {"startLine": f.line or 1},
                }
            }],
            "properties": {"evidence": f.evidence},
        })

    return json.dumps({
        "version": "2.1.0",
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": tool_name,
                    "informationUri": "https://github.com/kumar1shailesh/DevSecOps-AI-Security-Engineer-",
                    "rules": list(rules.values()),
                }
            },
            "results": sarif_results,
        }],
    }, indent=2)
