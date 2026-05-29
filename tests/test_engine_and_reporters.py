from __future__ import annotations

from pathlib import Path

from devsecops.engine import scan_path
from devsecops.policy import evaluate_gate
from devsecops.reporters import to_cyclonedx_sbom, to_json, to_markdown, to_sarif

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def test_full_scan_produces_mixed_findings():
    result = scan_path(EXAMPLES)
    assert result.summary.total > 5
    cats = result.summary.by_category
    # at least three different categories must light up
    assert len(cats) >= 3


def test_reporters_render_without_error():
    result = scan_path(EXAMPLES)
    j = to_json(result); m = to_markdown(result); s = to_sarif(result)
    assert j.startswith("{")
    assert "DevSecOps + AI Security Scan Report" in m
    assert '"version": "2.1.0"' in s


def test_sbom_includes_known_package():
    sbom = to_cyclonedx_sbom(EXAMPLES)
    assert '"name": "django"' in sbom or '"name": "flask"' in sbom


def test_pre_merge_gate_fails_on_examples():
    result = scan_path(EXAMPLES)
    passed, reasons = evaluate_gate(result, "pre_merge")
    assert passed is False
    assert reasons
