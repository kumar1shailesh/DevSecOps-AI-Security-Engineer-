from __future__ import annotations

from devsecops.scanners.sca import SCAScanner


def test_vulnerable_django(tmp_path):
    (tmp_path / "requirements.txt").write_text("django==4.0\n", encoding="utf-8")
    findings = SCAScanner().scan_path(tmp_path)
    assert any("django" in f.title.lower() for f in findings)


def test_vulnerable_pyyaml(tmp_path):
    (tmp_path / "requirements.txt").write_text("pyyaml==5.3\n", encoding="utf-8")
    findings = SCAScanner().scan_path(tmp_path)
    assert any("pyyaml" in f.title.lower() for f in findings)


def test_safe_django(tmp_path):
    (tmp_path / "requirements.txt").write_text("django==4.2.14\n", encoding="utf-8")
    findings = SCAScanner().scan_path(tmp_path)
    assert findings == []
