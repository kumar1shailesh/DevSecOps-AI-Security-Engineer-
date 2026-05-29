from __future__ import annotations

from devsecops.scanners.secrets import SecretsScanner


def test_openai_key():
    findings = SecretsScanner().scan_content(
        'OPENAI = "sk-abcdef1234567890abcdef1234567890abcdef"', "demo.py"
    )
    assert any(f.rule_id == "SEC001" for f in findings)


def test_aws_key():
    findings = SecretsScanner().scan_content('K = "AKIAIOSFODNN7EXAMPLE"', "demo.py")
    assert any(f.rule_id == "SEC003" for f in findings)


def test_private_key_block():
    body = "-----BEGIN OPENSSH PRIVATE KEY-----\nABC\n-----END OPENSSH PRIVATE KEY-----"
    findings = SecretsScanner().scan_content(body, "id_rsa")
    assert any(f.rule_id == "SEC011" for f in findings)
