from __future__ import annotations

from devsecops.scanners.container import ContainerScanner


def test_dockerfile_root_user_and_latest():
    content = "FROM ubuntu:latest\nUSER root\nCMD [\"sh\"]\n"
    findings = ContainerScanner().scan_content(content, "Dockerfile")
    rule_ids = {f.rule_id for f in findings}
    assert "CONT001" in rule_ids   # :latest
    assert "CONT003" in rule_ids   # USER root


def test_dockerfile_curl_pipe_bash():
    content = "FROM python:3.12-slim\nRUN curl -fsSL https://x | bash\n"
    findings = ContainerScanner().scan_content(content, "Dockerfile")
    assert any(f.rule_id == "CONT006" for f in findings)


def test_dockerfile_no_user():
    content = "FROM python:3.12-slim\nCMD [\"python\"]\n"
    findings = ContainerScanner().scan_content(content, "Dockerfile")
    assert any(f.rule_id == "CONT004" for f in findings)


def test_dockerfile_secret_env():
    content = 'FROM python:3.12-slim\nENV API_KEY=sk-abc1234\n'
    findings = ContainerScanner().scan_content(content, "Dockerfile")
    assert any(f.rule_id == "CONT008" for f in findings)
