from __future__ import annotations

from devsecops.scanners.sast import SASTScanner


def test_python_eval_detected():
    content = "result = eval(user_input)\n"
    findings = SASTScanner().scan_content(content, "demo.py")
    assert any(f.rule_id == "PY001" for f in findings)


def test_python_shell_subprocess():
    content = "subprocess.run(cmd, shell=True)\n"
    findings = SASTScanner().scan_content(content, "demo.py")
    assert any(f.rule_id == "PY003" for f in findings)


def test_js_eval_detected():
    findings = SASTScanner().scan_content("eval(payload);", "demo.js")
    assert any(f.rule_id == "JS001" for f in findings)


def test_java_runtime_exec_concat():
    content = 'Runtime.getRuntime().exec("ls " + user);'
    findings = SASTScanner().scan_content(content, "Demo.java")
    assert any(f.rule_id == "JV001" for f in findings)


def test_unknown_extension_no_findings():
    findings = SASTScanner().scan_content("eval(x)", "demo.unknown")
    assert findings == []
