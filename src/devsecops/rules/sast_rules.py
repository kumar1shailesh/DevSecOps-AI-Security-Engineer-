"""Regex-based SAST rules per language.

Each rule is a tuple of (id, title, severity, pattern, cwe).
Kept compact on purpose — a real-world scanner pairs this with semgrep or
language-specific AST analyzers. The point here is to demonstrate the layered
DevSecOps approach end-to-end.
"""
from __future__ import annotations

from devsecops.models import Severity

# (rule_id, title, severity, regex, cwe)
PYTHON_RULES = [
    ("PY001", "Use of eval()", Severity.CRITICAL, r"\beval\s*\(", "CWE-95"),
    ("PY002", "Use of exec()", Severity.CRITICAL, r"\bexec\s*\(", "CWE-94"),
    ("PY003", "subprocess with shell=True", Severity.HIGH, r"subprocess\.\w+\([^)]*shell\s*=\s*True", "CWE-78"),
    ("PY004", "os.system call", Severity.HIGH, r"\bos\.system\s*\(", "CWE-78"),
    ("PY005", "pickle.load / loads", Severity.HIGH, r"pickle\.loads?\s*\(", "CWE-502"),
    ("PY006", "yaml.load without SafeLoader", Severity.HIGH, r"yaml\.load\s*\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)", "CWE-502"),
    ("PY007", "Hardcoded weak hash MD5/SHA1", Severity.MEDIUM, r"hashlib\.(md5|sha1)\s*\(", "CWE-327"),
    ("PY008", "Disabled TLS verification", Severity.HIGH, r"verify\s*=\s*False", "CWE-295"),
    ("PY009", "Flask debug mode", Severity.MEDIUM, r"app\.run\([^)]*debug\s*=\s*True", "CWE-489"),
    ("PY010", "Django DEBUG=True", Severity.MEDIUM, r"^\s*DEBUG\s*=\s*True\b", "CWE-489"),
]

JS_RULES = [
    ("JS001", "Use of eval()", Severity.CRITICAL, r"\beval\s*\(", "CWE-95"),
    ("JS002", "child_process.exec with template string", Severity.HIGH, r"child_process\.exec\s*\(`", "CWE-78"),
    ("JS003", "document.write", Severity.MEDIUM, r"document\.write\s*\(", "CWE-79"),
    ("JS004", "innerHTML assignment", Severity.MEDIUM, r"\.innerHTML\s*=", "CWE-79"),
    ("JS005", "Disabled TLS verification (NODE_TLS_REJECT_UNAUTHORIZED=0)", Severity.HIGH,
     r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0", "CWE-295"),
    ("JS006", "JWT verified with 'none' algorithm", Severity.CRITICAL, r"algorithm[s]?:\s*\[?\s*['\"]none['\"]", "CWE-347"),
]

JAVA_RULES = [
    ("JV001", "Runtime.exec with concatenation", Severity.HIGH, r"Runtime\.getRuntime\(\)\.exec\([^)]*\+", "CWE-78"),
    ("JV002", "ObjectInputStream readObject", Severity.HIGH, r"ObjectInputStream[^;]*\.readObject\s*\(", "CWE-502"),
    ("JV003", "MD5 / SHA1 message digest", Severity.MEDIUM, r"MessageDigest\.getInstance\(\s*\"(MD5|SHA-?1)\"", "CWE-327"),
    ("JV004", "Hardcoded password literal", Severity.HIGH, r"(password|passwd)\s*=\s*\".{4,}\"", "CWE-798"),
]

GO_RULES = [
    ("GO001", "exec.Command with concatenation", Severity.HIGH, r"exec\.Command\([^)]*\+", "CWE-78"),
    ("GO002", "math/rand for crypto", Severity.MEDIUM, r'"math/rand"', "CWE-338"),
    ("GO003", "InsecureSkipVerify=true", Severity.HIGH, r"InsecureSkipVerify\s*:\s*true", "CWE-295"),
]

RULES_BY_EXT: dict[str, list] = {
    ".py": PYTHON_RULES,
    ".js": JS_RULES,
    ".mjs": JS_RULES,
    ".ts": JS_RULES,
    ".tsx": JS_RULES,
    ".jsx": JS_RULES,
    ".java": JAVA_RULES,
    ".go": GO_RULES,
}
