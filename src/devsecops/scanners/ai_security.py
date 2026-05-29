from __future__ import annotations

import re
from pathlib import Path

from devsecops.config import scanner_config
from devsecops.models import Compliance, Finding, ScanCategory, Severity
from devsecops.rules.ai_rules import (
    AGENT_CONFIG_PATTERNS,
    LLM_CODE_PATTERNS,
    PROMPT_INJECTION_PATTERNS,
)
from devsecops.scanners.base import BaseScanner

_AGENT_EXTS = {".md", ".json", ".yaml", ".yml"}
_PROMPT_EXTS = {".md", ".txt", ".yaml", ".yml", ".json"}


class AISecurityScanner(BaseScanner):
    name = "ai_security"
    category = ScanCategory.AI_SECURITY

    def __init__(self) -> None:
        self._prompt_pats = [(r, t, s, re.compile(p), m) for r, t, s, p, m in PROMPT_INJECTION_PATTERNS]
        self._code_pats = [(r, t, s, re.compile(p), m) for r, t, s, p, m in LLM_CODE_PATTERNS]
        self._agent_pats = [(r, t, s, re.compile(p), m) for r, t, s, p, m in AGENT_CONFIG_PATTERNS]

    def scan_path(self, root: Path) -> list[Finding]:
        cfg = scanner_config(self.name)
        if cfg.get("enabled") is False:
            return []
        out: list[Finding] = []
        for path in self.walk(root):
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if path.suffix == ".py":
                out.extend(self._scan_code(text, str(path)))
            if path.suffix in _PROMPT_EXTS:
                out.extend(self._scan_prompts(text, str(path)))
            if path.suffix in _AGENT_EXTS:
                out.extend(self._scan_agents(text, str(path)))
        return out

    def scan_content(self, content: str, filename: str) -> list[Finding]:
        out: list[Finding] = []
        ext = Path(filename).suffix
        if ext == ".py":
            out.extend(self._scan_code(content, filename))
        if ext in _PROMPT_EXTS:
            out.extend(self._scan_prompts(content, filename))
        if ext in _AGENT_EXTS:
            out.extend(self._scan_agents(content, filename))
        return out

    def _scan_prompts(self, text: str, file_path: str) -> list[Finding]:
        out: list[Finding] = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            for rid, title, sev, pat, mapping in self._prompt_pats:
                if pat.search(line):
                    f = self.make_finding(
                        rule_id=rid,
                        title=title,
                        severity=sev,
                        description=(
                            "The prompt or document contains a phrase commonly used in "
                            "prompt-injection attacks. If user-influenced input ends up "
                            "in this file, the model may comply with the injected directive."
                        ),
                        fix_guidance=(
                            "Quarantine untrusted text behind explicit delimiters and "
                            "include a defensive system instruction. Never copy user text "
                            "into the system prompt verbatim."
                        ),
                        file_path=file_path,
                        line=lineno,
                        evidence=line.strip()[:200],
                        compliance=Compliance(owasp_llm=[mapping]),
                    )
                    if f:
                        out.append(f)
                    break
        return out

    def _scan_code(self, text: str, file_path: str) -> list[Finding]:
        out: list[Finding] = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            for rid, title, sev, pat, mapping in self._code_pats:
                if pat.search(line):
                    f = self.make_finding(
                        rule_id=rid,
                        title=title,
                        severity=sev,
                        description=(
                            "LLM output is being routed into a dangerous sink. A successful "
                            "prompt injection can leverage this for arbitrary code or "
                            "command execution."
                        ),
                        fix_guidance=(
                            "Never pass LLM output to eval/exec/shell. Route through a "
                            "strict allowlist parser and validate before any side effect."
                        ),
                        file_path=file_path,
                        line=lineno,
                        evidence=line.strip()[:200],
                        compliance=Compliance(owasp_llm=[mapping]),
                    )
                    if f:
                        out.append(f)
                    break
        return out

    def _scan_agents(self, text: str, file_path: str) -> list[Finding]:
        out: list[Finding] = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            for rid, title, sev, pat, mapping in self._agent_pats:
                if pat.search(line):
                    f = self.make_finding(
                        rule_id=rid,
                        title=title,
                        severity=sev,
                        description=(
                            "Agent / subagent configuration grants more capability than "
                            "is required. Excessive agency multiplies prompt-injection blast radius."
                        ),
                        fix_guidance=(
                            "Enumerate the exact tools and destinations this agent needs. "
                            "Replace wildcards with intent-specific grants."
                        ),
                        file_path=file_path,
                        line=lineno,
                        evidence=line.strip()[:200],
                        compliance=Compliance(owasp_llm=[mapping]),
                    )
                    if f:
                        out.append(f)
                    break
        return out
