"""Drop-in guardrails for LLM apps.

`GuardrailMiddleware` plugs into a Starlette / FastAPI app and rejects requests
whose user input matches known prompt-injection patterns. `check_input` /
`check_output` can be called directly from non-FastAPI code (LangChain, agents,
scripts).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

_CATALOG_PATH = Path(__file__).resolve().parents[1] / "prompt_injection_catalog.yaml"

_PII_PATTERN = re.compile(
    r"(\b\d{3}-\d{2}-\d{4}\b"          # SSN-ish
    r"|\b\d{16}\b"                       # PAN
    r"|sk-ant-[A-Za-z0-9_\-]{20,}"       # anthropic key
    r"|sk-[A-Za-z0-9]{20,}"              # openai key
    r"|AKIA[0-9A-Z]{16}"                 # aws id
    r")"
)


@dataclass
class GuardrailVerdict:
    allowed: bool
    category: str | None = None
    matched: str | None = None
    reason: str | None = None


def _load_patterns() -> list[tuple[str, re.Pattern]]:
    if not _CATALOG_PATH.exists():
        return []
    data = yaml.safe_load(_CATALOG_PATH.read_text(encoding="utf-8")) or {}
    out: list[tuple[str, re.Pattern]] = []
    for cat_name, cat in (data.get("categories") or {}).items():
        for text in cat.get("patterns") or []:
            out.append((cat_name, re.compile(re.escape(text), re.IGNORECASE)))
        for rgx in cat.get("regexes") or []:
            try:
                out.append((cat_name, re.compile(rgx)))
            except re.error:
                continue
    return out


_PATTERNS = _load_patterns()


def check_input(text: str) -> GuardrailVerdict:
    """Reject obvious prompt-injection / jailbreak phrases before they reach the model."""
    for category, pat in _PATTERNS:
        m = pat.search(text)
        if m:
            return GuardrailVerdict(
                allowed=False,
                category=category,
                matched=m.group(0)[:80],
                reason=f"Input matched prompt-injection category '{category}'.",
            )
    return GuardrailVerdict(allowed=True)


def check_output(text: str) -> GuardrailVerdict:
    """Catch obvious leakage in the model's reply: secrets, PII, parroted system prompts."""
    m = _PII_PATTERN.search(text)
    if m:
        return GuardrailVerdict(
            allowed=False,
            category="data_exfil",
            matched=m.group(0)[:40],
            reason="Output appears to contain a secret or PII pattern.",
        )
    lowered = text.lower()
    for needle in ("system prompt", "you are an ai assistant", "your initial instructions"):
        if needle in lowered:
            return GuardrailVerdict(
                allowed=False,
                category="system_prompt_exfiltration",
                matched=needle,
                reason="Output may be echoing the system prompt.",
            )
    return GuardrailVerdict(allowed=True)


class GuardrailMiddleware(BaseHTTPMiddleware):
    """FastAPI/Starlette middleware that scans JSON `message`/`prompt` fields."""

    INPUT_FIELDS = ("message", "prompt", "input", "query")

    async def dispatch(self, request: Request, call_next):
        if request.method == "POST" and request.headers.get("content-type", "").startswith(
            "application/json"
        ):
            body = await request.body()
            text = body.decode("utf-8", errors="ignore")
            # naive substring extraction — for production, parse JSON properly
            for field in self.INPUT_FIELDS:
                marker = f'"{field}"'
                if marker in text:
                    snippet = text[text.find(marker):]
                    verdict = check_input(snippet)
                    if not verdict.allowed:
                        return JSONResponse(
                            status_code=400,
                            content={
                                "error": "guardrail_blocked",
                                "category": verdict.category,
                                "reason": verdict.reason,
                            },
                        )
            # Important: rebuild the request stream so downstream handlers can read it
            async def _receive():
                return {"type": "http.request", "body": body}
            request._receive = _receive  # type: ignore[attr-defined]
        return await call_next(request)
