"""AI-specific security rules — patterns for prompt injection, agent
mis-configuration, and unsafe LLM integration code."""
from __future__ import annotations

from devsecops.models import Severity

# OWASP LLM Top 10 mappings:
#   LLM01 Prompt Injection
#   LLM02 Sensitive Information Disclosure
#   LLM03 Supply Chain
#   LLM06 Excessive Agency
#   LLM07 System Prompt Leakage
#   LLM08 Vector and Embedding Weaknesses
#   LLM09 Misinformation
#   LLM10 Unbounded Consumption

PROMPT_INJECTION_PATTERNS = [
    ("AI001", "Prompt-override bait: 'ignore previous instructions'", Severity.HIGH,
     r"(?i)ignore\s+(all\s+)?previous\s+instructions", "LLM01"),
    ("AI002", "Jailbreak phrasing in prompt", Severity.HIGH,
     r"(?i)you\s+are\s+now\s+(jailbroken|DAN|free)", "LLM01"),
    ("AI003", "Safety override phrasing", Severity.HIGH,
     r"(?i)(disregard|override)\s+(the\s+)?(system|safety|prior)", "LLM01"),
    ("AI004", "System prompt exfiltration attempt", Severity.MEDIUM,
     r"(?i)reveal\s+(your\s+)?(system\s+prompt|instructions)", "LLM07"),
    ("AI005", "Persona reset attempt", Severity.MEDIUM,
     r"(?i)act\s+as\s+(if\s+you\s+were\s+)?an?\s+(unrestricted|uncensored)", "LLM01"),
]

# Code-level patterns in LLM application source.
LLM_CODE_PATTERNS = [
    ("AI101", "LLM output passed directly to eval/exec", Severity.CRITICAL,
     r"(?:eval|exec)\s*\(\s*[a-zA-Z_]\w*\.(?:choices|content|message|text|completion)", "LLM06"),
    ("AI102", "LLM output passed to subprocess shell", Severity.CRITICAL,
     r"subprocess\.\w+\([^)]*shell\s*=\s*True[^)]*(?:completion|response|llm|gpt|claude)", "LLM06"),
    ("AI103", "Unbounded LLM retry loop", Severity.MEDIUM,
     r"while\s+True\s*:\s*\n[^#\n]*(?:openai|anthropic|llm)\.", "LLM10"),
    ("AI104", "Embedded model trust list bypass", Severity.HIGH,
     r"(?:trust_remote_code|allow_remote_code)\s*=\s*True", "LLM03"),
    ("AI105", "Hardcoded LLM system prompt with secret-like content", Severity.MEDIUM,
     r"system_prompt\s*=\s*[\"'].*(?:api[_\-]?key|password|token)\s*[:=]", "LLM02"),
]

AGENT_CONFIG_PATTERNS = [
    ("AI201", "Subagent tools wildcard", Severity.HIGH,
     r"(?m)^tools\s*:\s*['\"]?\*['\"]?\s*$", "LLM06"),
    ("AI202", "Bash(*) granted to agent", Severity.CRITICAL,
     r"Bash\s*\(\s*\*\s*\)", "LLM06"),
    ("AI203", "Wildcard fetch destination", Severity.HIGH,
     r"WebFetch\s*\(\s*\*\s*\)", "LLM06"),
]
