"""Centralised secret detection patterns. The secrets scanner consumes this
list along with any `custom_secret_patterns` from the policy bundle."""
from __future__ import annotations

from devsecops.models import Severity

# (rule_id, title, severity, regex)
SECRET_PATTERNS = [
    ("SEC001", "OpenAI API key", Severity.CRITICAL, r"sk-[A-Za-z0-9]{20,}"),
    ("SEC002", "Anthropic API key", Severity.CRITICAL, r"sk-ant-[A-Za-z0-9_\-]{20,}"),
    ("SEC003", "AWS access key id", Severity.CRITICAL, r"AKIA[0-9A-Z]{16}"),
    ("SEC004", "Azure storage key", Severity.HIGH, r"[A-Za-z0-9+/]{86}=="),
    ("SEC005", "GCP service account JSON marker", Severity.HIGH, r'"type":\s*"service_account"'),
    ("SEC006", "GitHub fine-grained PAT", Severity.CRITICAL, r"github_pat_[A-Za-z0-9_]{22,}"),
    ("SEC007", "GitHub classic PAT", Severity.CRITICAL, r"ghp_[A-Za-z0-9]{30,}"),
    ("SEC008", "Slack bot token", Severity.HIGH, r"xox[abp]-[A-Za-z0-9\-]{20,}"),
    ("SEC009", "Google API key", Severity.HIGH, r"AIza[0-9A-Za-z_\-]{35}"),
    ("SEC010", "JWT", Severity.MEDIUM, r"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"),
    ("SEC011", "Private key block", Severity.CRITICAL,
     r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP |)PRIVATE KEY-----"),
    ("SEC012", "Stripe secret key", Severity.CRITICAL, r"sk_live_[A-Za-z0-9]{24,}"),
    ("SEC013", "Twilio token", Severity.HIGH, r"SK[a-f0-9]{32}"),
    ("SEC014", "LangSmith API key", Severity.HIGH, r"lsv2_pt_[A-Za-z0-9]{20,}"),
]
