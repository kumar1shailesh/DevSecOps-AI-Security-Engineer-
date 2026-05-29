from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    devsec_api_key: str | None = None
    devsec_policy_path: str = str(REPO_ROOT / "policies" / "default.yaml")

    host: str = "127.0.0.1"
    port: int = 8090

    max_file_size_bytes: int = 2_000_000
    disable_auth: bool = False

    slack_webhook_url: str | None = None
    github_token: str | None = None


settings = Settings()


@lru_cache(maxsize=1)
def load_policy() -> dict[str, Any]:
    path = Path(settings.devsec_policy_path)
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    return data if isinstance(data, dict) else {}


def is_rule_disabled(rule_id: str) -> bool:
    return rule_id in (load_policy().get("disabled") or [])


def severity_override(rule_id: str) -> str | None:
    return (load_policy().get("severity_overrides") or {}).get(rule_id)


def scanner_config(name: str) -> dict[str, Any]:
    return (load_policy().get("scanner_config") or {}).get(name) or {}


def custom_secret_patterns() -> list[dict[str, Any]]:
    return load_policy().get("custom_secret_patterns") or []


def policy_rules() -> list[dict[str, Any]]:
    return load_policy().get("policy_rules") or []


def gates() -> dict[str, dict[str, int]]:
    return load_policy().get("gates") or {}
