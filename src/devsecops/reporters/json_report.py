from __future__ import annotations

import json

from devsecops.models import ScanResult


def to_json(result: ScanResult, *, indent: int = 2) -> str:
    return json.dumps(result.model_dump(mode="json"), indent=indent)
