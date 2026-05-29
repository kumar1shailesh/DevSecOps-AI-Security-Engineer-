from __future__ import annotations

from collections import Counter
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class ScanCategory(str, Enum):
    SAST = "sast"
    SCA = "sca"
    IAC = "iac"
    CONTAINER = "container"
    SECRETS = "secrets"
    AI_SECURITY = "ai_security"


# Industry framework mappings used to enrich findings for compliance reports.
class Compliance(BaseModel):
    cwe: list[str] = Field(default_factory=list)
    owasp: list[str] = Field(default_factory=list)
    owasp_llm: list[str] = Field(default_factory=list)
    cis: list[str] = Field(default_factory=list)
    mitre: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    category: ScanCategory
    description: str
    fix_guidance: str
    file_path: str
    line: int | None = None
    evidence: str = ""
    compliance: Compliance = Field(default_factory=Compliance)

    def rank(self) -> int:
        return _SEVERITY_RANK[self.severity]


class ScanRequest(BaseModel):
    path: str | None = None
    content: str | None = None
    filename: str | None = None
    scanners: list[Literal[
        "sast", "sca", "iac", "container", "secrets", "ai_security", "all"
    ]] = Field(default_factory=lambda: ["all"])


class ScanSummary(BaseModel):
    total: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_category: dict[str, int] = Field(default_factory=dict)
    files_scanned: int = 0
    duration_seconds: float = 0.0


class ScanResult(BaseModel):
    summary: ScanSummary
    findings: list[Finding]
    policy_violations: list[str] = Field(default_factory=list)

    @classmethod
    def from_findings(cls, findings: list[Finding], files: int, duration: float) -> "ScanResult":
        return cls(
            summary=ScanSummary(
                total=len(findings),
                by_severity=dict(Counter(f.severity.value for f in findings)),
                by_category=dict(Counter(f.category.value for f in findings)),
                files_scanned=files,
                duration_seconds=round(duration, 3),
            ),
            findings=findings,
        )

    def exit_code(self) -> int:
        if not self.findings:
            return 0
        top = max(f.rank() for f in self.findings)
        return 2 if top >= _SEVERITY_RANK[Severity.HIGH] else 1
