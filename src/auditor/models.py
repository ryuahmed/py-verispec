from typing import Literal
from pydantic import BaseModel, Field


class Finding(BaseModel):
    rule_id: str
    stage: Literal["ast", "sandbox", "llm"]
    severity: Literal["CRITICAL", "MAJOR", "MINOR"]
    line_start: int
    line_end: int
    message: str
    suggested_fix: str | None = None
    confidence: float = 1.0


class AuditContext(BaseModel):
    file_path: str
    source_code: str
    prior_findings: list[Finding] = Field(default_factory=list)
    blocked_functions: set[str] = Field(default_factory=set)
    
class AuditReport(BaseModel):
    file_path: str
    findings: list[Finding] = Field(default_factory=list)