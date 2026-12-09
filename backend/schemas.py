from pydantic import BaseModel, Field
from typing import Any

class AnalyzeRequest(BaseModel):
    language: str = Field(min_length=1, max_length=20)
    code: str = Field(min_length=1, max_length=200_000)
    include_ai: bool = False

class Finding(BaseModel):
    id: str
    type: str
    severity: str = "Medium"
    line: int = 1
    description: str = ""
    suggestion: str = ""
    owasp: str = ""
    source: str = "built-in"
    code: str = ""
    related_locations: list[dict[str, Any]] = []

class AnalyzeResponse(BaseModel):
    language: str
    summary: str
    findings: list[dict[str, Any]]
    ai_available: bool = False
