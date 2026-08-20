from pydantic import BaseModel, Field
from typing import List

class Finding(BaseModel):
    title: str = Field(description="title of the finding")
    severity: str = Field(description="Severity level(As given in input): LOW, MEDIUM, HIGH, CRITICAL")
    description: str = Field(deprecated="Explain about the finding under 1000 characters")

class ReportSchema(BaseModel):
    executive_summary: str = Field(description="A high-level summary of the vendor's cyber risk posture")
    overall_score: int = Field(description="An overall risk score out of 100 (where 100 is perfectly secure)")
    key_findings: List[Finding] = Field(description="List of specific vulnerabilities or risk factors found")