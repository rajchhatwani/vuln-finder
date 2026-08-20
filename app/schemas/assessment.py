from datetime import datetime, timezone
from uuid import UUID, uuid4
from pydantic import BaseModel, Field
from app.schemas.common import CheckStatus
from app.schemas.finding import Finding

class AssessmentCreate(BaseModel):
    domain: str

class AssessmentResponse(BaseModel):
    id: UUID
    domain: str  
    status: CheckStatus
    risk_score: int | None = None
    confidence_score: int | None = None
    created_at: datetime
    completed_at: datetime | None = None

class AssessmentResult(AssessmentResponse):
    findings: list[Finding] = Field(default_factory=list)