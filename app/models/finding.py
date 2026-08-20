from datetime import datetime, timezone
from sqlmodel import SQLModel, Field, Column
from sqlalchemy import Column as SAColumn
from sqlalchemy import DateTime as SADateTime
from uuid import UUID, uuid4
from typing import Any
from app.schemas.common import CheckStatus, Severity, ConfidenceLevel
from sqlalchemy.dialects.postgresql import JSONB

class Finding(SQLModel, table=True):
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    assessment_id : UUID = Field(foreign_key="assessment.id", index=True)
    check_id: str
    status: CheckStatus
    severity: Severity
    confidence: ConfidenceLevel
    summary:str
    recommendation: str | None = None
    evidence: dict[str,Any] = Field(default_factory=dict, sa_column=Column(JSONB))
    collected_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        sa_column=SAColumn(SADateTime(timezone=True), nullable=False),
    )