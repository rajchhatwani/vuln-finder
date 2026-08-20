from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import Column as SAColumn, DateTime as SADateTime
from sqlmodel import Field, SQLModel


class TechnologyObservation(SQLModel, table=True):
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    assessment_id: UUID = Field(foreign_key="assessment.id", index=True)
    technology_name: str
    category: str | None = None
    version: str | None = None
    detection_confidence: int | None = None
    collected_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        sa_column=SAColumn(SADateTime(timezone=True), nullable=False),
    )