from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import Column
from sqlalchemy import DateTime as SADateTime
from sqlmodel import Field, SQLModel

from app.schemas.common import CheckStatus


class Assessment(SQLModel, table=True):
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    domain: str = Field(index=True)
    status: CheckStatus = Field(default=CheckStatus.UNKNOWN)
    risk_score: int | None = None
    confidence_score: int | None = None
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        sa_column=Column(SADateTime(timezone=True), nullable=False),
    )
    completed_at: datetime | None = Field(
        default=None,
        sa_column=Column(SADateTime(timezone=True), nullable=True),
    )