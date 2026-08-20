from datetime import datetime, timezone
from uuid import UUID, uuid4
from typing import Any
from sqlmodel import SQLModel, Field, Column
from sqlalchemy import Column as SAColumn, DateTime as SADateTime
from sqlalchemy.dialects.postgresql import JSONB


class RdapSnapshot(SQLModel, table=True):
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    domain: str = Field(index=True)
    registrar: str | None = None
    registrar_org: str | None = None
    name_servers: list[str] = Field(default_factory=list, sa_column=Column(JSONB))
    registration_date: datetime | None = Field(
        default=None,
        sa_column=SAColumn(SADateTime(timezone=True), nullable=True),
    )
    expiration_date: datetime | None = Field(
        default=None,
        sa_column=SAColumn(SADateTime(timezone=True), nullable=True),
    )
    raw_response: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSONB))
    collected_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        sa_column=SAColumn(SADateTime(timezone=True), nullable=False),
    )