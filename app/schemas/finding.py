from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, Field

from app.schemas.common import CheckStatus, Severity, ConfidenceLevel

class Finding(BaseModel):
    check_id:str
    status:CheckStatus
    severity:Severity
    confidence:ConfidenceLevel

    summary:str
    recommendation:str | None = None

    evidence:dict[str,Any] = Field(default_factory=dict)
    collected_at:datetime=Field(default_factory=lambda: datetime.now(timezone.utc))
