from pydantic import BaseModel
from typing import Any, Dict, Optional
from app.models.llm_output_schema import ReportSchema

class ReportRequest(BaseModel):
    vendor_id: str
    vendor_name: str
    collected_data: Dict[str, Any]

class TaskStatusResponse(BaseModel):
    task_id:str
    status:str
    result: Optional[Dict[str,Any]] = None