from fastapi import APIRouter, HTTPException
from app.schemas.report import ReportRequest, TaskStatusResponse
from app.services.reports import generate_structured_risk_report
from app.workers.tasks import task_generate_report
from celery.result import AsyncResult
router = APIRouter()

@router.post("/generate", response_model=TaskStatusResponse)
async def trigger_report_generation(request: ReportRequest):
    try:
        context_data={
            "vendor_id": request.vendor_id,
            "vendor_name": request.vendor_name,
            "data": request.collected_data
        }
        task = task_generate_report.delay(context_data)

        return TaskStatusResponse(
            task_id=task.id,
            status="processing"
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to generate report: {str(e)}")

@router.get("/status/{task_id}", response_model=TaskStatusResponse)
async def get_report_status(task_id:str):
    task_result = AsyncResult(task_id)

    response = TaskStatusResponse(
        task_id=task_id,
        status=task_result.status
    )

    if task_result.ready():
        if task_result.successful():
            response.result = task_result.result
        else:
            response.status = "failed"
            response.result = {
                "error":str(task_result.info)
            }
    return response