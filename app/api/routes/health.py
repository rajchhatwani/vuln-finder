from fastapi import APIRouter
from sqlalchemy import text
from app.api.deps import DbSession

router = APIRouter()

@router.get("/health")
async def health_check():
    return {"status": "ok", "version": "0.1.0"}

@router.get("/health/ready")
async def health_ready(session: DbSession):
    await session.execute(text("SELECT 1"))
    return {"status": "ready"}
