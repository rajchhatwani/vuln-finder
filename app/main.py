from contextlib import asynccontextmanager
from fastapi import FastAPI
import whoisit
from app.database import init_db
from app.api.routes import assessments, health, vendors, reports
from fastapi.middleware.cors import CORSMiddleware
from app.core.logging import setup_logging

@asynccontextmanager
async def lifespan(app: FastAPI):
    setup_logging()
    await init_db()
    whoisit.bootstrap()
    yield

app = FastAPI(
    title="Vendor Cyber Risk Assessment API",
    description="Passive external cyber posture assessment",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health.router, tags=["Health"])
app.include_router(assessments.router, prefix="/assessments", tags=["Assessments"])
app.include_router(vendors.router, prefix="/vendors", tags=["Vendors"])
app.include_router(reports.router, prefix="/reports", tags=["Reports"])