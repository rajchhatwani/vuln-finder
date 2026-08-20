import re
from uuid import UUID
from fastapi import APIRouter, HTTPException, status
from sqlmodel import select
from app.api.deps import DbSession
from app.schemas.assessment import AssessmentCreate, AssessmentResponse, AssessmentResult
from app.schemas.common import CheckStatus
from app.models.assessment import Assessment
from app.models.finding import Finding
from app.workers.tasks import run_assessment

router = APIRouter()

DOMAIN_REGEX = re.compile(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$')

@router.post("", status_code=status.HTTP_202_ACCEPTED, response_model=AssessmentResponse)
async def create_assessment(assessment_in: AssessmentCreate, session: DbSession):
    domain = assessment_in.domain
    domain = re.sub(r'^(https?://)?(www\.)?', '', domain)
    domain = domain.split('/')[0]
    
    if not DOMAIN_REGEX.match(domain):
        raise HTTPException(status_code=400, detail="Invalid domain format")
        
    assessment = Assessment(domain=domain, status=CheckStatus.UNKNOWN)
    session.add(assessment)
    await session.commit()
    await session.refresh(assessment)
    
    run_assessment.delay(str(assessment.id), domain)
    
    return assessment

@router.get("/{assessment_id}", response_model=AssessmentResult)
async def get_assessment(assessment_id: UUID, session: DbSession):
    assessment = await session.get(Assessment, assessment_id)
    if not assessment:
        raise HTTPException(status_code=404, detail="Assessment not found")
        
    result = await session.execute(select(Finding).where(Finding.assessment_id == assessment_id))
    findings = result.scalars().all()
    
    response_data = assessment.model_dump()
    response_data["findings"] = [f.model_dump() for f in findings]
    
    return AssessmentResult(**response_data)
