import asyncio
from datetime import datetime, timezone
from uuid import UUID

from celery.exceptions import SoftTimeLimitExceeded
from sqlmodel import Session

from app.checks.dkim import DKIMCheck
from app.checks.dmarc import DMARCCheck
from app.checks.domain_registration import DomainRegistrationCheck
from app.checks.https_enforcement import HTTPSEnforcementCheck
from app.checks.registration_changes import RegistrationChangesCheck
from app.checks.security_headers import SecurityHeadersCheck
from app.checks.security_txt import SecurityTxtCheck
from app.checks.spf import SPFCheck
from app.checks.tech_fingerprint import TechFingerprintCheck
from app.checks.tls_certificate import TLSCertificateCheck
from app.checks.vuln_advisories import VulnAdvisoriesCheck
from app.database import sync_engine
from app.models.assessment import Assessment
from app.models.finding import Finding as FindingModel
from app.schemas.common import CheckStatus, ConfidenceLevel, Severity
from app.schemas.finding import Finding as FindingSchema
from app.scoring.confidence_score import calculate_confidence_score
from app.scoring.risk_score import calculate_risk_score
from app.workers.celery_app import celery_app
import logging

logger = logging.getLogger(__name__)
from app.services.reports import generate_structured_risk_report

ALL_CHECKS = [
    DomainRegistrationCheck,
    RegistrationChangesCheck,
    TLSCertificateCheck,
    HTTPSEnforcementCheck,
    SPFCheck,
    DKIMCheck,
    DMARCCheck,
    SecurityHeadersCheck,
    TechFingerprintCheck,
    SecurityTxtCheck,
    VulnAdvisoriesCheck,
]

_ASSESSMENT_AWARE_CHECKS = {TechFingerprintCheck, VulnAdvisoriesCheck}


def _unknown_finding(check_id: str, reason: str) -> FindingSchema:
    return FindingSchema(
        check_id=check_id,
        status=CheckStatus.UNKNOWN,
        severity=Severity.INFO,
        confidence=ConfidenceLevel.LOW,
        summary=reason,
    )


def _mark_assessment_failed(assessment_id: str) -> None:
    with Session(sync_engine) as session:
        assessment = session.get(Assessment, UUID(assessment_id))
        if assessment:
            assessment.status = CheckStatus.UNKNOWN
            assessment.completed_at = datetime.now(timezone.utc)
            session.commit()

async def _run_single_check(
    check_cls,
    domain: str,
    assessment_id: str | None = None,
) -> FindingSchema:
    try:
        check = check_cls()
        if assessment_id is not None and check_cls in _ASSESSMENT_AWARE_CHECKS:
            coro = check.run(domain, assessment_id=UUID(assessment_id))
        else:
            coro = check.run(domain)
        return await asyncio.wait_for(coro, timeout=15)
    except asyncio.TimeoutError:
        logger.warning("Check '%s' timed out for domain '%s'", check_cls.check_id, domain)
        return _unknown_finding(check_cls.check_id, "This check took too long to complete. Please try again later.")
    except Exception as e:
        logger.exception("Check '%s' failed for domain '%s': %s", check_cls.check_id, domain, e)
        return _unknown_finding(check_cls.check_id, "This check could not be completed. Our team has been notified.")


async def _run_assessment_async(assessment_id: str, domain: str) -> None:
    phase_1_checks = [c for c in ALL_CHECKS if c != VulnAdvisoriesCheck]
    findings: list[FindingSchema] = await asyncio.gather(
        *[
            _run_single_check(check_cls, domain, assessment_id=assessment_id)
            for check_cls in phase_1_checks
        ]
    )
    
    vuln_finding = await _run_single_check(VulnAdvisoriesCheck, domain, assessment_id=assessment_id)
    findings.append(vuln_finding)

    risk_score = calculate_risk_score(findings)
    confidence_score = calculate_confidence_score(findings)

    has_fail = any(f.status == CheckStatus.FAIL for f in findings)
    has_warning = any(f.status == CheckStatus.WARNING for f in findings)
    overall_status = (
        CheckStatus.FAIL if has_fail
        else CheckStatus.WARNING if has_warning
        else CheckStatus.PASS
    )

    with Session(sync_engine) as session:
        assessment = session.get(Assessment, UUID(assessment_id))
        if assessment is None:
            return 

        assessment.status = overall_status
        assessment.risk_score = risk_score
        assessment.confidence_score = confidence_score
        assessment.completed_at = datetime.utcnow()

        for finding in findings:
            db_finding = FindingModel(
                assessment_id=UUID(assessment_id),
                check_id=finding.check_id,
                status=finding.status,
                severity=finding.severity,
                confidence=finding.confidence,
                summary=finding.summary,
                recommendation=finding.recommendation,
                evidence=finding.evidence,
                collected_at=finding.collected_at,
            )
            session.add(db_finding)

        session.commit()


@celery_app.task(name="run_assessment", bind=True)
def run_assessment(self, assessment_id: str, domain: str) -> None:
    try:
        asyncio.run(_run_assessment_async(assessment_id, domain))
    except SoftTimeLimitExceeded:
        _mark_assessment_failed(assessment_id)

@celery_app.task(name="generate_langchain_report")
def task_generate_report(vendor_data: dict):
    report_data=generate_structured_risk_report(vendor_data)
    return report_data.model_dump()