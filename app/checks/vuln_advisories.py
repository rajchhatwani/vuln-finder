import asyncio
from uuid import UUID

from sqlmodel import Session, select
from app.database import sync_engine
from app.models.technology_observation import TechnologyObservation
from app.schemas.common import CheckStatus, Severity, ConfidenceLevel
from app.schemas.finding import Finding
from app.checks.base import BaseCheck
from app.clients.nvd_client import NvdClient
from app.clients.kev_client import KevClient
from app.config import settings


class VulnAdvisoriesCheck(BaseCheck):

    check_id = "vuln_advisories"

    def _get_tech_observations(self, assessment_id: UUID) -> list[TechnologyObservation]:
        with Session(sync_engine) as session:
            statement = select(TechnologyObservation).where(TechnologyObservation.assessment_id == assessment_id)
            return session.exec(statement).all()

    async def run(self, domain: str, assessment_id: UUID | None = None) -> Finding:
        if not assessment_id:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.UNKNOWN,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                summary="No assessment_id provided, cannot check for vulnerabilities."
            )

        observations = await asyncio.to_thread(self._get_tech_observations, assessment_id)
        
        if not observations:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.UNKNOWN,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                summary="No technology observations found for this assessment."
            )

        nvd_client = NvdClient(api_key=settings.NVD_API_KEY)
        kev_client = KevClient()
        
        techs_with_versions = [obs for obs in observations if obs.version]
        
        if not techs_with_versions:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                summary="No technologies with versions found to check for vulnerabilities.",
                evidence={"technologies_checked": 0, "vulnerabilities_found": 0, "kev_count": 0, "cves": []}
            )

        cves_found = []
        kev_count = 0
        max_cvss = None
        has_kev = False

        for obs in techs_with_versions:
            keyword_version = f"{obs.technology_name} {obs.version}"
            keyword_tech = obs.technology_name
            
            cves_version = await nvd_client.search_cves(keyword_version, max_results=5)
            cves_tech = await nvd_client.search_cves(keyword_tech, max_results=5)
            
            all_cves_for_tech = {c["cve_id"]: c for c in (cves_version + cves_tech) if c.get("cve_id")}.values()

            for cve in all_cves_for_tech:
                cve_id = cve["cve_id"]
                cvss = cve.get("cvss_score")
                
                in_kev = await kev_client.is_in_kev(cve_id)
                if in_kev:
                    kev_count += 1
                    has_kev = True
                
                if cvss is not None:
                    if max_cvss is None or cvss > max_cvss:
                        max_cvss = cvss

                cves_found.append({
                    "cve_id": cve_id,
                    "tech": obs.technology_name,
                    "version": obs.version,
                    "cvss": cvss,
                    "severity": cve.get("severity"),
                    "in_kev": in_kev,
                    "description": cve.get("description")
                })
                
        evidence = {
            "vulnerabilities_found": len(cves_found),
            "kev_count": kev_count,
            "max_cvss": max_cvss,
            "technologies_checked": len(techs_with_versions),
            "cves": cves_found
        }

        if not cves_found:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.MEDIUM,
                summary="No known vulnerabilities found for the detected technologies.",
                evidence=evidence
            )
            
        if has_kev:
            status = CheckStatus.FAIL
            severity = Severity.CRITICAL
            summary = f"Found {len(cves_found)} vulnerabilities, including {kev_count} known exploited vulnerability (KEV)."
        elif max_cvss is not None and max_cvss >= 9.0:
            status = CheckStatus.FAIL
            severity = Severity.HIGH
            summary = f"Found {len(cves_found)} vulnerabilities, with a maximum CVSS score of {max_cvss} (Critical/High)."
        elif max_cvss is not None and max_cvss >= 7.0:
            status = CheckStatus.FAIL
            severity = Severity.MEDIUM
            summary = f"Found {len(cves_found)} vulnerabilities, with a maximum CVSS score of {max_cvss} (Medium)."
        else:
            status = CheckStatus.WARNING
            severity = Severity.LOW
            summary = f"Found {len(cves_found)} vulnerabilities, all with CVSS scores below 7.0 or unrated."
            
        return Finding(
            check_id=self.check_id,
            status=status,
            severity=severity,
            confidence=ConfidenceLevel.HIGH,
            summary=summary,
            evidence=evidence
        )
