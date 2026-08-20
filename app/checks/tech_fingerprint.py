import asyncio
import warnings
from datetime import datetime, timezone
from uuid import UUID

import httpx
from sqlmodel import Session
from Wappalyzer import Wappalyzer, WebPage

from app.checks.base import BaseCheck
from app.database import sync_engine
from app.models.technology_observation import TechnologyObservation
from app.schemas.common import CheckStatus, ConfidenceLevel, Severity
from app.schemas.finding import Finding

with warnings.catch_warnings():
    warnings.simplefilter("ignore", UserWarning)
    _WAPPALYZER: Wappalyzer = Wappalyzer.latest()

import curl_cffi.requests as c_requests

def _fetch_page(domain: str) -> tuple[str, str, dict[str, str]]:

    url = f"https://{domain}"
    with c_requests.Session(impersonate="chrome120", timeout=15.0) as client:
        response = client.get(url, allow_redirects=True)
    return str(response.url), response.text, dict(response.headers)


def _analyse_page(
    url: str, html: str, headers: dict[str, str]
) -> dict[str, dict]:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        webpage = WebPage(url=url, html=html, headers=headers)
        return _WAPPALYZER.analyze_with_versions_and_categories(webpage)


def _save_observations(
    assessment_id: UUID,
    detected: dict[str, dict],
    collected_at: datetime,
) -> None:
    with Session(sync_engine) as session:
        for tech_name, info in detected.items():
            categories: list[str] = info.get("categories", [])
            versions: list[str] = info.get("versions", [])
            raw_confidence = _WAPPALYZER.get_confidence(tech_name)
            confidence_int: int | None = (
                raw_confidence if isinstance(raw_confidence, int) else None
            )

            obs = TechnologyObservation(
                assessment_id=assessment_id,
                technology_name=tech_name,
                category=categories[0] if categories else None,
                version=versions[0] if versions else None,
                detection_confidence=confidence_int,
                collected_at=collected_at,
            )
            session.add(obs)
        session.commit()


class TechFingerprintCheck(BaseCheck):

    check_id = "tech_fingerprint"

    async def run(self, domain: str, assessment_id: UUID | None = None) -> Finding: 
        try:
            url, html, headers = await asyncio.to_thread(_fetch_page, domain)
        except Exception as e:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.UNKNOWN,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                summary=f"Could not fetch page for fingerprinting: {str(e)}",
            )

        try:
            detected = await asyncio.to_thread(_analyse_page, url, html, headers)
        except Exception as e:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.UNKNOWN,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                summary=f"Wappalyzer analysis failed: {e}",
            )

        collected_at = datetime.now(timezone.utc)
        if assessment_id is not None and detected:
            try:
                await asyncio.to_thread(
                    _save_observations, assessment_id, detected, collected_at
                )
            except Exception as e:
                import logging
                logging.getLogger(__name__).exception("DB write failure in tech fingerprint check: %s", e)

        if not detected:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.UNKNOWN,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                summary="No technologies detected — page may use heavy client-side rendering or block crawlers",
                evidence={"url": url, "technologies": []},
            )

        by_category: dict[str, list[str]] = {}
        for tech_name, info in detected.items():
            cats: list[str] = info.get("categories", [])
            label = cats[0] if cats else "Uncategorised"
            by_category.setdefault(label, []).append(tech_name)

        tech_names = sorted(detected.keys())
        summary = (
            f"{len(detected)} technolog{'y' if len(detected) == 1 else 'ies'} detected: "
            + ", ".join(tech_names[:8])
            + ("…" if len(tech_names) > 8 else "")
        )

        tech_evidence = []
        for tech_name, info in sorted(detected.items()):
            cats = info.get("categories", [])
            versions = info.get("versions", [])
            raw_conf = _WAPPALYZER.get_confidence(tech_name)
            tech_evidence.append({
                "name": tech_name,
                "categories": cats,
                "version": versions[0] if versions else None,
                "confidence": raw_conf if isinstance(raw_conf, int) else None,
            })

        return Finding(
            check_id=self.check_id,
            status=CheckStatus.PASS,
            severity=Severity.INFO,
            confidence=ConfidenceLevel.MEDIUM,
            summary=summary,
            evidence={
                "url": url,
                "technologies": tech_evidence,
                "by_category": by_category,
                "total_count": len(detected),
            },
        )
