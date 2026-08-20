from urllib.parse import urlparse
import logging
import httpx
from app.checks.base import BaseCheck
from app.schemas.common import CheckStatus, ConfidenceLevel, Severity
from app.schemas.finding import Finding

import curl_cffi.requests as c_requests

logger = logging.getLogger(__name__)

class HTTPSEnforcementCheck(BaseCheck):
    check_id = "https_enforcement"

    async def run(self, domain: str) -> Finding:
        http_url = f"http://{domain}"

        try:
            async with c_requests.AsyncSession(
                impersonate="chrome120",
                timeout=15.0,
            ) as client:
                response = await client.get(http_url, allow_redirects=True)
        except Exception as e:
            logger.exception("HTTPS enforcement check failed for domain '%s'", domain)
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.UNKNOWN,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                summary="Unable to reach the domain to check HTTPS enforcement. It may be offline or blocking our requests.",
            )
        final_url = str(response.url)
        final_scheme = urlparse(final_url).scheme

        redirect_chain = [
            {
                "url": str(r.url),
                "status_code": r.status_code,
            }
            for r in response.history
        ]

        redirected_to_https = final_scheme == "https"
        has_redirects = len(response.history) > 0

        if not has_redirects and final_scheme == "http":
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                confidence=ConfidenceLevel.HIGH,
                summary="HTTP served content directly — no redirect to HTTPS",
                recommendation="Configure server to redirect all HTTP traffic to HTTPS",
                evidence={
                    "initial_url": http_url,
                    "final_url": final_url,
                    "redirect_chain": redirect_chain,
                },
            )

        if not redirected_to_https:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                confidence=ConfidenceLevel.HIGH,
                summary=f"HTTP redirects did not end on HTTPS — final URL: {final_url}",
                recommendation="Ensure all redirect chains terminate on HTTPS",
                evidence={
                    "initial_url": http_url,
                    "final_url": final_url,
                    "redirect_chain": redirect_chain,
                },
            )

        return Finding(
            check_id=self.check_id,
            status=CheckStatus.PASS,
            severity=Severity.INFO,
            confidence=ConfidenceLevel.HIGH,
            summary=f"HTTP correctly redirects to HTTPS (via {len(response.history)} redirect(s))",
            evidence={
                "initial_url": http_url,
                "final_url": final_url,
                "redirect_chain": redirect_chain,
            },
        )
