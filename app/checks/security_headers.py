import logging
import httpx
from app.checks.base import BaseCheck
from app.schemas.common import CheckStatus, Severity, ConfidenceLevel
from app.schemas.finding import Finding

logger = logging.getLogger(__name__)

REQUIRED_HEADERS = [
    {
        "name": "Strict-Transport-Security", 
        "severity": Severity.HIGH, "reason": 
        "HSTS missing — browsers may allow HTTP downgrade attacks", 
        "recommendation": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"
    },
    {
        "name": "Content-Security-Policy", 
        "severity": Severity.HIGH, 
        "reason": "CSP missing — no protection against XSS and content injection", 
        "recommendation": "Add a Content-Security-Policy header appropriate for your app"
    },
    {
        "name": "X-Frame-Options", 
        "severity": Severity.MEDIUM, 
        "reason": "X-Frame-Options missing — site may be vulnerable to clickjacking", 
        "recommendation": "Add: X-Frame-Options: DENY"
    },
    {
        "name": "X-Content-Type-Options", 
        "severity": Severity.MEDIUM, 
        "reason": "X-Content-Type-Options missing — browsers may MIME-sniff responses", 
        "recommendation": "Add: X-Content-Type-Options: nosniff"
    },
    {
        "name": "Referrer-Policy", 
        "severity": Severity.LOW, 
        "reason": "Referrer-Policy missing — full URL may leak to third parties", 
        "recommendation": "Add: Referrer-Policy: strict-origin-when-cross-origin"
    },
    {
        "name": "Permissions-Policy", 
        "severity": Severity.LOW, 
        "reason": "Permissions-Policy missing — browser features are unrestricted", 
        "recommendation": "Add a Permissions-Policy header to restrict unused browser features"
    },
]

DANGEROUS_HEADERS = [
    {
        "name": "Server", 
        "reason": "Server header exposes web server software and version"
    },
    {
        "name": "X-Powered-By", 
        "reason": "X-Powered-By exposes backend technology stack"
    },
    {
        "name": "X-AspNet-Version", 
        "reason": "X-AspNet-Version exposes ASP.NET version"
    },
]

import curl_cffi.requests as c_requests

class SecurityHeadersCheck(BaseCheck):
    check_id = "security_headers"

    async def run(self, domain: str) -> Finding:
        try:
            async with c_requests.AsyncSession(impersonate="chrome120", timeout=10.0) as client:
                response = await client.get(f"https://{domain}", allow_redirects=True)
        except Exception as e:
            logger.exception("Security headers check failed for domain '%s'", domain)
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.UNKNOWN,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                summary="Unable to fetch security headers. The domain may be unreachable.")

        headers = response.headers
        missing, present, dangerous_found = [], [], []

        for h in REQUIRED_HEADERS:
            value = headers.get(h["name"])
            if value is None:
                missing.append({
                        "header": h["name"], 
                        "severity": h["severity"], 
                        "reason": h["reason"], 
                        "recommendation": h["recommendation"]
                    })
            else:
                present.append({
                        "header": h["name"], 
                        "value": value
                    })

        for h in DANGEROUS_HEADERS:
            value = headers.get(h["name"])
            if value is not None:
                dangerous_found.append(
                    {
                        "header": h["name"],
                        "value": value, 
                        "reason": h["reason"]})

        has_critical_missing = any(m["severity"] in (Severity.HIGH, Severity.CRITICAL) for m in missing)

        if not missing and not dangerous_found:
            return Finding(
                check_id=self.check_id, 
                status=CheckStatus.PASS, 
                severity=Severity.INFO, 
                confidence=ConfidenceLevel.HIGH, 
                summary=f"All {len(REQUIRED_HEADERS)} required security headers present, no dangerous headers found", evidence={"present": present, "missing": [], "dangerous": []})

        status = CheckStatus.FAIL if (has_critical_missing or dangerous_found) else CheckStatus.WARNING
        severity = Severity.HIGH if (has_critical_missing or dangerous_found) else Severity.MEDIUM

        missing_names = [m["header"] for m in missing]
        dangerous_names = [d["header"] for d in dangerous_found]
        summary_parts = []
        if missing:
            summary_parts.append(f"{len(missing)} required header(s) missing: {', '.join(missing_names)}")
        if dangerous_found:
            summary_parts.append(f"{len(dangerous_found)} dangerous header(s) present: {', '.join(dangerous_names)}")

        return Finding(
            check_id=self.check_id, 
            status=status, severity=severity, 
            confidence=ConfidenceLevel.HIGH, 
            summary=" — ".join(summary_parts), 
            recommendation="See evidence.missing for per-header recommendations", evidence={"present": present, "missing": missing, "dangerous": dangerous_found})