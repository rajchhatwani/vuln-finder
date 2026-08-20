import asyncio
import logging

from checkdmarc.dmarc import (
    check_dmarc,
    DMARCRecordNotFound,
    DMARCSyntaxError,
    InvalidDMARCTag,
    InvalidDMARCTagValue,
    MultipleDMARCRecords,
)

from app.checks.base import BaseCheck
from app.schemas.common import CheckStatus, Severity, ConfidenceLevel
from app.schemas.finding import Finding

logger = logging.getLogger(__name__)


def _do_check_dmarc(domain: str) -> dict:
    return check_dmarc(domain, timeout=10.0)


class DMARCCheck(BaseCheck):
    check_id = "dmarc"

    async def run(self, domain: str) -> Finding:
        try:
            result = await asyncio.to_thread(_do_check_dmarc, domain)
        except DMARCRecordNotFound:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                confidence=ConfidenceLevel.HIGH,
                summary="No DMARC record found — domain has no email authentication policy",
                recommendation="Add a DMARC TXT record at _dmarc.yourdomain.com, e.g. 'v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com'",
            )
        except MultipleDMARCRecords:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                confidence=ConfidenceLevel.HIGH,
                summary="Multiple DMARC records found — only one is permitted per domain",
                recommendation="Remove duplicate DMARC records",
            )
        except DMARCSyntaxError as e:
            logger.warning("DMARC syntax error for domain '%s': %s", domain, e)
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=ConfidenceLevel.HIGH,
                summary="DMARC record contains a syntax error and could not be parsed.",
                recommendation="Review the DMARC record format and fix any syntax issues.",
            )
        except (InvalidDMARCTag, InvalidDMARCTagValue) as e:
            logger.warning("DMARC invalid tag for domain '%s': %s", domain, e)
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=ConfidenceLevel.HIGH,
                summary="DMARC record contains an unrecognised or invalid tag.",
                recommendation="Check DMARC tag names and values against RFC 7489.",
            )
        except Exception as e:
            logger.exception("DMARC check failed unexpectedly for domain '%s'", domain)
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.UNKNOWN,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                summary="DMARC check could not be completed. Please try again later.",
            )

        if not result.get("valid"):
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                confidence=ConfidenceLevel.MEDIUM,
                summary=f"DMARC check failed: {result.get('error', 'unknown error')}",
                evidence={"record": result.get("record")},
            )

        record = result.get("record", "")
        warnings = result.get("warnings", [])
        tags = result.get("tags", {})

        policy = tags.get("p", {}).get("value")
        subdomain_policy = tags.get("sp", {}).get("value")
        adkim = tags.get("adkim", {}).get("value") 
        aspf = tags.get("aspf", {}).get("value") 
        rua = tags.get("rua", {}).get("value", [])

        if policy == "none":
            status, severity, summary = (
                CheckStatus.FAIL,
                Severity.HIGH,
                "DMARC policy is 'none' — monitoring only, no enforcement against spoofing",
            )
            recommendation = "Upgrade DMARC policy to 'quarantine' or 'reject'"
        elif policy == "quarantine":
            status, severity, summary = (
                CheckStatus.WARNING,
                Severity.MEDIUM,
                "DMARC policy is 'quarantine' — suspicious emails sent to spam, not rejected",
            )
            recommendation = "Consider upgrading to 'reject' for full enforcement"
        elif policy == "reject":
            status, severity, summary = (
                CheckStatus.PASS,
                Severity.INFO,
                "DMARC policy is 'reject' — unauthorized emails are fully rejected",
            )
            recommendation = None
        else:
            status, severity, summary = (
                CheckStatus.UNKNOWN,
                Severity.INFO,
                f"Unrecognised DMARC policy value: '{policy}'",
            )
            recommendation = None

        if not rua and status == CheckStatus.PASS:
            status = CheckStatus.WARNING
            severity = Severity.LOW
            summary += " — but no 'rua' reporting address set (you won't receive DMARC reports)"

        return Finding(
            check_id=self.check_id,
            status=status,
            severity=severity,
            confidence=ConfidenceLevel.HIGH,
            summary=summary,
            recommendation=recommendation,
            evidence={
                "record": record,
                "policy": policy,
                "subdomain_policy": subdomain_policy,
                "adkim": adkim,
                "aspf": aspf,
                "rua": rua,
                "warnings": warnings,
            },
        )