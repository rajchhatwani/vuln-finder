import asyncio
import logging
from checkdmarc.spf import (
    check_spf,
    SPFRecordNotFound,
    SPFSyntaxError,
    SPFTooManyDNSLookups,
    SPFIncludeLoop,
    SPFRedirectLoop,
    MultipleSPFRTXTRecords,
)

from app.checks.base import BaseCheck
from app.schemas.common import CheckStatus, ConfidenceLevel, Severity
from app.schemas.finding import Finding

logger = logging.getLogger(__name__)


def _do_check_spf(domain: str) -> dict:
    return check_spf(domain, timeout=10)


class SPFCheck(BaseCheck):
    check_id = "spf"

    async def run(self, domain: str) -> Finding:
        try:
            result = await asyncio.to_thread(_do_check_spf, domain)
        except SPFRecordNotFound:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                confidence=ConfidenceLevel.HIGH,
                summary="No SPF record found — domain is unprotected against email spoofing",
                recommendation="Add an SPF TXT record to your DNS, e.g. 'v=spf1 include:_spf.google.com -all'",
            )
        except MultipleSPFRTXTRecords:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                confidence=ConfidenceLevel.HIGH,
                summary="Multiple SPF records found — only one is permitted per domain (RFC 7208)",
                recommendation="Remove duplicate SPF records, keep only one",
            )
        except SPFSyntaxError as e:
            logger.warning("SPF syntax error for domain '%s': %s", domain, e)
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=ConfidenceLevel.HIGH,
                summary="SPF record contains a syntax error and could not be parsed.",
                recommendation="Review the SPF record format and fix any syntax issues.",
            )
        except SPFTooManyDNSLookups:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=ConfidenceLevel.HIGH,
                summary="SPF record exceeds 10 DNS lookups — receivers may treat this as a PermError",
                recommendation="Flatten your SPF record to reduce DNS lookups below 10",
            )
        except (SPFIncludeLoop, SPFRedirectLoop) as e:
            logger.warning("SPF loop detected for domain '%s': %s", domain, e)
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=ConfidenceLevel.HIGH,
                summary="SPF record contains a circular reference (include or redirect loop).",
                recommendation="Fix circular references in SPF include/redirect mechanisms.",
            )
        except Exception as e:
            logger.exception("SPF check failed unexpectedly for domain '%s'", domain)
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.UNKNOWN,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                summary="SPF check could not be completed. Please try again later.",
            )

        if not result.get("valid"):
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                confidence=ConfidenceLevel.MEDIUM,
                summary=f"SPF check failed: {result.get('error', 'unknown error')}",
                evidence={"record": result.get("record")},
            )

        record = result.get("record", "")
        warnings = result.get("warnings", [])
        dns_lookups = result.get("dns_lookups", 0)

        parsed = result.get("parsed", {})
        all_mechanism = next((m for m in record.split() if m.endswith('all')), None)

        if all_mechanism == "+all":
            status, severity, summary = (
                CheckStatus.FAIL,
                Severity.CRITICAL,
                "SPF record uses '+all' — allows any server to send as this domain",
            )
            recommendation = "Replace '+all' with '-all' or '~all'"
        elif all_mechanism == "?all":
            status, severity, summary = (
                CheckStatus.FAIL,
                Severity.HIGH,
                "SPF record uses '?all' (neutral) — provides no spoofing protection",
            )
            recommendation = "Replace '?all' with '-all' for strict enforcement"
        elif all_mechanism == "~all":
            status, severity, summary = (
                CheckStatus.WARNING,
                Severity.MEDIUM,
                "SPF record uses '~all' (softfail) — non-compliant senders are flagged but not rejected",
            )
            recommendation = "Consider upgrading to '-all' for strict rejection"
        elif all_mechanism == "-all":
            status, severity, summary = (
                CheckStatus.PASS,
                Severity.INFO,
                "SPF record uses '-all' — strict enforcement, unauthorized senders are rejected",
            )
            recommendation = None
        else:
            status, severity, summary = (
                CheckStatus.FAIL,
                Severity.HIGH,
                "SPF record has no 'all' mechanism — policy is incomplete",
            )
            recommendation = "Add '-all' at the end of your SPF record"

        return Finding(
            check_id=self.check_id,
            status=status,
            severity=severity,
            confidence=ConfidenceLevel.HIGH,
            summary=summary,
            recommendation=recommendation,
            evidence={
                "record": record,
                "all_mechanism": all_mechanism,
                "dns_lookups": dns_lookups,
                "warnings": warnings,
            },
        )
