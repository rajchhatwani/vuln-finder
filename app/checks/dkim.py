import asyncio
import logging
import dns.resolver
import dns.exception
from app.checks.base import BaseCheck
from app.schemas.common import CheckStatus, Severity, ConfidenceLevel
from app.schemas.finding import Finding

logger = logging.getLogger(__name__)

COMMON_SELECTORS = ["google", "google2016", "selector1", "selector2", "default", "mail", "dkim", "k1", "k2", "sm", "sendgrid", "pm", "zoho", "s1", "s2", "mxvault"]

def _probe_selector(selector: str, domain: str) -> str | None:
    qname = f"{selector}._domainkey.{domain}"
    try:
        answers = dns.resolver.resolve(qname, "TXT", lifetime=5.0)
        for rdata in answers:
            record = b"".join(rdata.strings).decode("utf-8", errors="ignore")
            if "v=DKIM1" in record or "p=" in record:
                return record
        return None
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None

def _probe_all_selectors(domain: str) -> tuple[str | None, str | None]:
    for selector in COMMON_SELECTORS:
        record = _probe_selector(selector, domain)
        if record:
            return selector, record
    return None, None

def _parse_key_length(record: str) -> int | None:
    for part in record.split(";"):
        part = part.strip()
        if part.startswith("p="):
            key_b64 = part[2:].strip()
            if not key_b64:
                return None
            bits = len(key_b64) * 6
            if bits < 1000:
                return 512
            elif bits < 1500:
                return 1024
            else:
                return 2048
    return None

class DKIMCheck(BaseCheck):
    check_id = "dkim"

    async def run(self, domain: str) -> Finding:
        try:
            selector, record = await asyncio.to_thread(_probe_all_selectors, domain)
        except dns.exception.Timeout:
            return Finding(
                check_id=self.check_id, 
                status=CheckStatus.UNKNOWN, 
                severity=Severity.INFO, 
                confidence=ConfidenceLevel.LOW, 
                summary="DNS timeout while probing DKIM selectors")
        except dns.resolver.NoNameservers:
            return Finding(
                check_id=self.check_id, 
                status=CheckStatus.UNKNOWN, 
                severity=Severity.INFO, 
                confidence=ConfidenceLevel.LOW, 
                summary="No nameservers available to resolve DKIM selectors")
        except Exception as e:
            logger.exception("DKIM probe failed for domain '%s'", domain)
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.UNKNOWN,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                summary="DKIM check could not be completed. Please try again later.")

        if selector is None:
            return Finding(
                check_id=self.check_id, 
                status=CheckStatus.UNKNOWN, 
                severity=Severity.MEDIUM, 
                confidence=ConfidenceLevel.LOW, 
                summary=f"No DKIM record found across {len(COMMON_SELECTORS)} common selectors — selector may be non-standard", recommendation="Confirm DKIM is configured and share the selector name for verification", evidence={"selectors_probed": COMMON_SELECTORS})

        key_length = _parse_key_length(record)
        is_revoked = "p=;" in record or record.strip().endswith("p=")

        if is_revoked:
            return Finding(
                check_id=self.check_id, 
                status=CheckStatus.FAIL, 
                severity=Severity.HIGH, 
                confidence=ConfidenceLevel.HIGH, 
                summary=f"DKIM key is revoked (p= is empty) on selector '{selector}'", recommendation="Publish a valid DKIM public key or remove the revoked record", evidence={"selector": selector, "record": record})

        if key_length is not None and key_length < 1024:
            status, severity, summary, recommendation = CheckStatus.FAIL, Severity.HIGH, f"DKIM key on selector '{selector}' is {key_length}-bit — below minimum recommended 1024-bit", "Rotate to a 2048-bit DKIM key"
        elif key_length is not None and key_length < 2048:
            status, severity, summary, recommendation = CheckStatus.WARNING, Severity.MEDIUM, f"DKIM key on selector '{selector}' is {key_length}-bit — functional but 2048-bit is recommended", "Consider rotating to a 2048-bit DKIM key"
        else:
            status, severity, summary, recommendation = CheckStatus.PASS, Severity.INFO, f"DKIM record found on selector '{selector}'" + (f" with {key_length}-bit key" if key_length else ""), None

        return Finding(
            check_id=self.check_id, 
            status=status, severity=severity, 
            confidence=ConfidenceLevel.MEDIUM, 
            summary=summary, 
            recommendation=recommendation, 
            evidence={"selector": selector, "record": record, "key_length_bits": key_length, "selectors_probed": COMMON_SELECTORS})