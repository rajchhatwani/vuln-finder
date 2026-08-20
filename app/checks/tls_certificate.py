from datetime import datetime, timezone
import asyncio
import logging
import socket
import ssl
from app.checks.base import BaseCheck
from app.schemas.common import CheckStatus, Severity, ConfidenceLevel
from app.schemas.finding import Finding

logger = logging.getLogger(__name__)


def fetch_certs(domain: str):
    context = ssl.create_default_context()
    with socket.create_connection((domain, 443), timeout=10) as sock:
        with context.wrap_socket(sock, server_hostname=domain) as ssock:
            return ssock.getpeercert()


def _parse_subject_field(field_tuples: tuple, key: str) -> str | None:
    for rdn in field_tuples:
        for name, value in rdn:
            if name == key:
                return value
    return None


class TLSCertificateCheck(BaseCheck):
    check_id = "tls_certificate"

    async def run(self, domain: str) -> Finding:
        try:
            cert = await asyncio.to_thread(fetch_certs, domain)
        except ssl.SSLCertVerificationError as e:
            logger.warning("TLS cert verification failed for domain '%s': %s", domain, e)
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.FAIL,
                severity=Severity.CRITICAL,
                confidence=ConfidenceLevel.HIGH,
                summary="TLS certificate could not be verified. It may be self-signed, expired, or issued for a different domain.",
                recommendation="Install a valid, trusted TLS certificate from a recognised CA.",
            )
        except ssl.SSLError as e:
            logger.warning("TLS/SSL error for domain '%s': %s", domain, e)
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.FAIL,
                severity=Severity.CRITICAL,
                confidence=ConfidenceLevel.HIGH,
                summary="A TLS/SSL error occurred. The domain may not support HTTPS correctly.",
            )
        except (socket.timeout, TimeoutError):
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.UNKNOWN,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                summary="Connection to port 443 timed out",
            )
        except ConnectionRefusedError:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                confidence=ConfidenceLevel.HIGH,
                summary="Port 443 is not open — HTTPS may not be available",
            )
        except Exception as e:
            logger.exception("TLS check failed unexpectedly for domain '%s'", domain)
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.UNKNOWN,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                summary="TLS certificate check could not be completed. Please try again later.",
            )
        now = datetime.now(timezone.utc)
        not_after_str = cert.get("notAfter")
        not_before_str = cert.get("notBefore")

        expiry_date = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc
        ) if not_after_str else None

        issue_date = datetime.strptime(not_before_str, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc
        ) if not_before_str else None

        days_until_expiry = (expiry_date - now).days if expiry_date else None

        subject = cert.get("subject", ())
        issuer = cert.get("issuer", ())
        common_name = _parse_subject_field(subject, "commonName")
        issuer_org = _parse_subject_field(issuer, "organizationName")

        san_tuples = cert.get("subjectAltName", ())
        sans = [value for _, value in san_tuples]

        hostname_match = True

        if days_until_expiry is not None and days_until_expiry < 0:
            status, severity, summary = (
                CheckStatus.FAIL,
                Severity.CRITICAL,
                "TLS certificate has expired",
            )
        elif days_until_expiry is not None and days_until_expiry < 14:
            status, severity, summary = (
                CheckStatus.FAIL,
                Severity.HIGH,
                f"TLS certificate expires in {days_until_expiry} days",
            )
        elif days_until_expiry is not None and days_until_expiry < 30:
            status, severity, summary = (
                CheckStatus.WARNING,
                Severity.MEDIUM,
                f"TLS certificate expires in {days_until_expiry} days — renew soon",
            )
        else:
            expiry_str = f"expires in {days_until_expiry} days" if days_until_expiry else "expiry unknown"
            status, severity, summary = (
                CheckStatus.PASS,
                Severity.INFO,
                f"TLS certificate is valid, {expiry_str}",
            )

        return Finding(
            check_id=self.check_id,
            status=status,
            severity=severity,
            confidence=ConfidenceLevel.HIGH,
            summary=summary,
            evidence={
                "common_name": common_name,
                "issuer_org": issuer_org,
                "sans": sans,
                "not_before": issue_date.isoformat() if issue_date else None,
                "not_after": expiry_date.isoformat() if expiry_date else None,
                "days_until_expiry": days_until_expiry,
                "hostname_match": hostname_match,
            },
        )