from datetime import datetime, timezone
import logging
import whoisit
from app.checks.base import BaseCheck
from app.schemas.common import CheckStatus, ConfidenceLevel, Severity
from app.schemas.finding import Finding

logger = logging.getLogger(__name__)


class DomainRegistrationCheck(BaseCheck):
    check_id = "domain_registration"

    async def run(self, domain: str) -> Finding:
        try:
            result = await whoisit.domain_async(domain)
        except whoisit.errors.QueryError:
            return await self._whois_fallback(domain)
        except whoisit.errors.UnsupportedError:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.UNKNOWN,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                summary="TLD is not supported by RDAP — cannot verify registration",
            )
        except Exception as e:
            logger.exception("RDAP lookup failed for domain '%s'", domain)
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.UNKNOWN,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                summary="Domain registration data could not be retrieved. Please try again later."
            )

        now = datetime.now(timezone.utc)
        registration_date = result.get("registration_date")
        expiration_date = result.get("expiration_date")
        name_servers = result.get("nameservers", [])
        registrar_entities = result.get("entities", {}).get("registrar", [])
        registrar = registrar_entities[0].get(
            "name") if registrar_entities else None

        days_until_expiry = None
        if expiration_date:
            days_until_expiry = (expiration_date - now).days

        domain_age_days = None
        if registration_date:
            domain_age_days = (now - registration_date).days

        if days_until_expiry is not None and days_until_expiry < 0:
            status, severity, summary = (
                CheckStatus.FAIL,
                Severity.CRITICAL,
                "Domain has expired",
            )
        elif days_until_expiry is not None and days_until_expiry < 30:
            status, severity, summary = (
                CheckStatus.FAIL,
                Severity.HIGH,
                f"Domain expires in {days_until_expiry} days",
            )
        elif days_until_expiry is not None and days_until_expiry < 90:
            status, severity, summary = (
                CheckStatus.WARNING,
                Severity.MEDIUM,
                f"Domain expires in {days_until_expiry} days",
            )
        elif domain_age_days is not None and domain_age_days < 30:
            status, severity, summary = (
                CheckStatus.WARNING,
                Severity.MEDIUM,
                f"Domain is only {domain_age_days} days old — newly registered",
            )
        else:
            status, severity, summary = (
                CheckStatus.PASS,
                Severity.INFO,
                f"Domain is {domain_age_days} days old, expires in {days_until_expiry} days",
            )

        return Finding(
            check_id=self.check_id,
            status=status,
            severity=severity,
            confidence=ConfidenceLevel.HIGH,
            summary=summary,
            evidence={
                "registrar": registrar,
                "registration_date": registration_date.isoformat() if registration_date else None,
                "expiration_date": expiration_date.isoformat() if expiration_date else None,
                "domain_age_days": domain_age_days,
                "days_until_expiry": days_until_expiry,
                "name_servers": name_servers,
            },
        )

    async def _whois_fallback(self, domain: str) -> Finding:
        import asyncwhois

        try:
            _, parsed = await asyncwhois.aio_whois(domain)
        except Exception as e:
            logger.exception("WHOIS fallback also failed for domain '%s'", domain)
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.UNKNOWN,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                summary="Domain registration data is unavailable via both RDAP and WHOIS.",
            )

        now = datetime.now(timezone.utc)
        registration_date = parsed.get("created")
        expiration_date = parsed.get("expires")
        name_servers = parsed.get("name_servers", [])

        domain_age_days = (
            now - registration_date).days if registration_date else None
        days_until_expiry = (
            expiration_date - now).days if expiration_date else None

        if days_until_expiry is not None and days_until_expiry < 0:
            status, severity, summary = CheckStatus.FAIL, Severity.CRITICAL, "Domain has expired"
        elif days_until_expiry is not None and days_until_expiry < 30:
            status, severity, summary = CheckStatus.FAIL, Severity.HIGH, f"Domain expires in {days_until_expiry} days"
        elif days_until_expiry is not None and days_until_expiry < 90:
            status, severity, summary = CheckStatus.WARNING, Severity.MEDIUM, f"Domain expires in {days_until_expiry} days — renew soon"
        elif domain_age_days is not None and domain_age_days < 30:
            status, severity, summary = CheckStatus.WARNING, Severity.MEDIUM, f"Domain is only {domain_age_days} days old"
        else:
            age_str = f"{domain_age_days} days old" if domain_age_days else "age unknown"
            expiry_str = f"expires in {days_until_expiry} days" if days_until_expiry else "expiry unknown"
            status, severity, summary = CheckStatus.PASS, Severity.INFO, f"Domain is {age_str}, {expiry_str} (via WHOIS fallback)"

        return Finding(
            check_id=self.check_id,
            status=status,
            severity=severity,
            confidence=ConfidenceLevel.MEDIUM,
            summary=summary,
            evidence={
                "source": "whois_fallback",
                "registration_date": registration_date.isoformat() if registration_date else None,
                "expiration_date": expiration_date.isoformat() if expiration_date else None,
                "domain_age_days": domain_age_days,
                "days_until_expiry": days_until_expiry,
                "name_servers": name_servers,
            },
        )
