import logging
logger = logging.getLogger(__name__)

from datetime import datetime, timezone
import whoisit
from whoisit.errors import QueryError, BootstrapError, UnsupportedError
from sqlmodel import Session, select
from app.database import sync_engine
from app.models.rdap_snapshot import RdapSnapshot
from app.checks.base import BaseCheck
from app.schemas.common import CheckStatus, Severity, ConfidenceLevel
from app.schemas.finding import Finding


class RegistrationChangesCheck(BaseCheck):
    check_id = "registration_changes"

    async def run(self, domain: str) -> Finding:
        try:
            result = await whoisit.domain_async(domain)
        except (QueryError, BootstrapError, UnsupportedError) as e:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.UNKNOWN,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                summary=f"Could not fetch RDAP data for change comparison: {str(e)}",
            )
        except Exception as e:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.UNKNOWN,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                summary=f"Unexpected error fetching RDAP: {str(e)}",
            )

        registrar_entities = result.get("entities", {}).get("registrar", [])
        current_registrar = registrar_entities[0].get(
            "name") if registrar_entities else None
        current_nameservers = sorted(result.get("nameservers", []))
        current_expiration = result.get("expiration_date")

        prev_registrar: str | None = None
        prev_nameservers: list[str] = []
        prev_expiration = None
        prev_collected_at = None
        new_collected_at = datetime.now(timezone.utc)
        has_previous = False

        with Session(sync_engine) as session:
            statement = (
                select(RdapSnapshot)
                .where(RdapSnapshot.domain == domain)
                .order_by(RdapSnapshot.collected_at.desc())
            )
            previous = session.exec(statement).first()

            if previous is not None:
                has_previous = True
                prev_registrar = previous.registrar       
                prev_nameservers = list(previous.name_servers or []) 
                prev_expiration = previous.expiration_date  
                prev_collected_at = previous.collected_at   

            new_snapshot = RdapSnapshot(
                domain=domain,
                registrar=current_registrar,
                name_servers=current_nameservers,
                registration_date=result.get("registration_date"),
                expiration_date=current_expiration,
                raw_response={
                    "handle": result.get("handle"),
                    "status": result.get("status", {}),
                    "rir": result.get("rir"),
                },
                collected_at=new_collected_at
            )

            logger.debug("new_snapshot: %s", new_snapshot)
            logger.debug("prev_registrar=%s, prev_nameservers=%s", prev_registrar, prev_nameservers)
            
            session.add(new_snapshot)
            session.commit()

        if not has_previous:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.UNKNOWN,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                summary="No previous snapshot exists — baseline recorded, diff available on next run",
            )

        changes = []

        previous_nameservers = sorted(prev_nameservers)
        if current_nameservers != previous_nameservers:
            changes.append({
                "field": "nameservers",
                "before": previous_nameservers,
                "after": current_nameservers,
            })

        if current_registrar != prev_registrar:
            changes.append({
                "field": "registrar",
                "before": prev_registrar,
                "after": current_registrar,
            })

        if current_expiration and prev_expiration:
            def to_aware(dt: datetime) -> datetime:
                if dt.tzinfo is None:
                    return dt.replace(tzinfo=timezone.utc)
                return dt

            days_shifted = abs((to_aware(current_expiration) - to_aware(prev_expiration)).days)
            if days_shifted > 10:
                changes.append({
                    "field": "expiration_date",
                    "before": prev_expiration.isoformat(),
                    "after": current_expiration.isoformat(),
                    "days_shifted": days_shifted,
                })

        if not changes:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.HIGH,
                summary="No registration changes detected since last assessment",
            )

        registrar_changed = any(c["field"] == "registrar" for c in changes)
        severity = Severity.HIGH if registrar_changed else Severity.MEDIUM

        return Finding(
            check_id=self.check_id,
            status=CheckStatus.FAIL,
            severity=severity,
            confidence=ConfidenceLevel.HIGH,
            summary=f"{len(changes)} registration change(s) detected since last assessment",
            recommendation="Verify these changes were intentional with the vendor",
            evidence={
                "changes": changes,
                "previous_snapshot_date": prev_collected_at.isoformat(),
                "current_snapshot_date": new_collected_at.isoformat(),
            },
        )
