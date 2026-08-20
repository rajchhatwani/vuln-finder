import asyncio
from datetime import datetime, timezone
import httpx

from app.schemas.common import CheckStatus, Severity, ConfidenceLevel
from app.schemas.finding import Finding
from app.checks.base import BaseCheck


import curl_cffi.requests as c_requests

class SecurityTxtCheck(BaseCheck):

    check_id = "security_txt"

    async def run(self, domain: str) -> Finding:
        
        evidence = {
            "url_found": None,
            "fields_parsed": {},
            "has_contact": False,
            "has_expires": False,
            "is_expired": False,
            "raw_content_preview": ""
        }
        
        url_well_known = f"https://{domain}/.well-known/security.txt"
        url_fallback = f"https://{domain}/security.txt"
        
        content = None
        url_found = None
        
        async with c_requests.AsyncSession(impersonate="chrome120", timeout=10.0) as client:
            try:
                response = await client.get(url_well_known, allow_redirects=True)
                if response.status_code == 200:
                    content = response.text
                    url_found = str(response.url)
                else:
                    response_fallback = await client.get(url_fallback, allow_redirects=True)
                    if response_fallback.status_code == 200:
                        content = response_fallback.text
                        url_found = str(response_fallback.url)
            except Exception:
                pass
                
        if not content:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.UNKNOWN,
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                summary="security.txt file not found.",
                evidence=evidence
            )
            
        evidence["url_found"] = url_found
        evidence["raw_content_preview"] = content[:500]
        
        fields = {}
        has_contact = False
        has_expires = False
        is_expired = False
        
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if ":" in line:
                key, val = line.split(":", 1)
                key = key.strip()
                val = val.strip()
                
                if key.lower() == "contact":
                    has_contact = True
                elif key.lower() == "expires":
                    has_expires = True
                    try:
                        val_clean = val.replace("Z", "+00:00")
                        expires_dt = datetime.fromisoformat(val_clean)
                        if expires_dt < datetime.now(timezone.utc):
                            is_expired = True
                    except ValueError:
                        pass
                
                if key not in fields:
                    fields[key] = []
                fields[key].append(val)
                
        evidence["fields_parsed"] = fields
        evidence["has_contact"] = has_contact
        evidence["has_expires"] = has_expires
        evidence["is_expired"] = is_expired
        
        if not has_contact or not has_expires:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.WARNING,
                severity=Severity.LOW,
                confidence=ConfidenceLevel.HIGH,
                summary="security.txt found but missing required fields (Contact or Expires).",
                evidence=evidence
            )
            
        if is_expired:
            return Finding(
                check_id=self.check_id,
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=ConfidenceLevel.HIGH,
                summary="security.txt found but the Expires field is in the past.",
                evidence=evidence
            )
            
        return Finding(
            check_id=self.check_id,
            status=CheckStatus.PASS,
            severity=Severity.INFO,
            confidence=ConfidenceLevel.HIGH,
            summary="Valid security.txt file found.",
            evidence=evidence
        )
