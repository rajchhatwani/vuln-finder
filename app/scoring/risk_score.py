import math
from app.schemas.finding import Finding
from app.schemas.common import CheckStatus, Severity

CHECK_WEIGHTS = {
    "domain_registration": 15,
    "registration_changes": 10,
    "tls_certificate": 20,
    "https_enforcement": 15,
    "spf": 10,
    "dkim": 8,
    "dmarc": 12,
    "security_headers": 10,
    "tech_fingerprint": 5,
    "security_txt": 5,
    "vuln_advisories": 25
}

SEVERITY_MULTIPLIERS = {
    Severity.CRITICAL: 1.0,
    Severity.HIGH: 0.75,
    Severity.MEDIUM: 0.5,
    Severity.LOW: 0.25,
    Severity.INFO: 0.0
}

def calculate_risk_score(findings: list[Finding]) -> int:
    
    total_contribution = 0.0
    max_possible_score = sum(CHECK_WEIGHTS.values())
    
    if max_possible_score == 0:
        return 0
        
    for finding in findings:
        weight = CHECK_WEIGHTS.get(finding.check_id, 0)
        sev_mult = SEVERITY_MULTIPLIERS.get(finding.severity, 0.0)
        
        if finding.status == CheckStatus.FAIL:
            total_contribution += weight * sev_mult
        elif finding.status == CheckStatus.WARNING:
            total_contribution += weight * sev_mult * 0.4
            
    normalized_score = (total_contribution / max_possible_score) * 100
    return min(100, math.floor(normalized_score))
