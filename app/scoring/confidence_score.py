import math
from app.schemas.finding import Finding
from app.schemas.common import CheckStatus, ConfidenceLevel
from app.scoring.risk_score import CHECK_WEIGHTS

CONFIDENCE_MULTIPLIERS = {
    ConfidenceLevel.HIGH: 1.0,
    ConfidenceLevel.MEDIUM: 0.7,
    ConfidenceLevel.LOW: 0.4
}

def calculate_confidence_score(findings: list[Finding]) -> int:
    max_possible_weight = sum(CHECK_WEIGHTS.values())
    if max_possible_weight == 0:
        return 0
        
    achieved_weight = 0.0
    
    for finding in findings:
        weight = CHECK_WEIGHTS.get(finding.check_id, 0)
        
        if finding.status != CheckStatus.UNKNOWN:
            conf_mult = CONFIDENCE_MULTIPLIERS.get(finding.confidence, 0.0)
            achieved_weight += weight * conf_mult
            
    score = (achieved_weight / max_possible_weight) * 100
    return min(100, math.floor(score))
