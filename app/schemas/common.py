from enum import Enum

class CheckStatus(str, Enum):
    PASS="pass"
    FAIL="fail"
    WARNING="warning"
    UNKNOWN="unknown"

class Severity(str, Enum):
    INFO="info"
    LOW="low"
    MEDIUM="medium"
    HIGH="high"
    CRITICAL="critical"

class ConfidenceLevel(str, Enum):
    HIGH="high"
    MEDIUM="low"
    LOW="low"