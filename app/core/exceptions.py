from uuid import UUID

class VendorCyberRiskError(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message

class AssessmentNotFoundError(VendorCyberRiskError):
    def __init__(self, assessment_id: UUID):
        self.assessment_id = assessment_id
        super().__init__(f"Assessment not found: {assessment_id}")

class DomainValidationError(VendorCyberRiskError):
    def __init__(self, domain: str, reason: str):
        self.domain = domain
        self.reason = reason
        super().__init__(f"Invalid domain {domain}: {reason}")

class SSRFBlockedError(VendorCyberRiskError):
    def __init__(self, target: str):
        self.target = target
        super().__init__(f"SSRF blocked for target: {target}")

class ExternalServiceError(VendorCyberRiskError):
    
    def __init__(self, service: str, detail: str):
        self.service = service
        self.detail = detail
        super().__init__(f"External service error ({service}): {detail}")
