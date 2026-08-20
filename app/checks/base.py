from abc import ABC, abstractmethod
from app.schemas.finding import Finding

class BaseCheck(ABC):
    check_id: str
    @abstractmethod
    async def run(self, domain:str) -> Finding:
        ...