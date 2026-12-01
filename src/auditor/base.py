from abc import ABC, abstractmethod
from auditor.models import AuditContext, Finding


class BaseAnalyzer(ABC):
    @abstractmethod
    def analyze(self, context: AuditContext) -> list[Finding]:
        """Analyze the target code and return normalized findings."""
        pass