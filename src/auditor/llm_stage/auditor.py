from auditor.base import BaseAnalyzer
from auditor.models import AuditContext, Finding


class LLMAnalyzer(BaseAnalyzer):
    def analyze(self, context: AuditContext) -> list[Finding]:
        print(f"[Stage 3: LLMAnalyzer] running ({len(context.prior_findings)} prior findings)...")
        return []