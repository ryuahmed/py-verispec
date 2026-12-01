from auditor.base import BaseAnalyzer
from auditor.models import AuditContext, AuditReport


class AuditProcessor:
    def __init__(self, plugins: list[BaseAnalyzer]) -> None:
        self.plugins = plugins

    def run(self, context: AuditContext) -> AuditReport:
        for plugin in self.plugins:
            findings = plugin.analyze(context)
            context.prior_findings.extend(findings)

        return AuditReport(
            file_path=context.file_path,
            findings=context.prior_findings,
        )