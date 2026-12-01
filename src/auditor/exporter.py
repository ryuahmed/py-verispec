from auditor.models import AuditReport


class ReportExporter:
    def to_json(self, report: AuditReport) -> str:
        return report.model_dump_json(indent=2)