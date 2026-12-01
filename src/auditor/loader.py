from pathlib import Path
from auditor.models import AuditContext


class SourceLoader:
    def load(self, file_path: str) -> AuditContext:
        path = Path(file_path)
        source_code = path.read_text(encoding="utf-8")
        return AuditContext(file_path=str(path), source_code=source_code)