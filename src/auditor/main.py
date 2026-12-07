from pathlib import Path
from auditor.ast_stage.scanner import ASTAnalyzer
from auditor.exporter import ReportExporter
from auditor.llm_stage.auditor import LLMAnalyzer
from auditor.loader import SourceLoader
from auditor.processor import AuditProcessor
from auditor.sandbox_stage.runner import SandboxAnalyzer


def run_audit(target_path: str) -> None:
    # 1. Load target file
    context = SourceLoader().load(target_path)

    # 2. Wire stage plugins into the processor
    processor = AuditProcessor(
        plugins=[
            ASTAnalyzer(),
            SandboxAnalyzer(),
            LLMAnalyzer(),
        ]
    )
    report = processor.run(context)

    # 3. Export final report
    print("report: ")
    print(ReportExporter().to_json(report))



if __name__ == "__main__":
    ROOT_DIR = Path(__file__).resolve().parents[2]  # src/auditor/main.py -> py-verispec/
    fixtures_dir = ROOT_DIR / "tests" / "fixtures"
    for file_path in sorted(fixtures_dir.glob("case_*.py")):
        print(f"\n=== {file_path.name} ===")
        run_audit(str(file_path))
