from pathlib import Path
import ast

from auditor.base import BaseAnalyzer
from auditor.models import AuditContext, Finding
from auditor.llm_stage.prompt_builder import build_audit_tasks
from auditor.llm_stage.gateway import GeminiGateway
from auditor.llm_stage.patch_verifier import verify_responses

class LLMAnalyzer(BaseAnalyzer):
    def __init__(self, gateway: GeminiGateway | None = None) -> None:
        self.gateway = gateway or GeminiGateway()

    def analyze(self, context: AuditContext) -> list[Finding]:
        print("LLM analyzer started")
        tasks = build_audit_tasks(context)

        if not tasks or not self.gateway.is_available:
            print("LLM analyzer nothing to do")

            return []
        
        ok, status_msg = self.gateway.health_check()
        if not ok:
            print(f"[Stage 3: LLMAnalyzer] Failed to connect — {status_msg}. Skipping LLM stage.")
            return []
        
        file_label = Path(context.file_path).name
        findings: list[Finding] = []
        print(f"LLM analyzer prompt count {len(tasks)}")
        #api and stuff
        responses = []
        for task in tasks:
            try:
                review = self.gateway.send_prompt(
                    prompt=task.prompt,
                    file_name=file_label,
                    function_name=task.function_name,
                )
                responses.append((task ,review ))
            except Exception as err:
                print(f"[Stage 3: LLMAnalyzer] Skipping '{task.function_name}' due to API error: {err}")
                continue

        findings, patched_tree = verify_responses(context, responses)

        if patched_tree is not None:
                    ast.fix_missing_locations(patched_tree)
                    export_dir = Path("export")
                    export_dir.mkdir(parents=True, exist_ok=True)
                    out_path = export_dir / Path(context.file_path).name
                    out_path.write_text(ast.unparse(patched_tree) + "\n", encoding="utf-8")
                    print(f"[Stage 3: LLMAnalyzer] Exported fixed file to {out_path}")
        return findings

    