import ast
import itertools
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from auditor.base import BaseAnalyzer
from auditor.models import AuditContext, Finding

class SandboxAnalyzer(BaseAnalyzer):
    def __init__(self, config_path: str | Path | None = None) -> None:
        default_path = Path(__file__).parent / "fuzz_input.json"
        path = Path(config_path) if config_path else default_path
        config = json.loads(path.read_text(encoding="utf-8"))

        self.timeout: float = float(config.pop("timeout_seconds", 2.0))
        self.fuzz_map: dict[str, list] = config
        
    def analyze(self, context: AuditContext) -> list[Finding]:
        print('sandbox started')
        if any(f.rule_id == "syntax_error" for f in context.prior_findings):
            # no need to exute if file has error 
            print('syntax_error ')

            return []
        
        tree = ast.parse(context.source_code, filename=context.file_path)
        safe_imports = self._extract_safe_imports(tree, context)
        findings: list[Finding] = []

        for node in tree.body:
                    if not isinstance(node, ast.FunctionDef):
                        #if the node is not fucntion skip this
                        continue
                    if node.name in context.blocked_functions:
                        #if the node is  not safe to run skip
                        continue
                    # remains function with safe node only
                    findings.extend(self._fuzz_function(node, safe_imports))
        print('sandbox completed')

        return findings
    
    def _extract_safe_imports(self, tree: ast.Module, context: AuditContext) -> str:

        risky_lines = {
            f.line_start for f in context.prior_findings if f.rule_id == "risky_import"
        }
        import_lines: list[str] = []

        for node in tree.body:
            
            if isinstance(node, (ast.Import, ast.ImportFrom)) and node.lineno not in risky_lines:
                import_lines.append(ast.unparse(node))

        return "\n".join(import_lines)
    
    def _fuzz_function(self, fn_node: ast.FunctionDef, safe_imports: str) -> list[Finding]:

        param_cases = self._build_input_cases(fn_node)

        if param_cases is None:
            # Skip functions with missing/unsupported type hints in v1
            return []

        # gerante temp file with selected node/ method, run the temp file with safeguard and if ig give error add to findings
        fn_source = ast.unparse(fn_node)
        harness = self._build_harness_script(safe_imports, fn_source, fn_node.name, param_cases)

        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as tmp:
            tmp.write(harness)
            tmp_path = Path(tmp.name)

        try:
            proc = subprocess.run(
                [sys.executable, str(tmp_path)],
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
        except subprocess.TimeoutExpired:
            return [
                Finding(
                    rule_id="sandbox_timeout",
                    stage="sandbox",
                    severity="CRITICAL",
                    line_start=fn_node.lineno,
                    line_end=fn_node.end_lineno or fn_node.lineno,
                    message=f"Function '{fn_node.name}' exceeded {self.timeout}s timeout (possible infinite loop).",
                    suggested_fix="Check loop termination conditions on boundary inputs.",
                )
            ]
        finally:
            tmp_path.unlink(missing_ok=True)

        if not proc.stdout.strip():
            return []

        crash = json.loads(proc.stdout.strip())
        # Map the line offset inside the extracted function back to the original file line
        exact_line = fn_node.lineno + crash.get("line_offset", 0)

        return [
            Finding(
                rule_id="runtime_crash",
                stage="sandbox",
                severity="CRITICAL",
                line_start=exact_line,
                line_end=exact_line,
                message=(
                    f"Function '{fn_node.name}' raised {crash['exc_type']}: {crash['exc_msg']} "
                    f"on inputs {crash['inputs']}."
                ),
                suggested_fix="Add input validation or guard clauses for edge-case values.",
            )
        ]

    def _build_input_cases(self, fn_node: ast.FunctionDef) -> list[tuple] | None:
        # checks functions input and maps the test argments from json
        args = fn_node.args.args
        if not args:
            # if there no argment i dont need input
            return [()]

        pools: list[list] = []
        for arg in args:
            if arg.annotation is None:
                # if annotation is not there i cant test 
                return None

            #maping to test input
            type_name = ast.unparse(arg.annotation).split("[")[0]  # e.g. 'list[int]' -> 'list'
            if type_name not in self.fuzz_map:
                return None
            pools.append(self.fuzz_map[type_name])

        return list(itertools.product(*pools))

    def _build_harness_script(
        self,
        safe_imports: str,
        fn_source: str,
        fn_name: str,
        param_cases: list[tuple],
    ) -> str:
        # safe python wrapper to run/excute a method
        return (
            f"{safe_imports}\n"
            "import json, traceback\n\n"
            f"{fn_source}\n\n"
            f"cases = {json.dumps(param_cases)}\n"
            "for args in cases:\n"
            "    try:\n"
            f"        {fn_name}(*args)\n"
            "    except Exception as exc:\n"
            "        tb = traceback.extract_tb(exc.__traceback__)\n"
            "        fn_frame = next((f for f in tb if f.name == "
            f"{json.dumps(fn_name)}), tb[-1])\n"
            "        # fn_source starts right after imports + 3 header lines\n"
            "        header_lines = len("
            f"{json.dumps(safe_imports)}.splitlines()) + 3\n"
            "        print(json.dumps({\n"
            "            'exc_type': type(exc).__name__,\n"
            "            'exc_msg': str(exc),\n"
            "            'inputs': args,\n"
            "            'line_offset': max(0, fn_frame.lineno - header_lines - 1),\n"
            "        }))\n"
            "        break\n"
        )