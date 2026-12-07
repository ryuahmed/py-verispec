import ast
import json
from pathlib import Path
from auditor.base import BaseAnalyzer
from auditor.models import AuditContext, Finding


class ASTAnalyzer(BaseAnalyzer):
    def __init__(self, config_path: str | Path | None = None) -> None:

        default_path = Path(__file__).parent / "rules.json"
        path = Path(config_path) if config_path else default_path
        rules = json.loads(path.read_text(encoding="utf-8"))

        self.dangerous_builtins: set[str] = set(rules.get("dangerous_builtins", []))
        self.side_effect_modules: set[str] = set(rules.get("side_effect_modules", []))
        self.side_effect_methods: set[str] = set(rules.get("side_effect_methods", []))
        self.risky_aliases: set[str] = set()

    def analyze(self, context: AuditContext) -> list[Finding]:
        print('parsing started')
        try:
            tree = ast.parse(context.source_code, filename=context.file_path)
        except SyntaxError as exc:
            line = exc.lineno or 1
            print('Syntax Error')

            return [
                Finding(
                    rule_id="syntax_error",
                    stage="ast",
                    severity="CRITICAL",
                    line_start=line,
                    line_end=line,
                    message=f"SyntaxError: {exc.msg}",
                    suggested_fix="Fix invalid Python syntax before running further checks.",
                )
            ]
        self.risky_aliases = set()
        findings: list[Finding] = []

        for node in ast.walk(tree):
            findings.extend(self.inspect(node, context))
        print('Parsing completed')

        return findings

    def inspect(self, node: ast.AST, context: AuditContext) -> list[Finding]:
            
            findings: list[Finding] = []

            # 1. Track risky imports (updates self.risky_aliases)
            findings.extend(self._check_risky_imports(node))

            # 2. Inspect functions for unsafe calls, side effects (quarantine), & mutable defaults
            findings.extend(self._check_function_safety(node, context))
            findings.extend(self._check_mutable_defaults(node))

            # 3. Check bare except blocks
            findings.extend(self._check_bare_except(node))

            return findings
    
    def _check_risky_imports(self, node: ast.AST) -> list[Finding]:
        findings: list[Finding] = []

        if isinstance(node, ast.Import):
            for alias in node.names:
                root_pkg = alias.name.split(".")[0]
                if root_pkg in self.side_effect_modules:
                    self.risky_aliases.add(alias.asname or root_pkg)
                    findings.append(
                        Finding(
                            rule_id="risky_import",
                            stage="ast",
                            severity="MINOR",
                            line_start=node.lineno,
                            line_end=node.lineno,
                            message=f"Imports side-effect module '{alias.name}'.",
                        )
                    )

        elif isinstance(node, ast.ImportFrom) and node.module:
            root_pkg = node.module.split(".")[0]
            if root_pkg in self.side_effect_modules:
                for alias in node.names:
                    self.risky_aliases.add(alias.asname or alias.name)
                findings.append(
                    Finding(
                        rule_id="risky_import",
                        stage="ast",
                        severity="MINOR",
                        line_start=node.lineno,
                        line_end=node.lineno,
                        message=f"Imports from side-effect module '{node.module}'.",
                    )
                )

        return findings
    def _check_function_safety(self, node: ast.AST, context: AuditContext) -> list[Finding]:
        
        if not isinstance(node, ast.FunctionDef):
            return []

        findings: list[Finding] = []

        for child in ast.walk(node):
            if not isinstance(child, ast.Call):
                continue

            # Hard security risk: eval(), exec(), etc. -> report Finding AND block sandbox
            if isinstance(child.func, ast.Name) and child.func.id in self.dangerous_builtins:
                context.blocked_functions.add(node.name)
                findings.append(
                    Finding(
                        rule_id="unsafe_call",
                        stage="ast",
                        severity="CRITICAL",
                        line_start=child.lineno,
                        line_end=child.lineno,
                        message=f"Unsafe call '{child.func.id}()' inside '{node.name}'.",
                        suggested_fix="Avoid dynamic code execution on untrusted input.",
                    )
                )

            # Side-effect I/O, DB, or network call -> quarantine function from Stage 2 sandbox
            elif self._has_side_effect(child):
                context.blocked_functions.add(node.name)
                findings.append(
                        Finding(
                            rule_id="sandbox_quarantine",
                            stage="ast",
                            severity="MAJOR",
                            line_start=child.lineno,
                            line_end=child.lineno,
                            message=f"Function '{node.name}' quarantined from sandbox due to side-effect call.",
                        )
                    )
        return findings
    
    def _has_side_effect(self, call_node: ast.Call) -> bool:
        if isinstance(call_node.func, ast.Name):
            return call_node.func.id in self.side_effect_methods

        if isinstance(call_node.func, ast.Attribute):
            method_name = call_node.func.attr
            root_obj = call_node.func.value.id if isinstance(call_node.func.value, ast.Name) else ""
            return root_obj in self.risky_aliases or method_name in self.side_effect_methods

        return False

    def _check_mutable_defaults(self, node: ast.AST) -> list[Finding]:
        if not isinstance(node, ast.FunctionDef):
            return []

        findings: list[Finding] = []
        for default in node.args.defaults:
            if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                findings.append(
                    Finding(
                        rule_id="mutable_default",
                        stage="ast",
                        severity="MAJOR",
                        line_start=node.lineno,
                        line_end=node.lineno,
                        message=f"Function '{node.name}' uses a mutable default argument.",
                        suggested_fix="Default to None and initialize inside the function.",
                    )
                )
        return findings

    def _check_bare_except(self, node: ast.AST) -> list[Finding]:
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            return [
                Finding(
                    rule_id="bare_except",
                    stage="ast",
                    severity="MAJOR",
                    line_start=node.lineno,
                    line_end=node.lineno,
                    message="Bare 'except:' catches SystemExit and KeyboardInterrupt.",
                    suggested_fix="Catch a specific exception type such as 'except Exception:'.",
                )
            ]
        return []

    