import ast
from dataclasses import dataclass
from auditor.models import AuditContext, Finding

@dataclass
class FunctionAuditTask:
    function_name: str
    node: ast.FunctionDef | ast.AsyncFunctionDef
    prior_findings: list[Finding]
    is_quarantined: bool
    prompt: str


def build_audit_tasks(context: AuditContext) -> list[FunctionAuditTask]:

    if not context.prior_findings:
        # if there no fiding no need to fix 
        return []

    if any(f.rule_id == "syntax_error" for f in context.prior_findings):
        # if there was an syntax error that needs to be fixed
        return []

    tree = ast.parse(context.source_code, filename=context.file_path)
    module_header = _extract_module_header(tree)
    tasks: list[FunctionAuditTask] = []

    for node in tree.body:
        #it has to be a fucnion
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue

        fn_end = node.end_lineno or node.lineno
        fn_findings = [
            f for f in context.prior_findings if node.lineno <= f.line_start <= fn_end
        ]

        # skip clean functions with zero prior findings
        if not fn_findings:
            continue

        # is there risky excution
        is_quarantined = node.name in context.blocked_functions
        prompt = _format_function_prompt(
            fn_node=node,
            module_header=module_header,
            prior_findings=fn_findings,
            is_quarantined=is_quarantined,
        )

        tasks.append(
            FunctionAuditTask(
                function_name=node.name,
                node=node,
                prior_findings=fn_findings,
                is_quarantined=is_quarantined,
                prompt=prompt,
            )
        )

    return tasks

# import of gloabal defined / libraries out of method
def _extract_module_header(tree: ast.Module) -> str:
    header_nodes: list[str] = []
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom, ast.Assign, ast.AnnAssign)):
            header_nodes.append(ast.unparse(node))
    return "\n".join(header_nodes)


def _format_function_prompt(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
    module_header: str,
    prior_findings: list[Finding],
    is_quarantined: bool,
) -> str:
    fn_source = ast.unparse(fn_node)
    prior_summary = "\n".join(
        f"- [{f.stage}/{f.rule_id}] Line {f.line_start}: {f.message}" for f in prior_findings
    )
    header_block = f"```python\n{module_header}\n```" if module_header else "None"

    return (
        "You are a senior Python code auditor fixing a flagged function.\n"
        "Rules:\n"
        "1. Address the prior findings listed below with a minimal, clean fix in `patched_function`.\n"
        "2. Keep the exact function name, parameter names, default values, and type annotations unchanged.\n"
        "3. Do not add unrelated refactors or external dependencies.\n"
        "4. If the function is quarantined (side-effect/unsafe I/O), be extra conservative.\n\n"
        f"Quarantined from sandbox execution: {is_quarantined}\n"
        f"Module imports/constants:\n{header_block}\n\n"
        f"Prior findings to resolve:\n{prior_summary}\n\n"
        f"Target function:\n```python\n{fn_source}\n```"
    )