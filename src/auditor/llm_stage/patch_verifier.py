import ast
from auditor.ast_stage.scanner import ASTAnalyzer
from auditor.llm_stage.gateway import LLMReviewResult
from auditor.llm_stage.prompt_builder import FunctionAuditTask
from auditor.models import AuditContext, Finding
from auditor.sandbox_stage.runner import SandboxAnalyzer


def verify_responses(
    context: AuditContext,
    responses: list[tuple[FunctionAuditTask, LLMReviewResult]],
) -> list[Finding]:
    """
    Validate LLM-proposed patches by:
    1. Checking syntax & exact function signature lock.
    2. Splicing the patched function into an in-memory AST copy of the file.
    3. Re-running Stage 1 (ASTAnalyzer) and Stage 2 (SandboxAnalyzer) on the spliced source.
    """
    ast_checker = ASTAnalyzer()
    sandbox_checker = SandboxAnalyzer()
    verified_findings: list[Finding] = []
    final_tree = ast.parse(context.source_code)
    any_patched = False

    for task, review in responses:
        for item in review.findings:
            severity = item.severity if item.severity in {"CRITICAL", "MAJOR", "MINOR"} else "MINOR"
            exact_line = task.node.lineno + max(0, item.line_offset)
            confidence = min(max(item.confidence, 0.0), 1.0)

            # Advisory-only finding (no code patch proposed)
            if not item.patched_function or not item.patched_function.strip():
                verified_findings.append(
                    Finding(
                        rule_id=item.rule_id,
                        stage="llm",
                        severity=severity,
                        line_start=exact_line,
                        line_end=exact_line,
                        message=item.message,
                        suggested_fix=None,
                        confidence=confidence,
                    )
                )
                continue

            # Step 1 & 2: Syntax, signature lock, and in-memory AST splice
            ok, clean_patch, candidate_source, reason = _splice_and_validate_ast(
                original_source=context.source_code,
                original_node=task.node,
                patched_code=item.patched_function,
            )
            if not ok or candidate_source is None:
                print(f"[Stage 3: Verifier] Rejected patch for '{task.function_name}': {reason}")
                verified_findings.append(
                    Finding(
                        rule_id=item.rule_id,
                        stage="llm",
                        severity=severity,
                        line_start=exact_line,
                        line_end=exact_line,
                        message=f"{item.message} (Patch rejected: {reason})",
                        suggested_fix=None,
                        confidence=confidence,
                    )
                )
                continue

            # Step 3: Re-run Stage 1 & Stage 2 on the spliced in-memory file
            passed, retest_reason = _retest_candidate_source(
                file_path=context.file_path,
                candidate_source=candidate_source,
                function_name=task.function_name,
                ast_checker=ast_checker,
                sandbox_checker=sandbox_checker,
            )
            if not passed:
                print(f"[Stage 3: Verifier] Patch failed re-test for '{task.function_name}': {retest_reason}")
                verified_findings.append(
                    Finding(
                        rule_id=item.rule_id,
                        stage="llm",
                        severity=severity,
                        line_start=exact_line,
                        line_end=exact_line,
                        message=f"{item.message} (Patch failed verification: {retest_reason})",
                        suggested_fix=None,
                        confidence=confidence,
                    )
                )
                continue

            # Passed syntax, signature, Stage 1, and Stage 2 verification
            _replace_node_in_tree(final_tree, task.node, clean_patch)
            any_patched = True
            
            verified_findings.append(
                Finding(
                    rule_id=item.rule_id,
                    stage="llm",
                    severity=severity,
                    line_start=exact_line,
                    line_end=exact_line,
                    message=item.message,
                    suggested_fix=clean_patch,
                    confidence=confidence,
                )
            )

    return verified_findings, (final_tree if any_patched else None)


def _splice_and_validate_ast(
    original_source: str,
    original_node: ast.FunctionDef | ast.AsyncFunctionDef,
    patched_code: str,
) -> tuple[bool, str | None, str | None, str]:
    """Parse `patched_code`, verify signature match, and swap into a fresh AST."""
    try:
        patch_tree = ast.parse(patched_code)
    except SyntaxError as err:
        return False, None, None, f"SyntaxError: {err.msg}"

    if len(patch_tree.body) != 1 or not isinstance(
        patch_tree.body[0], (ast.FunctionDef, ast.AsyncFunctionDef)
    ):
        return False, None, None, "Patch must contain exactly one function definition"

    new_fn = patch_tree.body[0]

    if type(new_fn) is not type(original_node):
        return False, None, None, "Sync/async function type mismatch"

    if new_fn.name != original_node.name:
        return False, None, None, f"Function renamed to '{new_fn.name}'"

    if ast.unparse(new_fn.args) != ast.unparse(original_node.args):
        return False, None, None, "Function parameters or type annotations changed"

    orig_ret = ast.unparse(original_node.returns) if original_node.returns else None
    new_ret = ast.unparse(new_fn.returns) if new_fn.returns else None
    if orig_ret != new_ret:
        return False, None, None, "Return type annotation changed"

    # Splice into a fresh AST copy of the original file
    full_tree = ast.parse(original_source)
    replaced = False
    for idx, node in enumerate(full_tree.body):
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == original_node.name
            and node.lineno == original_node.lineno
        ):
            full_tree.body[idx] = new_fn
            replaced = True
            break

    if not replaced:
        return False, None, None, f"Original node '{original_node.name}' not found at line {original_node.lineno}"

    ast.fix_missing_locations(full_tree)
    return True, ast.unparse(new_fn), ast.unparse(full_tree), "OK"


def _retest_candidate_source(
    file_path: str,
    candidate_source: str,
    function_name: str,
    ast_checker: ASTAnalyzer,
    sandbox_checker: SandboxAnalyzer,
) -> tuple[bool, str]:
    """Re-run Stage 1 and Stage 2 on the spliced source and verify zero findings remain in the target function."""
    candidate_ctx = AuditContext(file_path=file_path, source_code=candidate_source)

    # 1. Stage 1 static AST re-check
    new_ast_findings = ast_checker.analyze(candidate_ctx)
    if any(f.rule_id == "syntax_error" for f in new_ast_findings):
        return False, "Spliced file caused a syntax error"

    candidate_ctx.prior_findings = list(new_ast_findings)

    # Find the updated line span of `function_name` (line numbers shift after ast.unparse)
    span = _find_function_span(candidate_source, function_name)
    if span is None:
        return False, f"Function '{function_name}' missing after splice"
    fn_start, fn_end = span

    fn_ast_issues = [f for f in new_ast_findings if fn_start <= f.line_start <= fn_end]
    if fn_ast_issues:
        rules = ", ".join(f.rule_id for f in fn_ast_issues)
        return False, f"Stage 1 AST rules still triggered ({rules})"

    # 2. Stage 2 sandbox re-check (skip if function is quarantined)
    if function_name not in candidate_ctx.blocked_functions:
        new_sandbox_findings = sandbox_checker.analyze(candidate_ctx)
        fn_sandbox_issues = [f for f in new_sandbox_findings if fn_start <= f.line_start <= fn_end]
        if fn_sandbox_issues:
            rules = ", ".join(f.rule_id for f in fn_sandbox_issues)
            return False, f"Stage 2 sandbox still failed ({rules})"

    return True, "Passed Stage 1 & Stage 2"


def _find_function_span(source_code: str, function_name: str) -> tuple[int, int] | None:
    tree = ast.parse(source_code)
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == function_name:
            return node.lineno, (node.end_lineno or node.lineno)
    return None

def _replace_node_in_tree(
    tree: ast.Module,
    original_node: ast.FunctionDef | ast.AsyncFunctionDef,
    clean_patch: str,
) -> bool:
    """Swap `original_node` inside `tree` with the parsed `clean_patch` node."""
    new_fn = ast.parse(clean_patch).body[0]
    for idx, node in enumerate(tree.body):
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == original_node.name
            and node.lineno == original_node.lineno
        ):
            tree.body[idx] = new_fn
            return True
    return False