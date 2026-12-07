import ast
from pathlib import Path


def export_fixed_file(
    original_path: str | Path,
    source_code: str,
    verified_patches: dict[int, str],  # {original_fn_lineno: clean_patched_function_str}
    output_path: str | Path | None = None,
) -> Path | None:
    """
    Apply all verified function patches to a single AST and write a new Python file.
    Returns the exported file path, or None if no patches were available.
    """
    if not verified_patches:
        return None

    full_tree = ast.parse(source_code)

    for idx, node in enumerate(full_tree.body):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.lineno in verified_patches:
            patch_node = ast.parse(verified_patches[node.lineno]).body[0]
            full_tree.body[idx] = patch_node

    ast.fix_missing_locations(full_tree)
    fixed_source = ast.unparse(full_tree) + "\n"

    src = Path(original_path)
    target = Path(output_path) if output_path else src.with_suffix(".fixed.py")
    target.write_text(fixed_source, encoding="utf-8")
    return target