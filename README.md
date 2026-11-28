# py-verispec

A deterministic-first, AI-assisted static and dynamic Python code verification CLI. `py-verispec` combines Abstract Syntax Tree (AST) rule scanning, isolated subprocess execution, and structured LLM semantic auditing into unified JSON and SARIF v2.1.0 reports.

## Why py-verispec?

Pure LLM code reviewers are non-deterministic, consume unnecessary tokens on obvious syntax issues, and frequently produce false positives. Pure static analyzers catch structural anti-patterns reliably but miss deeper semantic logic bugs.

`py-verispec` bridges both approaches as a sequential verification funnel: deterministic AST and dynamic runtime gates filter structural and crash bugs first, passing clean context to a schema-constrained LLM for deep semantic review.

## Architecture

~~~~mermaid
flowchart LR
    A[Target Python File] --> B[Stage 1: AST Rule Scanner]
    B --> C[Stage 2: Subprocess Sandbox]
    C --> D[Stage 3: LLM Semantic Auditor]
    D --> E[JSON / SARIF v2.1.0 Report]
~~~~

1. **Stage 1 — Deterministic AST Scanner (`ast`):** Parses Python source code without executing it to detect structural anti-patterns and security risks (mutable default arguments, bare `except:` blocks, `eval`/`exec`/`pickle.loads` calls, hardcoded secrets).
2. **Stage 2 — Isolated Dynamic Sandbox (`subprocess`):** Executes target functions in a timeout-protected subprocess against generated edge-case inputs (`None`, `0`, `-1`, `[]`, `""`) to surface unhandled runtime crashes and return-type mismatches.
3. **Stage 3 — Structured LLM Semantic Auditor (`pydantic`):** Audits surviving code alongside prior stage findings using strict structured outputs to detect subtle logic flaws, off-by-one errors, and cross-function data-flow bugs.

## Project Structure

~~~~text
py-verispec/
├── src/
│   └── auditor/
│       ├── __init__.py
│       ├── models.py       # Unified Finding & AuditReport Pydantic schemas
│       ├── ast_rules.py    # Deterministic AST NodeVisitor rules
│       ├── sandbox.py      # Timeout-isolated subprocess edge-case runner
│       ├── llm_auditor.py  # Structured LLM semantic review
│       ├── pipeline.py     # Stage orchestrator & SARIF v2.1.0 exporter
│       └── cli.py          # Typer CLI entry point
├── tests/
│   ├── fixtures/           # Intentionally buggy Python test cases
│   ├── test_ast.py
│   └── test_pipeline.py
├── pyproject.toml
└── README.md
~~~~

## Installation

~~~~bash
conda create -n py-verispec python=3.12 -y
conda activate py-verispec
pip install -e ".[dev]"
~~~~

## Planned CLI Usage

~~~~bash
# Scan a Python file and print normalized JSON findings
verispec scan path/to/target.py --format json

# Export SARIF v2.1.0 for GitHub Code Scanning / SonarQube ingestion
verispec scan path/to/target.py --format sarif > results.sarif
~~~~
