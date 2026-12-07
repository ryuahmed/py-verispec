# py-verispec

A multi-stage Python static analysis, isolated sandbox fuzzing, and LLM-assisted semantic repair pipeline. `py-verispec` audits Python source files for structural anti-patterns, runtime exceptions, and side effects, then proposes, verifies, and exports safe code fixes without mutating original source files.

## Why py-verispec?

Pure LLM code reviewers are non-deterministic, consume unnecessary tokens on obvious syntax issues, and frequently produce false positives. Pure static analyzers catch structural anti-patterns reliably but miss deeper semantic logic bugs.

`py-verispec` bridges both approaches as a sequential verification funnel: deterministic AST and dynamic runtime gates filter structural and crash bugs first, passing clean context to a schema-constrained LLM for deep semantic review.

## Architecture & Pipeline

`py-verispec` processes each target file through a sequential, three-stage verification pipeline:

```text
Target Python File
       │
       ▼
┌─────────────────────────────────────────┐
│ Stage 1: Static AST Analysis            │  Detects syntax errors, bare excepts,
│ (src/auditor/ast_stage/)                │  mutable defaults, unsafe calls & side effects
└──────────────────┬──────────────────────┘
                   │ Quarantines side-effect functions
                   ▼
┌─────────────────────────────────────────┐
│ Stage 2: Subprocess Sandbox Fuzzing     │  Executes pure functions in an isolated
│ (src/auditor/sandbox_stage/)            │  subprocess to catch runtime crashes
└──────────────────┬──────────────────────┘
                   │ Routes flagged functions (Strategy A)
                   ▼
┌─────────────────────────────────────────┐
│ Stage 3: LLM Semantic Review & Verify   │  1. Builds function-scoped prompts
│ (src/auditor/llm_stage/)                │  2. Queries Gemini with rate-limit fallback
│                                         │  3. Locks function signature & AST syntax
│                                         │  4. Re-runs Stage 1 & 2 on spliced AST
└──────────────────┬──────────────────────┘
                   │
                   ▼
   AuditReport (JSON) + export/<file>.py
```

## Project Structure

```text
py-verispec/
├── src/
│   └── auditor/
│       ├── ast_stage/        # Stage 1: AST rule visitors & side-effect quarantine
│       ├── sandbox_stage/    # Stage 2: Isolated subprocess execution & crash detection
│       ├── llm_stage/        # Stage 3: Prompt builder, Gemini gateway & patch verifier
│       ├── base.py           # Abstract analyzer interface
│       ├── models.py         # Pydantic schemas (AuditContext, Finding, AuditReport)
│       ├── loader.py         # Source file ingestion
│       ├── processor.py      # Pipeline orchestrator
│       ├── exporter.py       # Report & patched source output handling
│       └── main.py           # CLI entry point
├── tests/
│   └── fixtures/             # Test cases (bare except, mutable default, side effects, etc.)
├── export/                   # Verified patched Python outputs (git-ignored)
├── logs/                     # Token usage telemetry in JSONL format (git-ignored)
├── config.env                # Example environment configuration
└── pyproject.toml            # Package metadata & dependencies
```

## Installation

```bash
git clone https://github.com/<your-username>/py-verispec.git
cd py-verispec
python -m venv .venv
source .venv/bin/activate      # On Windows: .venv\Scripts\activate
pip install -e .
```

## Configuration

Copy `config.env` to `.env` and add your Gemini API key:

```bash
cp config.env .env
```

```env
GEMINI_API_KEY=your_api_key_here
GEMINI_MODEL=gemini-2.5-flash
```

## Running an Audit

```bash
python -m auditor.main tests/fixtures/case_bare_except.py
```