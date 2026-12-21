# Contributing to SecureLens

Thank you for your interest in contributing!
This document describes how to set up a development environment, run the test
suite, write new security rules, and submit a pull request.

---

## Table of Contents

1. [Development Setup](#development-setup)
2. [Project Layout](#project-layout)
3. [Running Tests](#running-tests)
4. [Writing a New Rule](#writing-a-new-rule)
5. [Adding an LLM Backend](#adding-an-llm-backend)
6. [Code Style](#code-style)
7. [Pull Request Guidelines](#pull-request-guidelines)
8. [Reporting Bugs](#reporting-bugs)

---

## Development Setup

```bash
# 1. Fork and clone
git clone https://github.com/Alisid07/securelens.git
cd securelens

# 2. Create a virtual environment
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate

# 3. Install in editable mode with all dev extras
pip install -e ".[dev,anthropic,openai,web]"

# 4. Copy the environment template
cp .env.example .env   # then fill in any keys you need
```

---

## Project Layout

```
securelens/
├── config.py                   # Settings (env-var backed)
├── exceptions.py               # Typed exception hierarchy
├── scanner.py                  # Rules (PY001–PY010), models and the Scanner
├── reporter.py                 # JSON / Markdown / SARIF / HTML report generators
├── benchmark.py                # Offline labeled benchmark (precision, recall, F1)
├── cli.py                      # Command-line interface
├── api.py                      # FastAPI service
├── data/benchmark_cases.json   # Synthetic labeled benchmark cases
└── llm/
    ├── base.py                 # LLMClient / FindingVerifier protocols
    ├── verification.py         # Prompt and strict response validation
    ├── mock_client.py          # Offline stub
    ├── anthropic_client.py     # Anthropic Claude backend
    └── openai_client.py        # OpenAI backend
benchmarks/
└── compare_bandit.py           # Same benchmark cases, scored for Bandit
```

The scanner is Python-only and rule-based (one regex per rule, applied line by
line). JavaScript/TypeScript support and AST-based checks are on the roadmap,
not implemented.

---

## Running Tests

```bash
# All tests with coverage
pytest --cov=securelens --cov-report=term-missing

# Specific test file
pytest tests/test_scanner.py -v

# Linting
ruff check securelens tests

# Type-checking
mypy securelens
```

The test suite must pass on Python 3.10, 3.11, and 3.12 before a PR is merged.

---

## Writing a New Rule

Rules live in `PYTHON_RULES` in `securelens/scanner.py`. Add a `Rule` with the
next free ID:

```python
Rule(
    rule_id="PY011",
    title="My New Rule",
    severity=Severity.HIGH,
    cwe="CWE-XXX",
    pattern=re.compile(r"regex_pattern_here"),
    description="What risk this detects and why it matters.",
    suggestion="How to fix the issue.",
),
```

Then:

1. Add at least one vulnerable and one safe case for the rule to
   `securelens/data/benchmark_cases.json`, and label the expected rule IDs.
2. Run `python -m securelens benchmark` and check the rule's precision and
   recall before and after.
3. Run `python -m securelens rules` to confirm it is listed.

---

## Adding an LLM Backend

1. Create `securelens/llm/<provider>_client.py` with a class that satisfies the
   `LLMClient` protocol (implements `review(code, static_findings) -> str`).
   For structured verification, also implement `verify_findings(...)` and use
   `securelens.llm.verification.parse_verification_response()` so every static
   finding receives a validated result.
2. Add a branch to `create_llm_client()` in `securelens/llm/__init__.py`.
3. Add the provider SDK as an optional extra in `pyproject.toml`.
4. Document the new `SECURELENS_LLM_PROVIDER` value in `.env.example`.

---

## Code Style

- **Formatter / linter**: [Ruff](https://docs.astral.sh/ruff/) (`ruff check --fix`)
- **Type hints**: required for all public functions and methods
- **Docstrings**: one-line summary only for public symbols; skip for private helpers
- **Comments**: only when the _why_ is non-obvious
- **No new dependencies** in the core package without discussion; keep optional extras in `pyproject.toml`

---

## Pull Request Guidelines

1. Branch from `main` with a descriptive name: `feat/py013-command-injection`,
   `fix/html-report-escaping`, etc.
2. Keep PRs focused — one logical change per PR.
3. Add or update tests; coverage must not drop.
4. Run `ruff check` and `mypy` locally before pushing.
5. Reference any related issue in the PR description.
6. Update `CHANGELOG.md` under `[Unreleased]`.

---

## Reporting Bugs

Please open an issue at
[github.com/Alisid07/securelens/issues](https://github.com/Alisid07/securelens/issues)
and include:

- SecureLens version (`pip show securelens`)
- Python version (`python --version`)
- Minimal code sample that triggers the bug
- Expected vs. actual output
