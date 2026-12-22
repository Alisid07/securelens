# 🔍 SecureLens

**AI-powered code vulnerability reviewer with CI/CD integration**

[![CI](https://github.com/Alisid07/securelens/actions/workflows/ci.yml/badge.svg)](https://github.com/Alisid07/securelens/actions)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

SecureLens combines a fast static rule engine with an LLM review layer to surface security vulnerabilities in Python codebases. It ships as a CLI tool, a REST API, and a CI/CD gate — and the LLM backend is fully swappable (OpenAI, Anthropic, or the built-in offline stub).

---

## Features

- **Python static analysis** combines the existing 10 regex rules with stdlib AST checks for tainted SQL, command, path, network-request, and deserialization sinks
- **LLM review layer** — pluggable architecture; swap in OpenAI GPT-4, Anthropic Claude, or run offline with the mock stub
- **Three report formats** — JSON (CI-friendly), Markdown (PR comments), SARIF (GitHub Advanced Security)
- **FastAPI web service** — scan code snippets via REST API
- **CI/CD gate** — `--fail-on HIGH` exits with code 1 to block deployments
- **Zero required dependencies** — core engine is pure Python stdlib; web/LLM extras are optional

AST source-to-sink tracking is intentionally intraprocedural and conservative.
Sources are web-request data (`request.args`, `request.form`, `request.data`, …),
`input()` and `sys.stdin`; function parameters are **not** treated as untrusted,
so ordinary helpers such as `def load(path): open(path)` are not reported. It does
not model sanitizers, aliases across complex control flow, interprocedural calls,
or framework-specific trust boundaries. Findings have stable file/rule/line IDs
and include a confidence value; confidence is heuristic metadata, not a
probability or a security guarantee. JavaScript and TypeScript scanning are not
included.

---

## Quick Start

```bash
git clone https://github.com/Alisid07/securelens.git
cd securelens

# Scan a single file
python -m securelens scan examples/example_vulnerable.py

# Scan a directory
python -m securelens scan ./src

# Output a Markdown report
python -m securelens scan ./src --format markdown --output report.md

# Output SARIF for GitHub code scanning
python -m securelens scan ./src --format sarif --output results.sarif

# Block CI if any CRITICAL or HIGH findings exist
python -m securelens scan ./src --fail-on HIGH
```

---

## Example Output

```
SecureLens — Scan Complete
──────────────────────────────────────────────────
  Files scanned      : 1
  Vulnerabilities    : 10
  Total risk score   : 67

  examples/example_vulnerable.py  [FAIL]  score=67
    [CRITICAL]  L6   Hardcoded Secret  (PY001)
               → Use environment variables or a secrets manager
    [HIGH]      L14  Shell Injection via os.system  (PY003)
               → Use subprocess.run() with shell=False
    [HIGH]      L20  SQL Injection Risk  (PY002)
               → Use parameterised queries
    [HIGH]      L25  eval() Usage  (PY005)
               → Replace eval() with ast.literal_eval()
    ...

    🤖 AI: The code contains 10 static finding(s). The most critical
           concern is Hardcoded Secret. Recommend applying the
           principle of least privilege and validating all external
           inputs before processing.
──────────────────────────────────────────────────
```

---

## Architecture

```
┌─────────────────────────────────────────────────┐
│                  SecureLens                      │
│                                                  │
│  ┌──────────┐    ┌──────────────────────────┐   │
│  │   CLI    │    │       FastAPI REST        │   │
│  │  (cli.py)│    │        (api.py)           │   │
│  └────┬─────┘    └────────────┬─────────────┘   │
│       │                       │                  │
│       └──────────┬────────────┘                  │
│                  ▼                               │
│         ┌────────────────┐                       │
│         │   Scanner      │                       │
│         │  (scanner.py)  │                       │
│         └───┬────────────┘                       │
│             │                                    │
│     ┌───────┴────────┐                           │
│     ▼                ▼                           │
│  Static Rules    LLM Client                      │
│  (10 regex       (MockLLMClient / OpenAI /       │
│   rules)          Anthropic — swappable)         │
│                                                  │
│         ┌────────────────┐                       │
│         │   Reporter     │                       │
│         │ JSON│MD│SARIF  │                       │
│         └────────────────┘                       │
└─────────────────────────────────────────────────┘
```

---

## Plugging in a Real LLM

The `LLMClient` protocol supports narrative review, while provider clients also
implement structured finding verification. Source is not sent to an external
provider unless you explicitly request an LLM operation. Select a provider and
invoke verification explicitly:

```python
# openai_client.py
import openai
from securelens.scanner import Vulnerability

class OpenAIClient:
    def __init__(self, model: str = "gpt-4o"):
        self.client = openai.OpenAI()
        self.model = model

    def review(self, code: str, findings: list[Vulnerability]) -> str:
        finding_summary = "\n".join(
            f"- {v.severity.value} [{v.rule_id}] {v.title} at line {v.line}"
            for v in findings
        )
        prompt = (
            f"You are a security engineer. Review this Python code for vulnerabilities.\n\n"
            f"Static analysis already found:\n{finding_summary}\n\n"
            f"Code:\n```python\n{code[:3000]}\n```\n\n"
            f"Provide a concise security assessment and recommended actions."
        )
        response = self.client.chat.completions.create(
            model=self.model,
            messages=[{"role": "user", "content": prompt}],
            max_tokens=400,
        )
        return response.choices[0].message.content

# Explicit opt-in; source code and nearby context are sent to the configured provider.
from securelens.scanner import Scanner
from securelens.llm import create_llm_client

scanner = Scanner(llm_client=create_llm_client())
result = scanner.scan_file(Path("app.py"), verify_findings=True)
```

Verification returns one structured result per static finding with a stable
finding ID, category, severity, confidence, evidence, status, explanation, and
remediation. Statuses are `Supported`, `Likely false positive`, and `Uncertain`.
Static findings remain present in scan results regardless of verification status;
verification is advisory and never changes the static risk score or CI gate.

CLI verification is opt-in:

```bash
SECURELENS_LLM_PROVIDER=openai securelens scan ./src --verify-findings
```

By default the scanner runs deterministically offline and does not transmit
source code. `SECURELENS_LLM_PROVIDER` only chooses a backend; `--verify-findings`
is the explicit opt-in for source transmission. The mock provider returns
`Uncertain` rather than pretending to perform semantic analysis.

---

## Web API

```bash
pip install securelens[web]
uvicorn securelens.api:app --reload --port 8000
```

Cross-origin browser requests are disabled by default. To allow a trusted
frontend, set `SECURELENS_CORS_ORIGINS` to a comma-separated list of exact
origins (for example, `https://app.example.com`). Do not use `*` for a
deployed service.

```bash
curl -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{
    "code": "password = \"secret123\"\neval(user_input)",
    "filename": "app.py",
    "verify_findings": true
  }'
```

Response:
```json
{
  "file": "app.py",
  "language": "python",
  "risk_score": 17,
  "passed": false,
  "vulnerabilities": [
    {
      "rule_id": "PY001",
      "title": "Hardcoded Secret",
      "severity": "CRITICAL",
      "line": 1,
      "cwe": "CWE-798",
      ...
    }
  ],
  "llm_summary": "",
  "verification_results": [
    {
      "finding_id": "computed-finding-id",
      "vulnerability_category": "eval() Usage",
      "severity": "HIGH",
      "confidence": 0.8,
      "evidence": ["eval is called with user_input"],
      "verification_status": "Supported",
      "explanation": "The expression reaches eval without validation.",
      "recommended_remediation": "Replace eval with a safe parser."
    }
  ]
}
```

`verify_findings` defaults to `false`. Setting it to `true` is explicit consent
for this request to use the provider configured by `SECURELENS_LLM_PROVIDER`.
The verifier receives the finding and a bounded five-line context on either side.

---

## CI/CD Integration

Add to your GitHub Actions workflow:

```yaml
- name: SecureLens security scan
  run: |
    python -m securelens scan ./src --format sarif --output results.sarif
    python -m securelens scan ./src --fail-on HIGH

- name: Upload to GitHub Security tab
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

---

## Reproducible Rule Benchmark

Run the built-in synthetic benchmark locally:

```bash
python -m securelens benchmark
python -m securelens benchmark --format json --output benchmark-results.json
```

The versioned dataset in `securelens/data/benchmark_cases.json` labels vulnerable and safe
snippets. The report includes precision, recall, F1, false-positive rate,
per-rule counts, and elapsed scan time. CI runs the same benchmark as a
regression smoke check. These examples are intentionally small and synthetic;
their scores are not representative of real-world detection accuracy and should
not be presented as such.

The report compares static-only detections with an AI-assisted verification
projection. Only `Likely false positive` decisions with at least 80% model
confidence are excluded from the projection; `Uncertain` and lower-confidence
findings remain counted. Original static findings are never removed from the
scan result. The default offline mock reports `Uncertain` for every finding, so
equal default metrics are expected and do not measure real model performance.
Use `--verify-findings` to explicitly send these synthetic snippets to the
configured provider; record the provider/model when comparing results.

The corpus is synthetic, maintained by SecureLens, and licensed under the
project's MIT license; it does not contain a third-party benchmark dataset.
Ground-truth labels are rule IDs expected in each snippet, so the benchmark
measures this static ruleset's behavior on those cases rather than general
vulnerability detection quality.

### Compared with Bandit

`benchmarks/compare_bandit.py` runs [Bandit](https://github.com/PyCQA/bandit),
the standard open-source Python security linter, on the same cases with the same
per-rule scoring. Bandit findings are translated to SecureLens rule IDs by an
explicit mapping in the script (for example `B307 → PY005`). Bandit is run on the
snippets as they are and again with the imports a real file would have, because
some Bandit checks only fire when the module is imported.

```bash
pip install bandit
python benchmarks/compare_bandit.py          # Markdown table
python benchmarks/compare_bandit.py --json   # machine-readable
```

Result with Bandit 1.9.4 (29 cases, 12 rules, 348 rule labels):

| Tool | Precision | Recall | False alarms | Misses |
|---|---|---|---|---|
| SecureLens (regex + AST) | 100% | 100% | 0 | 0 |
| Bandit, snippets as-is | 100% | 76.9% | 0 | 3 |
| Bandit, with imports | 100% | 84.6% | 0 | 2 |

On the original 22 cases and 10 regex rules both tools score 100%; SecureLens
0.1.x scored 71.4% precision there (4 false alarms) before comment/string
masking. Bandit's remaining misses are the path-traversal (PY011) and SSRF
(PY012) cases, where the input reaches `open()` or `requests.get()` through a
variable: Bandit has no data-flow rule for those. It does catch the two-step SQL
case, through B608 on the line that builds the query.

What this does and does not show:

- The first comparison exposed that all four SecureLens false alarms were text
  inside comments or strings, which Bandit (being AST-based) never reports. That
  led to the change in 0.2.0: rules now run on a view of the code with comments
  blanked and plain string contents masked, and the SQL rule now flags queries
  *built* with `%`, `+`, f-strings or `.format()` instead of any `%s` placeholder.
- The fix was written after seeing these cases, so this corpus no longer tests it
  independently. `tests/test_code_view.py` checks it on different examples, and on
  SecureLens's own source the self-scan went from 10 findings (9 of them rule
  descriptions) to 1 real one.
- The 7 source-to-sink cases (3 vulnerable, 4 safe) were written by this project
  after the AST scanner existed, so they show intended behaviour, not independent
  accuracy. On real code the check is different: on six popular libraries
  (requests, flask, werkzeug, jinja2, fastapi, httpx) and on SecureLens itself,
  the AST rules add no findings, after an earlier version that treated function
  parameters as untrusted added four false alarms there.
- Matching Bandit on these patterns does not make SecureLens a Bandit replacement:
  Bandit has far more checks. A larger, independently labelled corpus is tracked
  in [#11](https://github.com/Alisid07/securelens/issues/11).

### Known limitations

- A query built in a variable and executed later is detected only when the data
  comes from a recognised source (request, `input()`, stdin) in the same function.
  Data passed in through parameters or across functions is not tracked.
- `except Exception:` followed by `pass` on the next line is not detected (the
  PY008 rule is line-based).
- A method that shares a risky name is still reported, for example PyTorch's
  `model.eval()` for PY005. The opt-in verification layer is meant to label such
  findings, and the benchmark measures whether it does.

---

## Built-in Rules

| ID    | Severity | CWE      | Description                          |
|-------|----------|----------|--------------------------------------|
| PY001 | CRITICAL | CWE-798  | Hardcoded credentials/secrets        |
| PY002 | HIGH     | CWE-89   | SQL injection via string formatting  |
| PY003 | HIGH     | CWE-78   | Shell injection via `os.system()`    |
| PY004 | HIGH     | CWE-502  | Unsafe deserialization (`pickle`)    |
| PY005 | HIGH     | CWE-95   | Arbitrary code execution (`eval()`)  |
| PY006 | MEDIUM   | CWE-327  | Broken cryptography (MD5, SHA-1)     |
| PY007 | MEDIUM   | CWE-215  | Debug mode enabled in production     |
| PY009 | MEDIUM   | CWE-338  | Insecure randomness (`random`)       |
| PY010 | HIGH     | CWE-295  | SSL verification disabled            |
| PY008 | LOW      | CWE-390  | Broad exception suppression          |
| PY011 | HIGH     | CWE-22   | Path traversal (request data → file path, AST) |
| PY012 | HIGH     | CWE-918  | SSRF (request data → outbound URL, AST) |

---

## Project Structure

```
securelens/
├── securelens/                 # Core Python package
│   ├── __init__.py             # Package metadata
│   ├── scanner.py              # Static rules + Scanner engine + LLMClient protocol
│   ├── reporter.py             # JSON / Markdown / SARIF / HTML report generation
│   ├── benchmark.py            # Labeled benchmark: precision, recall, F1
│   ├── config.py               # Settings from environment variables
│   ├── cli.py                  # Command-line interface (python -m securelens)
│   ├── api.py                  # FastAPI REST API service
│   ├── data/                   # Synthetic labeled benchmark cases
│   └── llm/                    # Mock, OpenAI and Anthropic clients + verification
│
├── benchmarks/
│   └── compare_bandit.py       # Same cases, scored for Bandit
│
├── tests/                      # Pytest suite (103 tests)
│
├── examples/
│   ├── example_vulnerable.py   # Insecure demo file for scanning
│   └── example_safe.py         # Secure refactored version
│
├── .github/
│   └── workflows/
│       └── ci.yml              # CI pipeline: lint, tests, self-scan, SARIF upload
│
├── pyproject.toml              # Build system, dependencies, metadata
└── README.md                   # Documentation + usage + architecture diagrams

```

---

## Running Tests

```bash
pip install -e ".[dev,web]"
pytest tests/ -v
```

Files larger than `SECURELENS_MAX_FILE_SIZE` (default 1 MiB) are rejected:
the CLI exits with code 2 for a single file, skips them with a warning in a
directory scan, and the API returns HTTP 413.

---

## 🎯 Live Demo (Local)

```bash
pip install -e ".[web]"
uvicorn securelens.api:app --port 8000
```

- Demo page: http://127.0.0.1:8000/ui (served by the API, so it works with CORS disabled)
- API docs: http://127.0.0.1:8000/docs

## 📸 UI Preview

<img width="1137" height="972" alt="image" src="https://github.com/user-attachments/assets/e428b12f-9dac-4244-8fcf-153b19b3a314" />

## Roadmap

- [ ] AST-based Python analysis (data flow from input to sink)
- [ ] JavaScript / TypeScript rule engine
- [ ] Dependency vulnerability scanning (CVE database lookup)
- [ ] GitHub PR comment integration
- [ ] VS Code extension
- [x] Support for Anthropic Claude and OpenAI as LLM backends
- [ ] Custom rule definition via YAML config

---

## License

MIT — see [LICENSE](LICENSE) for details.
