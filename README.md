# 🔍 SecureLens

**AI-powered code vulnerability reviewer with CI/CD integration**

[![CI](https://github.com/Alisid07/securelens/actions/workflows/ci.yml/badge.svg)](https://github.com/Alisid07/securelens/actions)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

SecureLens combines a fast static rule engine with an LLM review layer to surface security vulnerabilities in Python codebases. It ships as a CLI tool, a REST API, and a CI/CD gate — and the LLM backend is fully swappable (OpenAI, Anthropic, or the built-in offline stub).

---

## Features

- **10 built-in security rules** covering OWASP Top 10 patterns (hardcoded secrets, SQL injection, insecure deserialization, weak hashing, and more)
- **LLM review layer** — pluggable architecture; swap in OpenAI GPT-4, Anthropic Claude, or run offline with the mock stub
- **Three report formats** — JSON (CI-friendly), Markdown (PR comments), SARIF (GitHub Advanced Security)
- **FastAPI web service** — scan code snippets via REST API
- **CI/CD gate** — `--fail-on HIGH` exits with code 1 to block deployments
- **Zero required dependencies** — core engine is pure Python stdlib; web/LLM extras are optional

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

---

## Project Structure

```
securelens/
├── securelens/                 # Core Python package
│   ├── __init__.py             # Package metadata
│   ├── scanner.py              # Static rules + Scanner engine + LLMClient protocol
│   ├── reporter.py             # JSON / Markdown / SARIF report generation
│   ├── cli.py                  # Command-line interface (python -m securelens)
│   ├── api.py                  # FastAPI REST API service
│   └── __main__.py             # Entrypoint for module execution
│
├── tests/
│   └── test_scanner.py         # Pytest suite (25 tests)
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
pip install pytest
pytest tests/ -v
```

---

## 🎯 Live Demo (Local)

Frontend UI:
frontend/index.html

API Docs:
http://127.0.0.1:8000/docs

## 📸 UI Preview

<img width="1137" height="972" alt="image" src="https://github.com/user-attachments/assets/e428b12f-9dac-4244-8fcf-153b19b3a314" />

## Roadmap

- [ ] JavaScript / TypeScript rule engine
- [ ] Dependency vulnerability scanning (CVE database lookup)
- [ ] GitHub PR comment integration
- [ ] VS Code extension
- [ ] Support for Anthropic Claude as LLM backend
- [ ] Custom rule definition via YAML config

---

## License

MIT — see [LICENSE](LICENSE) for details.
