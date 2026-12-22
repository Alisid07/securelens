# Changelog

All notable changes to SecureLens are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added
- Dependency-free Python AST scanning for source-to-sink paths involving SQL,
  shell commands, filesystem paths, outbound requests, and unsafe deserialization.
- Finding confidence metadata and same-file/rule/line duplicate suppression.
- Python AST regression tests for vulnerable flows, safe examples, comments,
  string literals, source locations, stable IDs, and invalid syntax fallback.

- Seven labelled benchmark cases for source-to-sink rules (two-step SQL, path
  traversal, SSRF, and four safe counterparts); the benchmark now covers all 12
  rules.

### Changed
- Function parameters are no longer treated as untrusted. Only request data,
  `input()` and stdin are sources. The earlier behaviour reported ordinary
  helpers (`def load(path): open(path)`) and added four false alarms on
  SecureLens and six popular libraries; it now adds none.
- Existing 10 regex rules are unchanged.
- JavaScript/TypeScript scanning is deferred to a separate change.

## [0.2.0] — 2026-12-22

### Added
- Offline labeled benchmark (`securelens benchmark`): precision, recall, F1 and
  false-positive rate overall and per rule, on 22 synthetic cases.
- `benchmarks/compare_bandit.py`: scores Bandit on the same cases and mapping,
  for a like-for-like comparison.
- `SECURELENS_MAX_FILE_SIZE` is now enforced: oversized files and API snippets
  are rejected (CLI exit code 2, HTTP 413), and oversized files in a directory
  scan are skipped with a warning instead of being read.
- Opt-in structured verification for static findings with evidence, confidence,
  remediation, and Supported / Likely false positive / Uncertain statuses.
- Offline uncertainty-only verifier and labeled static-versus-verification
  benchmark metrics.
- `securelens/config.py` — `Settings` dataclass backed by environment variables;
  `get_settings()` / `reset_settings()` helpers.
- `securelens/exceptions.py` — typed exception hierarchy:
  `SecureLensError`, `FileTooLargeError`, `LLMTimeoutError`,
  `LLMProviderError`, `LLMVerificationError`.
- `securelens/llm/` package — pluggable LLM backend architecture:
  - `base.py` — `LLMClient` Protocol.
  - `mock_client.py` — deterministic offline stub (no API key required).
  - `anthropic_client.py` — Anthropic Claude backend with exponential-backoff retry.
  - `openai_client.py` — OpenAI ChatCompletion backend with exponential-backoff retry.
  - `__init__.py` — `create_llm_client()` factory that reads `SECURELENS_LLM_PROVIDER`.
- `reporter.generate_html()` — standalone HTML report with embedded CSS,
  summary cards, per-file findings, colour-coded severity badges, and AI review.
- `.env.example` — template for all supported environment variables.
- `.github/dependabot.yml` — automated dependency updates for pip and GitHub Actions.

### Changed
- Rules now run on a view of the code with comments blanked and plain string
  contents masked (`_code_view`), so text that only mentions a risky call is no
  longer reported. Line numbers are unchanged. On the self-scan, findings went
  from 10 to 1.
- PY002 (SQL injection) now flags queries built with `%`, `+`, f-strings or
  `.format()` inside `execute()`/`executemany()`, and no longer flags `%s`
  placeholders in parameterised queries. String concatenation was previously
  missed.
- `reporter.ReportFormat` now includes `"html"` and `write_report()` dispatches
  to `generate_html()` for that format.
- Reports, SARIF output and `/health` use the package version instead of a
  hard-coded `0.1.0`.

### Removed
- Unused modules that were never called by the CLI, API or tests: a YAML rule
  loader, an AST/JavaScript scanner prototype, empty `storage`/`web` packages
  and a duplicate `frontend/frontend/index.html`. AST and JavaScript support
  remain on the roadmap.
- The `SECURELENS_RULES_DIR` setting, which nothing read.

---

## [0.1.0] — 2026-03-31

### Added
- Initial release with 10 Python static-analysis rules (PY001–PY010).
- JSON, Markdown, and SARIF report formats.
- Mock LLM client for offline use.
- CLI with `scan` and `rules` subcommands.
- `--fail-on` CI gate flag.
- GitHub Actions workflow for matrix testing on Python 3.10–3.12.

[Unreleased]: https://github.com/Alisid07/securelens/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/Alisid07/securelens/releases/tag/v0.2.0
[0.1.0]: https://github.com/Alisid07/securelens/commit/8af85e2
