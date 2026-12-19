# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | Yes       |

Older versions are not supported. Please upgrade to the latest release.

---

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

If you discover a security bug in SecureLens, please report it privately so we
can address it before disclosure.

### How to report

1. Email **ali10sarmad@gmail.com** with the subject line:
   `[SecureLens] Security Vulnerability Report`
2. Include:
   - A description of the vulnerability and its potential impact
   - Steps to reproduce (a minimal proof-of-concept is ideal)
   - Any relevant environment details (Python version, OS, SecureLens version)

We will acknowledge your report within **48 hours** and aim to release a fix
within **14 days** for critical issues.

### Coordinated disclosure

We follow a coordinated disclosure model. Please allow us a reasonable
remediation window before publishing any details publicly. We are happy to
credit you in the release notes if you wish.

---

## Security Design Notes

### No network access by default

SecureLens' deterministic scanner is entirely offline. Selecting a provider with
`SECURELENS_LLM_PROVIDER` does not itself transmit source code. Source and nearby
context are sent to the selected provider only when a caller explicitly requests
an LLM operation, such as CLI `--verify-findings` or API `verify_findings: true`.
Programmatic callers also explicitly opt in by passing an external client and
setting `verify_findings=True` (or `use_llm=True` for a narrative review).

### LLM data handling

When an LLM backend is enabled, the source code under scan and the static
findings are sent to the chosen provider's API. Review the relevant provider's
data-handling policy before scanning confidential code:

- Anthropic: https://www.anthropic.com/legal/privacy
- OpenAI:    https://openai.com/policies/privacy-policy

Keep verification disabled for sensitive repositories unless your organization's
data-handling requirements permit the configured provider. The default provider
is the offline mock, which returns `Uncertain` and does not claim semantic
verification.

### API key storage

API keys are read from environment variables or a `.env` file. The `.env` file
must never be committed to version control. The project's `.gitignore` excludes
`.env` by default.

### Rule YAML loading

Rules loaded from YAML use `yaml.safe_load`; arbitrary Python objects cannot be
instantiated through rule files.

---

## Scope

The following are in scope for security reports:

- Command injection via crafted filenames or scan targets
- Path traversal in file-scanning logic
- Remote code execution via crafted YAML rule files
- Information disclosure of scanned code to unintended parties
- Dependency vulnerabilities with a realistic exploit path in SecureLens

Out of scope:

- Vulnerabilities in LLM provider APIs (report those upstream)
- Denial-of-service via extremely large files (mitigated by `SECURELENS_MAX_FILE_SIZE`)
- Social-engineering attacks
