"""
SecureLens Scanner — Core vulnerability detection engine.

Combines static pattern analysis with an LLM review layer.
The LLM client is swappable: plug in OpenAI, Anthropic, or any
compatible provider via the LLMClient protocol.
"""

from __future__ import annotations

import hashlib
import io
import math
import re
import tokenize
import ast
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Protocol, runtime_checkable

from securelens.config import get_settings
from securelens.exceptions import FileTooLargeError, LLMVerificationError


# ─────────────────────────────────────────────
# Data models
# ─────────────────────────────────────────────

class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"


SEVERITY_SCORE = {
    Severity.CRITICAL: 10,
    Severity.HIGH:      7,
    Severity.MEDIUM:    4,
    Severity.LOW:       2,
    Severity.INFO:      0,
}


@dataclass
class Vulnerability:
    rule_id:     str
    title:       str
    description: str
    severity:    Severity
    file:        str
    line:        int
    snippet:     str
    suggestion:  str
    cwe:         str = ""
    confidence:  float = 0.85

    def __post_init__(self) -> None:
        if (
            isinstance(self.confidence, bool)
            or not isinstance(self.confidence, (int, float))
            or not 0 <= self.confidence <= 1
            or not math.isfinite(self.confidence)
        ):
            raise ValueError("Finding confidence must be a finite value from 0 to 1.")

    @property
    def finding_id(self) -> str:
        identity = f"{self.file}\0{self.rule_id}\0{self.line}".encode("utf-8")
        return hashlib.sha256(identity).hexdigest()[:16]

    def to_dict(self) -> dict:
        return {
            "finding_id":  self.finding_id,
            "rule_id":     self.rule_id,
            "title":       self.title,
            "description": self.description,
            "severity":    self.severity.value,
            "file":        self.file,
            "line":        self.line,
            "snippet":     self.snippet,
            "suggestion":  self.suggestion,
            "cwe":         self.cwe,
            "confidence":  self.confidence,
        }


class VerificationStatus(str, Enum):
    SUPPORTED = "Supported"
    LIKELY_FALSE_POSITIVE = "Likely false positive"
    UNCERTAIN = "Uncertain"


@dataclass
class VerificationResult:
    finding_id: str
    vulnerability_category: str
    severity: Severity
    confidence: float
    evidence: list[str]
    verification_status: VerificationStatus
    explanation: str
    recommended_remediation: str

    def __post_init__(self) -> None:
        if (
            not isinstance(self.finding_id, str)
            or not self.finding_id
            or not isinstance(self.vulnerability_category, str)
            or not self.vulnerability_category
        ):
            raise ValueError("Verification results require a finding ID and category.")
        if (
            isinstance(self.confidence, bool)
            or not isinstance(self.confidence, (int, float))
            or not 0 <= self.confidence <= 1
            or not math.isfinite(self.confidence)
        ):
            raise ValueError("Verification confidence must be a finite value from 0 to 1.")
        if not isinstance(self.verification_status, VerificationStatus):
            raise ValueError("Verification status must be a supported VerificationStatus.")
        if not isinstance(self.severity, Severity):
            raise ValueError("Verification severity must be a Severity.")
        if (
            not isinstance(self.evidence, list)
            or not self.evidence
            or any(not isinstance(item, str) or not item.strip() for item in self.evidence)
        ):
            raise ValueError("Verification evidence must be a non-empty list of text.")
        if (
            not isinstance(self.explanation, str)
            or not self.explanation.strip()
            or not isinstance(self.recommended_remediation, str)
            or not self.recommended_remediation.strip()
        ):
            raise ValueError("Verification explanation and remediation must be non-empty.")

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "vulnerability_category": self.vulnerability_category,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "verification_status": self.verification_status.value,
            "explanation": self.explanation,
            "recommended_remediation": self.recommended_remediation,
        }


@dataclass
class ScanResult:
    file:            str
    language:        str
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    llm_summary:     str = ""
    scan_time_ms:    float = 0.0
    verification_results: list[VerificationResult] = field(default_factory=list)

    @property
    def risk_score(self) -> int:
        return sum(SEVERITY_SCORE[v.severity] for v in self.vulnerabilities)

    @property
    def passed(self) -> bool:
        return not any(
            v.severity in (Severity.CRITICAL, Severity.HIGH)
            for v in self.vulnerabilities
        )

    def to_dict(self) -> dict:
        return {
            "file":            self.file,
            "language":        self.language,
            "risk_score":      self.risk_score,
            "passed":          self.passed,
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
            "llm_summary":     self.llm_summary,
            "scan_time_ms":    self.scan_time_ms,
            "verification_results": [v.to_dict() for v in self.verification_results],
        }


# ─────────────────────────────────────────────
# LLM client protocol (dependency-injection)
# ─────────────────────────────────────────────

@runtime_checkable
class LLMClient(Protocol):
    """Any object implementing `review` can be plugged in as the AI backend."""

    def review(self, code: str, static_findings: list[Vulnerability]) -> str:
        """Return a natural-language security analysis of the code."""
        ...


@runtime_checkable
class FindingVerifier(Protocol):
    """Optional structured reviewer for findings already produced by the scanner."""

    def verify_findings(
        self, code: str, static_findings: list[Vulnerability]
    ) -> list[VerificationResult]:
        """Return exactly one evidence-backed verification per static finding."""
        ...


class MockLLMClient:
    """
    Offline stub — simulates LLM responses without an API key.
    Replace with OpenAIClient or AnthropicClient for real reviews.
    """

    _TEMPLATES = [
        (
            "The code contains {n} static finding(s). The most critical concern is "
            "{top_issue}. Recommend applying the principle of least privilege and "
            "validating all external inputs before processing."
        ),
        (
            "Static analysis flagged {n} issue(s). {top_issue} poses the highest risk "
            "in this file. Consider a security-focused code review and automated "
            "dependency scanning as next steps."
        ),
        (
            "Review complete. {n} potential vulnerability/vulnerabilities detected. "
            "Priority action: address {top_issue}. Ensure secrets are never "
            "hard-coded and all SQL queries use parameterised statements."
        ),
    ]

    def review(self, code: str, static_findings: list[Vulnerability]) -> str:
        import hashlib
        import random

        seed = int(hashlib.md5(code[:64].encode()).hexdigest(), 16)
        rng = random.Random(seed)

        n = len(static_findings)
        top_issue = (
            static_findings[0].title if static_findings else "no issues detected"
        )
        template = rng.choice(self._TEMPLATES)
        return template.format(n=n, top_issue=top_issue)

    def verify_findings(
        self, code: str, static_findings: list[Vulnerability]
    ) -> list[VerificationResult]:
        return [
            VerificationResult(
                finding_id=finding.finding_id,
                vulnerability_category=finding.title,
                severity=finding.severity,
                confidence=0.5,
                evidence=[
                    f"Static rule {finding.rule_id} matched line {finding.line}; "
                    "the offline mock does not semantically confirm or reject it."
                ],
                verification_status=VerificationStatus.UNCERTAIN,
                explanation=(
                    "Offline mock verification is intentionally uncertain and does "
                    "not claim model-level security analysis."
                ),
                recommended_remediation=finding.suggestion,
            )
            for finding in static_findings
        ]

# ─────────────────────────────────────────────
# Static rule engine
# ─────────────────────────────────────────────

@dataclass
class Rule:
    rule_id:    str
    title:      str
    pattern:    re.Pattern | None
    severity:   Severity
    description: str
    suggestion: str
    cwe:        str = ""


PYTHON_RULES: list[Rule] = [
    Rule(
        rule_id="PY001",
        title="Hardcoded Secret",
        pattern=re.compile(
            r'(?i)(password|secret|api_key|token|passwd)\s*=\s*["\'][^"\']{4,}["\']'
        ),
        severity=Severity.CRITICAL,
        description="A credential or secret appears to be hardcoded in source code.",
        suggestion="Use environment variables or a secrets manager (e.g. AWS Secrets Manager, HashiCorp Vault).",
        cwe="CWE-798",
    ),
    Rule(
        rule_id="PY002",
        title="SQL Injection Risk",
        # Matched against code whose plain string contents are masked (see
        # _code_view), so a "%s" placeholder inside the query is not a finding;
        # building the query with %, +, f-strings or .format() is.
        pattern=re.compile(
            r'execute(?:many)?\s*\(\s*(?:'
            r'["\'][^"\']*["\']\s*[%+]'  # "..." % x   or   "..." + x
            r'|[fF]["\']'  # f"...{x}..."
            r'|["\'][^"\']*["\']\s*\.format\('  # "...".format(x)
            r')'
        ),
        severity=Severity.HIGH,
        description="The SQL passed to execute() is built with string formatting or concatenation.",
        suggestion="Use parameterised queries: cursor.execute('SELECT * FROM t WHERE id = %s', (user_id,))",
        cwe="CWE-89",
    ),
    Rule(
        rule_id="PY003",
        title="Shell Injection via os.system",
        pattern=re.compile(r'os\.system\s*\('),
        severity=Severity.HIGH,
        description="os.system() passes commands directly to the shell; user input can trigger injection.",
        suggestion="Use subprocess.run() with a list of arguments and shell=False.",
        cwe="CWE-78",
    ),
    Rule(
        rule_id="PY004",
        title="Unsafe Deserialization (pickle)",
        pattern=re.compile(r'\bpickle\.loads?\s*\('),
        severity=Severity.HIGH,
        description="pickle.load/loads can execute arbitrary code when loading untrusted data.",
        suggestion="Use JSON or a schema-validated format. If pickle is required, verify HMAC signatures.",
        cwe="CWE-502",
    ),
    Rule(
        rule_id="PY005",
        title="eval() Usage",
        pattern=re.compile(r'\beval\s*\('),
        severity=Severity.HIGH,
        description="eval() executes arbitrary Python code; dangerous with user-controlled input.",
        suggestion="Replace eval() with ast.literal_eval() for safe expression parsing.",
        cwe="CWE-95",
    ),
    Rule(
        rule_id="PY006",
        title="Insecure Hash (MD5/SHA1)",
        pattern=re.compile(r'hashlib\.(md5|sha1)\s*\('),
        severity=Severity.MEDIUM,
        description="MD5 and SHA-1 are cryptographically broken for security-sensitive contexts.",
        suggestion="Use hashlib.sha256() or hashlib.sha3_256() for security-relevant hashing.",
        cwe="CWE-327",
    ),
    Rule(
        rule_id="PY007",
        title="Debug Mode Enabled",
        pattern=re.compile(r'debug\s*=\s*True', re.IGNORECASE),
        severity=Severity.MEDIUM,
        description="Debug mode may expose stack traces and internal state to end users.",
        suggestion="Ensure debug=False in production; control via environment variable.",
        cwe="CWE-215",
    ),
    Rule(
        rule_id="PY008",
        title="Broad Exception Suppression",
        pattern=re.compile(r'except\s*:\s*pass|except\s+Exception\s*:\s*pass'),
        severity=Severity.LOW,
        description="Silently swallowing all exceptions hides bugs and security errors.",
        suggestion="Catch specific exception types and log them appropriately.",
        cwe="CWE-390",
    ),
    Rule(
        rule_id="PY009",
        title="Random Used for Security",
        pattern=re.compile(r'\brandom\.(random|randint|choice|shuffle)\s*\('),
        severity=Severity.MEDIUM,
        description="The random module is not cryptographically secure.",
        suggestion="Use secrets.token_hex() or secrets.choice() for security-sensitive randomness.",
        cwe="CWE-338",
    ),
    Rule(
        rule_id="PY010",
        title="SSL Verification Disabled",
        pattern=re.compile(r'verify\s*=\s*False'),
        severity=Severity.HIGH,
        description="Disabling SSL certificate verification exposes connections to MITM attacks.",
        suggestion="Remove verify=False. If using a custom CA, pass verify='/path/to/ca-bundle.crt'.",
        cwe="CWE-295",
    ),
    Rule(
        rule_id="PY011",
        title="Path Traversal",
        pattern=None,
        severity=Severity.HIGH,
        description="A caller-controlled path may escape an intended filesystem boundary.",
        suggestion="Resolve and validate paths against an allowed base directory, and reject traversal segments.",
        cwe="CWE-22",
    ),
    Rule(
        rule_id="PY012",
        title="Server-Side Request Forgery",
        pattern=None,
        severity=Severity.HIGH,
        description="A caller-controlled URL may cause the server to make unintended network requests.",
        suggestion="Allowlist destinations and validate schemes and resolved hosts before making requests.",
        cwe="CWE-918",
    ),
]

PYTHON_REGEX_RULES = [rule for rule in PYTHON_RULES if rule.pattern is not None]
PYTHON_AST_RULES = [rule for rule in PYTHON_RULES if rule.pattern is None]


# ─────────────────────────────────────────────
# Context-aware scanner adapters
# ─────────────────────────────────────────────

def _rule_by_id(rule_id: str) -> Rule | None:
    return next(
        (rule for rule in (*PYTHON_REGEX_RULES, *PYTHON_AST_RULES) if rule.rule_id == rule_id),
        None,
    )


def _finding(
    rule_id: str,
    filename: str,
    line: int,
    snippet: str,
    confidence: float,
) -> Vulnerability | None:
    rule = _rule_by_id(rule_id)
    if rule is None:
        return None
    return Vulnerability(
        rule_id=rule.rule_id,
        title=rule.title,
        description=rule.description,
        severity=rule.severity,
        file=filename,
        line=max(1, line),
        snippet=snippet.strip()[:120],
        suggestion=rule.suggestion,
        cwe=rule.cwe,
        confidence=confidence,
    )


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _root_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return _root_name(node.value)
    if isinstance(node, ast.Subscript):
        return _root_name(node.value)
    if isinstance(node, ast.Call):
        return _root_name(node.func)
    return ""


def _python_expression_tainted(node: ast.AST, tainted: set[str]) -> bool:
    if isinstance(node, ast.Name):
        return node.id in tainted
    if isinstance(node, ast.Attribute):
        root = _root_name(node)
        name = _call_name(node)
        return root in tainted or root == "request" or name.startswith("request.")
    if isinstance(node, ast.Subscript):
        return _root_name(node) in tainted or _root_name(node) == "request"
    if isinstance(node, ast.Call):
        name = _call_name(node.func)
        if name in {"input", "raw_input"} or name.startswith("request."):
            return True
        if name in {
            "request.get",
            "request.get_json",
            "request.form",
            "request.args",
            "request.json",
            "request.data",
            "request.cookies",
            "request.values",
            "sys.stdin.read",
        }:
            return True
        return any(
            _python_expression_tainted(value, tainted)
            for value in [*node.args, *(keyword.value for keyword in node.keywords)]
        )
    if isinstance(node, ast.FormattedValue):
        return _python_expression_tainted(node.value, tainted)
    if isinstance(node, ast.JoinedStr):
        return any(
            _python_expression_tainted(value, tainted)
            for value in node.values
            if isinstance(value, ast.FormattedValue)
        )
    if isinstance(node, (ast.BinOp, ast.BoolOp, ast.Compare)):
        children = ast.iter_child_nodes(node)
        return any(_python_expression_tainted(child, tainted) for child in children)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
        return any(_python_expression_tainted(child, tainted) for child in ast.iter_child_nodes(node))
    return False


class PythonASTScanner:
    """Dependency-free Python AST scanner with basic source-to-sink tracking."""

    language = "python"

    def scan(self, code: str, filename: str) -> list[Vulnerability]:
        try:
            tree = ast.parse(code, filename=filename)
        except (SyntaxError, ValueError):
            return []

        findings: list[Vulnerability] = []
        lines = code.splitlines()

        def snippet(line: int) -> str:
            return lines[line - 1] if 0 < line <= len(lines) else ""

        def add(rule_id: str, line: int, confidence: float = 0.95) -> None:
            finding = _finding(rule_id, filename, line, snippet(line), confidence)
            if finding is not None:
                findings.append(finding)

        def walk_statements(statements: list[ast.stmt], tainted: set[str]) -> None:
            for statement in statements:
                if isinstance(statement, ast.Assign):
                    value_tainted = _python_expression_tainted(statement.value, tainted)
                    for target in statement.targets:
                        if isinstance(target, ast.Name):
                            if value_tainted:
                                tainted.add(target.id)
                            else:
                                tainted.discard(target.id)
                            if isinstance(statement.value, ast.Constant):
                                if (
                                    isinstance(statement.value.value, str)
                                    and len(statement.value.value) >= 4
                                    and re.search(
                                        r"(password|secret|api[_-]?key|token|passwd)",
                                        target.id,
                                        re.IGNORECASE,
                                    )
                                ):
                                    add("PY001", statement.lineno)
                elif isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name):
                    if statement.value is not None:
                        value_tainted = _python_expression_tainted(statement.value, tainted)
                        if value_tainted:
                            tainted.add(statement.target.id)
                        else:
                            tainted.discard(statement.target.id)
                elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    # Parameters are not treated as untrusted: a helper such as
                    # `def load(path): open(path)` is not a vulnerability by itself.
                    # Only request/input/stdin data is a source (see
                    # _python_expression_tainted); taint from the enclosing scope
                    # is kept for closures.
                    walk_statements(statement.body, set(tainted))
                elif isinstance(statement, ast.If):
                    walk_statements(statement.body, set(tainted))
                    walk_statements(statement.orelse, set(tainted))
                elif isinstance(statement, (ast.For, ast.AsyncFor, ast.While)):
                    walk_statements(statement.body, set(tainted))
                    walk_statements(statement.orelse, set(tainted))
                elif isinstance(statement, (ast.With, ast.AsyncWith)):
                    walk_statements(statement.body, set(tainted))
                elif isinstance(statement, ast.Try):
                    walk_statements(statement.body, set(tainted))
                    for handler in statement.handlers:
                        walk_statements(handler.body, set(tainted))
                    walk_statements(statement.orelse, set(tainted))
                    walk_statements(statement.finalbody, set(tainted))

                for node in ast.walk(statement):
                    if not isinstance(node, ast.Call):
                        continue
                    name = _call_name(node.func)
                    args = node.args

                    if name.endswith(".execute") or name.endswith(".executemany"):
                        if args and _python_expression_tainted(args[0], tainted):
                            add("PY002", node.lineno)
                    elif name in {"os.system", "os.popen", "subprocess.run", "subprocess.call", "subprocess.Popen"}:
                        first_arg_tainted = bool(args and _python_expression_tainted(args[0], tainted))
                        shell_true = any(
                            isinstance(keyword.value, ast.Constant) and keyword.value.value is True
                            for keyword in node.keywords
                            if keyword.arg == "shell"
                        )
                        if name in {"os.system", "os.popen"} or (shell_true and first_arg_tainted):
                            add("PY003", node.lineno)
                    elif name in {"pickle.load", "pickle.loads"}:
                        if args and _python_expression_tainted(args[0], tainted):
                            add("PY004", node.lineno)
                    elif name in {"open", "send_file"}:
                        if args and _python_expression_tainted(args[0], tainted):
                            add("PY011", node.lineno)
                    elif name.endswith(".read_text") or name.endswith(".write_text"):
                        if isinstance(node.func, ast.Attribute) and _python_expression_tainted(node.func.value, tainted):
                            add("PY011", node.lineno)
                    elif name in {
                        "requests.get",
                        "requests.post",
                        "requests.put",
                        "requests.patch",
                        "requests.delete",
                        "urllib.request.urlopen",
                        "httpx.get",
                        "httpx.post",
                    }:
                        if args and _python_expression_tainted(args[0], tainted):
                            add("PY012", node.lineno)

        walk_statements(tree.body, set())
        return findings


def _deduplicate_findings(findings: list[Vulnerability]) -> list[Vulnerability]:
    """Collapse repeated rule matches at the same file and line."""
    unique: dict[tuple[str, str, int], Vulnerability] = {}
    for finding in findings:
        key = (finding.file, finding.rule_id, finding.line)
        existing = unique.get(key)
        if existing is None or finding.confidence > existing.confidence:
            unique[key] = finding

    return sorted(
        unique.values(),
        key=lambda finding: (
            -SEVERITY_SCORE[finding.severity],
            finding.line,
            finding.rule_id,
        ),
    )


# ─────────────────────────────────────────────
# Scanner
# ─────────────────────────────────────────────

class Scanner:
    """
    Main scanning engine. Runs static rules then optionally invokes
    an LLM client for a deeper contextual review.
    """

    def __init__(
        self, llm_client: LLMClient | None = None, max_file_size: int | None = None
    ):
        self._llm = llm_client if llm_client is not None else MockLLMClient()
        # Upper bound on bytes scanned per file or snippet (SECURELENS_MAX_FILE_SIZE).
        self.max_file_size = (
            max_file_size if max_file_size is not None else get_settings().max_file_size
        )
        # Files skipped by scan_directory() because they exceeded max_file_size.
        self.skipped_files: list[tuple[str, int]] = []

    def scan_code(
        self,
        code: str,
        filename: str = "<stdin>",
        language: str = "python",
        use_llm: bool = True,
        verify_findings: bool = False,
    ) -> ScanResult:
        import time

        size = len(code.encode("utf-8"))
        if size > self.max_file_size:
            raise FileTooLargeError(filename, size, self.max_file_size)

        t0 = time.perf_counter()

        findings: list[Vulnerability] = []
        rules = PYTHON_REGEX_RULES if language == "python" else []
        lines = code.splitlines()
        # Rules run on a view of the code without comments or plain string
        # contents, so text that only *mentions* a risky call is not reported.
        code_lines = _code_view(code).splitlines() if rules else lines

        for i, line in enumerate(lines, start=1):
            code_line = code_lines[i - 1] if i - 1 < len(code_lines) else line
            for rule in rules:
                if rule.pattern is not None and rule.pattern.search(code_line):
                    findings.append(
                        Vulnerability(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            description=rule.description,
                            severity=rule.severity,
                            file=filename,
                            line=i,
                            snippet=line.strip()[:120],
                            suggestion=rule.suggestion,
                            cwe=rule.cwe,
                        )
                    )

        if language == "python":
            findings.extend(PythonASTScanner().scan(code, filename))

        findings = _deduplicate_findings(findings)

        # Sort: most severe first
        findings.sort(key=lambda v: SEVERITY_SCORE[v.severity], reverse=True)

        llm_summary = ""
        if use_llm:
            llm_summary = self._llm.review(code, findings)

        verifications: list[VerificationResult] = []
        if verify_findings and findings:
            verifier = getattr(self._llm, "verify_findings", None)
            if verifier is None:
                raise TypeError(
                    "The configured LLM client does not support structured finding "
                    "verification."
                )
            verifications = verifier(code, findings)
            if not isinstance(verifications, list):
                raise LLMVerificationError(
                    "LLM verifier must return a list of structured verification results."
                )
            if any(not isinstance(result, VerificationResult) for result in verifications):
                raise LLMVerificationError(
                    "LLM verifier returned an invalid structured result."
                )
            expected_ids = {finding.finding_id for finding in findings}
            actual_ids = [result.finding_id for result in verifications]
            if len(actual_ids) != len(set(actual_ids)) or set(actual_ids) != expected_ids:
                raise LLMVerificationError(
                    "LLM verifier must return exactly one result for every static finding."
                )
            finding_by_id = {finding.finding_id: finding for finding in findings}
            for result in verifications:
                finding = finding_by_id[result.finding_id]
                if (
                    result.vulnerability_category != finding.title
                    or result.severity != finding.severity
                ):
                    raise LLMVerificationError(
                        f"LLM verifier changed immutable metadata for {result.finding_id}."
                    )

        elapsed_ms = (time.perf_counter() - t0) * 1000

        return ScanResult(
            file=filename,
            language=language,
            vulnerabilities=findings,
            llm_summary=llm_summary,
            scan_time_ms=round(elapsed_ms, 2),
            verification_results=verifications,
        )

    def scan_file(
        self, path: Path, use_llm: bool = True, verify_findings: bool = False
    ) -> ScanResult:
        size = path.stat().st_size
        if size > self.max_file_size:
            raise FileTooLargeError(str(path), size, self.max_file_size)
        code = path.read_text(encoding="utf-8", errors="replace")
        lang = _detect_language(path)
        return self.scan_code(
            code,
            filename=str(path),
            language=lang,
            use_llm=use_llm,
            verify_findings=verify_findings,
        )

    def scan_directory(
        self,
        directory: Path,
        use_llm: bool = True,
        extensions: tuple[str, ...] = (".py",),
        verify_findings: bool = False,
    ) -> list[ScanResult]:
        results = []
        self.skipped_files = []
        for path in sorted(directory.rglob("*")):
            if path.is_file() and path.suffix in extensions:
                try:
                    results.append(
                        self.scan_file(
                            path, use_llm=use_llm, verify_findings=verify_findings
                        )
                    )
                except FileTooLargeError as exc:
                    # Never drop a file silently: callers report skipped_files.
                    self.skipped_files.append((exc.path, exc.size))
        return results


def _code_view(code: str) -> str:
    """Return `code` with comments blanked and plain string contents masked.

    Line and column positions are preserved, so findings still point at the
    original line. Quotes stay in place and string contents become "x", which
    keeps patterns like `password = "..."` working while text inside strings,
    docstrings and comments can no longer match a rule. f-strings are left
    unchanged because their {placeholders} are code. If the snippet cannot be
    tokenized (for example, incomplete code), the original text is returned.
    """
    lines = code.splitlines(keepends=True)
    chars = [list(line) for line in lines]
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(code).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return code

    def blank(start: tuple[int, int], end: tuple[int, int], fill: str) -> None:
        (srow, scol), (erow, ecol) = start, end
        for row in range(srow, erow + 1):
            line = chars[row - 1]
            first = scol if row == srow else 0
            last = ecol if row == erow else len(line)
            for col in range(first, last):
                if line[col] not in "\r\n":
                    line[col] = fill

    for tok in tokens:
        if tok.type == tokenize.COMMENT:
            blank(tok.start, tok.end, " ")
        elif tok.type == tokenize.STRING:
            prefix_len = len(tok.string) - len(tok.string.lstrip("rRbBuUfF"))
            if "f" in tok.string[:prefix_len].lower():
                continue  # f-string on Python < 3.12: keep, placeholders are code
            body = tok.string[prefix_len:]
            quote = body[:3] if body[:3] in ('"""', "'''") else body[:1]
            (srow, scol), (erow, ecol) = tok.start, tok.end
            blank((srow, scol + prefix_len + len(quote)), (erow, ecol - len(quote)), "x")
    return "".join("".join(line) for line in chars)


def _detect_language(path: Path) -> str:
    mapping = {".py": "python"}
    return mapping.get(path.suffix, "unknown")
