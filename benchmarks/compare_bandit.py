"""Score Bandit on SecureLens's labeled benchmark cases, with the same scoring.

Usage:
    pip install bandit
    python benchmarks/compare_bandit.py            # Markdown table
    python benchmarks/compare_bandit.py --json     # machine-readable result

Each case is scored per rule, exactly like `securelens benchmark`: for every
case and every SecureLens rule ID, the rule is either expected or not, and
either detected or not. Bandit findings are translated to SecureLens rule IDs
with BANDIT_TO_RULE below. Bandit IDs that are not in the mapping (for example
B404 "import subprocess") are ignored, so they count neither for nor against it.

Bandit is run twice:
  * "snippets as-is": the exact code SecureLens scans.
  * "with imports": the same code with the imports a real file would have.
    Some Bandit checks only fire when the module is imported (for example
    B201 needs `flask`), so this variant is the fairer view of Bandit.

The cases are 22 small synthetic snippets written for SecureLens. The result
shows how both tools behave on these patterns; it is not a measure of
real-world accuracy for either tool.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from securelens.benchmark import _metrics, load_dataset  # noqa: E402
from securelens.scanner import PYTHON_RULES, Scanner  # noqa: E402

# Bandit test ID -> SecureLens rule ID covering the same weakness.
BANDIT_TO_RULE = {
    "B105": "PY001",  # hardcoded_password_string
    "B106": "PY001",  # hardcoded_password_funcarg
    "B107": "PY001",  # hardcoded_password_default
    "B608": "PY002",  # hardcoded_sql_expressions
    "B602": "PY003",  # subprocess_popen_with_shell_equals_true
    "B605": "PY003",  # start_process_with_a_shell (os.system)
    "B301": "PY004",  # pickle
    "B307": "PY005",  # eval
    "B303": "PY006",  # md5 / sha1
    "B324": "PY006",  # hashlib with insecure hash
    "B201": "PY007",  # flask_debug_true
    "B110": "PY008",  # try_except_pass
    "B311": "PY009",  # random
    "B501": "PY010",  # request_with_no_cert_validation
}

# Imports a real file using these names would contain.
IMPORTS = [
    (r"\bos\.", "import os"),
    (r"\bpickle\.", "import pickle"),
    (r"\bhashlib\.", "import hashlib"),
    (r"\brandom\.", "import random"),
    (r"\bsecrets\.", "import secrets"),
    (r"\brequests\.", "import requests"),
    (r"\bsubprocess\.", "import subprocess"),
    (r"\bjson\.", "import json"),
    (r"\bast\.", "import ast"),
    (r"\bapp\.run\(", "from flask import Flask\napp = Flask(__name__)"),
]


def with_imports(code: str) -> str:
    header = [imp for pattern, imp in IMPORTS if re.search(pattern, code)]
    return "\n".join(header + [code]) if header else code


def bandit_version() -> str:
    out = subprocess.run(
        [sys.executable, "-m", "bandit", "--version"], capture_output=True, text=True, check=True
    )
    return out.stdout.splitlines()[0].strip()


def run_bandit(files: dict[str, str]) -> dict[str, set[str]]:
    """Run Bandit once over all cases; return mapped rule IDs per case."""
    with tempfile.TemporaryDirectory() as tmp:
        for case_id, code in files.items():
            (Path(tmp) / f"{case_id}.py").write_text(code + "\n", encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, "-m", "bandit", "-r", tmp, "-f", "json", "-q"],
            capture_output=True,
            text=True,
            check=False,  # Bandit exits 1 when it finds issues
        )
        report = json.loads(proc.stdout)
    detected: dict[str, set[str]] = {case_id: set() for case_id in files}
    for issue in report["results"]:
        case_id = Path(issue["filename"]).stem
        rule = BANDIT_TO_RULE.get(issue["test_id"])
        if rule:
            detected[case_id].add(rule)
    return detected


def score(cases, predictions: dict[str, set[str]]) -> dict:
    rule_ids = sorted(r.rule_id for r in PYTHON_RULES)
    tp = fp = fn = tn = 0
    misses, false_alarms = [], []
    for case in cases:
        predicted = predictions[case.case_id]
        for rule_id in rule_ids:
            expected = rule_id in case.expected_rules
            detected = rule_id in predicted
            if expected and detected:
                tp += 1
            elif detected:
                fp += 1
                false_alarms.append(f"{case.case_id}:{rule_id}")
            elif expected:
                fn += 1
                misses.append(f"{case.case_id}:{rule_id}")
            else:
                tn += 1
    return {**_metrics(tp, fp, fn, tn), "false_alarms": false_alarms, "misses": misses}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    args = parser.parse_args()

    metadata, cases = load_dataset()
    scanner = Scanner()
    securelens_predictions = {
        c.case_id: {v.rule_id for v in scanner.scan_code(c.code, use_llm=False).vulnerabilities}
        for c in cases
    }
    result = {
        "dataset": {"case_count": len(cases), "provenance": metadata.get("provenance")},
        "bandit_version": bandit_version(),
        "mapping": BANDIT_TO_RULE,
        "tools": {
            "SecureLens (static)": score(cases, securelens_predictions),
            "Bandit, snippets as-is": score(cases, run_bandit({c.case_id: c.code for c in cases})),
            "Bandit, with imports": score(
                cases, run_bandit({c.case_id: with_imports(c.code) for c in cases})
            ),
        },
    }

    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    pct = lambda v: "n/a" if v is None else f"{100 * v:.1f}%"  # noqa: E731
    print(f"Same {len(cases)} synthetic cases and per-rule scoring; {result['bandit_version']}.\n")
    print("| Tool | Precision | Recall | F1 | False alarms | Misses |")
    print("|---|---|---|---|---|---|")
    for name, m in result["tools"].items():
        print(
            f"| {name} | {pct(m['precision'])} | {pct(m['recall'])} | {pct(m['f1'])} | "
            f"{m['false_positives']} | {m['false_negatives']} |"
        )
    print()
    for name, m in result["tools"].items():
        print(f"**{name}**")
        print(f"- false alarms: {', '.join(m['false_alarms']) or 'none'}")
        print(f"- misses: {', '.join(m['misses']) or 'none'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
