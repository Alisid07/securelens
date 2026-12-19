"""Reproducible, offline benchmark for the built-in security rules."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from securelens.scanner import PYTHON_RULES, Scanner


DEFAULT_DATASET = Path(__file__).resolve().parent.parent / "benchmarks" / "cases.json"


@dataclass(frozen=True)
class BenchmarkCase:
    case_id: str
    code: str
    expected_rules: frozenset[str]


def load_dataset(path: Path = DEFAULT_DATASET) -> tuple[dict[str, Any], list[BenchmarkCase]]:
    """Load and validate the versioned JSON benchmark dataset."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Unable to read benchmark dataset {path}: {exc}") from exc

    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        raise ValueError("Benchmark dataset must be an object with schema_version 1.")
    if not isinstance(payload.get("cases"), list) or not payload["cases"]:
        raise ValueError("Benchmark dataset must contain a non-empty cases array.")

    rule_ids = {rule.rule_id for rule in PYTHON_RULES}
    cases: list[BenchmarkCase] = []
    seen_ids: set[str] = set()
    for index, item in enumerate(payload["cases"]):
        if not isinstance(item, dict):
            raise ValueError(f"Benchmark case {index} must be an object.")
        case_id, code, expected = item.get("id"), item.get("code"), item.get("expected_rules")
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError(f"Benchmark case {index} must have a non-empty id.")
        if case_id in seen_ids:
            raise ValueError(f"Duplicate benchmark case id: {case_id}")
        if not isinstance(code, str):
            raise ValueError(f"Benchmark case {case_id} must have string code.")
        if (
            not isinstance(expected, list)
            or any(not isinstance(rule_id, str) for rule_id in expected)
            or len(expected) != len(set(expected))
        ):
            raise ValueError(f"Benchmark case {case_id} must have unique expected_rules.")
        unknown = set(expected) - rule_ids
        if unknown:
            raise ValueError(f"Benchmark case {case_id} references unknown rules: {sorted(unknown)}")
        seen_ids.add(case_id)
        cases.append(BenchmarkCase(case_id, code, frozenset(expected)))

    metadata = {key: value for key, value in payload.items() if key != "cases"}
    return metadata, cases


def _metrics(tp: int, fp: int, fn: int, tn: int) -> dict[str, int | float | None]:
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision is not None and recall is not None and precision + recall
        else None
    )
    return {
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "true_negatives": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": fp / (fp + tn) if fp + tn else None,
    }


def _percent(value: float | None) -> str:
    return f"{value:.1%}" if value is not None else "n/a"


def format_markdown(result: dict[str, Any]) -> str:
    """Render a concise, reproducible benchmark summary."""
    dataset = result["dataset"]
    lines = [
        "# SecureLens Rule Benchmark",
        "",
        (
            f"Dataset: {dataset['case_count']} synthetic cases "
            f"({dataset['positive_cases']} labeled positive, "
            f"{dataset['negative_cases']} labeled negative), "
            f"{dataset['rule_count']} rules, {dataset['label_count']} case-rule labels."
        ),
        "",
        "This small smoke dataset is for regression tracking, not a representative "
        "accuracy claim. Review the labels and expand the corpus before using the "
        "metrics to compare releases.",
        "",
        "| Mode | Precision | Recall | F1 | False-positive rate | Findings | Elapsed |",
        "|------|-----------|--------|----|---------------------|----------|---------|",
    ]
    for mode, title in (
        ("static_only", "Static only"),
        ("static_plus_llm", "Static + LLM summary"),
    ):
        metrics = result["modes"][mode]
        lines.append(
            f"| {title} | {_percent(metrics['precision'])} | "
            f"{_percent(metrics['recall'])} | {_percent(metrics['f1'])} | "
            f"{_percent(metrics['false_positive_rate'])} | "
            f"TP {metrics['true_positives']} / FP {metrics['false_positives']} / "
            f"FN {metrics['false_negatives']} | {metrics['elapsed_ms']:.3f} ms |"
        )
    lines.extend(
        [
            "",
            "## Per-rule metrics (static detector)",
            "",
            "| Rule | Precision | Recall | F1 | FP | FN |",
            "|------|-----------|--------|----|----|----|",
        ]
    )
    for rule_id, metrics in result["modes"]["static_only"]["per_rule"].items():
        lines.append(
            f"| {rule_id} | {_percent(metrics['precision'])} | "
            f"{_percent(metrics['recall'])} | {_percent(metrics['f1'])} | "
            f"{metrics['false_positives']} | {metrics['false_negatives']} |"
        )
    comparison = result["llm_comparison"]
    lines.extend(
        [
            "",
            "## LLM comparison caveat",
            "",
            comparison["note"],
            f"Summary responses: {comparison['summaries_returned']}/"
            f"{dataset['case_count']}; cases with changed findings: "
            f"{comparison['cases_with_changed_findings']}.",
        ]
    )
    return "\n".join(lines)


def run_benchmark(
    scanner: Scanner | None = None,
    dataset_path: Path = DEFAULT_DATASET,
) -> dict[str, Any]:
    """Measure rule detection in static-only and summary-enabled scan modes.

    The current LLM contract only returns narrative summaries; it cannot add,
    suppress, or reclassify findings. Consequently the two detection scorecards
    are expected to match. The benchmark reports that limitation explicitly.
    """
    metadata, cases = load_dataset(dataset_path)
    scanner = scanner or Scanner()
    rule_ids = {rule.rule_id for rule in PYTHON_RULES}
    totals = {
        mode: {"tp": 0, "fp": 0, "fn": 0}
        for mode in ("static_only", "static_plus_llm")
    }
    per_rule = {
        mode: {rule_id: {"tp": 0, "fp": 0, "fn": 0} for rule_id in sorted(rule_ids)}
        for mode in totals
    }
    durations = {mode: 0.0 for mode in totals}
    summaries_returned = 0
    findings_changed = 0

    for case in cases:
        static_start = time.perf_counter()
        static_result = scanner.scan_code(
            case.code, filename=f"{case.case_id}.py", use_llm=False
        )
        durations["static_only"] += (time.perf_counter() - static_start) * 1000

        llm_start = time.perf_counter()
        llm_result = scanner.scan_code(
            case.code, filename=f"{case.case_id}.py", use_llm=True
        )
        durations["static_plus_llm"] += (time.perf_counter() - llm_start) * 1000
        if llm_result.llm_summary:
            summaries_returned += 1

        static_predictions = {finding.rule_id for finding in static_result.vulnerabilities}
        llm_predictions = {finding.rule_id for finding in llm_result.vulnerabilities}
        if static_predictions != llm_predictions:
            findings_changed += 1

        for mode, predicted in (
            ("static_only", static_predictions),
            ("static_plus_llm", llm_predictions),
        ):
            for rule_id in rule_ids:
                expected = rule_id in case.expected_rules
                detected = rule_id in predicted
                if expected and detected:
                    totals[mode]["tp"] += 1
                    per_rule[mode][rule_id]["tp"] += 1
                elif detected:
                    totals[mode]["fp"] += 1
                    per_rule[mode][rule_id]["fp"] += 1
                elif expected:
                    totals[mode]["fn"] += 1
                    per_rule[mode][rule_id]["fn"] += 1

    total_labels = len(cases) * len(rule_ids)
    scorecards: dict[str, Any] = {}
    for mode, counts in totals.items():
        tn = total_labels - counts["tp"] - counts["fp"] - counts["fn"]
        rule_metrics = {}
        for rule_id, rule_counts in per_rule[mode].items():
            rule_tn = len(cases) - rule_counts["tp"] - rule_counts["fp"] - rule_counts["fn"]
            rule_metrics[rule_id] = _metrics(
                rule_counts["tp"], rule_counts["fp"], rule_counts["fn"], rule_tn
            )
        scorecards[mode] = {
            **_metrics(counts["tp"], counts["fp"], counts["fn"], tn),
            "elapsed_ms": round(durations[mode], 3),
            "per_rule": rule_metrics,
        }

    return {
        "dataset": {
            **metadata,
            "case_count": len(cases),
            "positive_cases": sum(bool(case.expected_rules) for case in cases),
            "negative_cases": sum(not case.expected_rules for case in cases),
            "rule_count": len(rule_ids),
            "label_count": total_labels,
        },
        "modes": scorecards,
        "llm_comparison": {
            "summaries_returned": summaries_returned,
            "cases_with_changed_findings": findings_changed,
            "finding_changes_supported": False,
            "note": (
                "The LLM interface currently returns narrative summaries only; "
                "it does not change scanner findings. The summary-enabled scorecard "
                "therefore measures the same detector, not AI detection quality."
            ),
        },
    }
