"""Reproducible, offline benchmark for the built-in security rules."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from securelens.scanner import PYTHON_REGEX_RULES, Scanner, VerificationStatus


DEFAULT_DATASET = Path(__file__).resolve().parent / "data" / "benchmark_cases.json"
FALSE_POSITIVE_CONFIDENCE_THRESHOLD = 0.8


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

    rule_ids = {rule.rule_id for rule in PYTHON_REGEX_RULES}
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
        "| Mode | Precision | Recall | F1 | False-positive rate | TP / FP / FN | Elapsed |",
        "|------|-----------|--------|----|---------------------|--------------|---------|",
    ]
    for mode, title in (
        ("static_only", "Static only"),
        ("ai_verified", f"AI verified ({result['verification_provider']})"),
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
            "## Verification decisions",
            "",
            (
                f"Supported: {comparison['status_counts']['Supported']}; "
                f"Likely false positive: "
                f"{comparison['status_counts']['Likely false positive']}; "
                f"Uncertain: {comparison['status_counts']['Uncertain']}."
            ),
            comparison["note"],
        ]
    )
    return "\n".join(lines)


def run_benchmark(
    scanner: Scanner | None = None,
    dataset_path: Path = DEFAULT_DATASET,
    provider_name: str | None = None,
) -> dict[str, Any]:
    """Compare static findings with verification decisions on labeled cases.

    Findings marked "Likely false positive" are excluded from the AI-assisted
    metric projection, while Supported and Uncertain findings remain counted.
    Original static findings remain present in both ScanResult objects.
    """
    metadata, cases = load_dataset(dataset_path)
    custom_scanner = scanner is not None
    scanner = scanner or Scanner()
    provider_name = provider_name or (
        "configured verifier" if custom_scanner else "offline mock"
    )
    rule_ids = {rule.rule_id for rule in PYTHON_REGEX_RULES}
    modes = ("static_only", "ai_verified")
    totals = {mode: {"tp": 0, "fp": 0, "fn": 0} for mode in modes}
    per_rule = {
        mode: {rule_id: {"tp": 0, "fp": 0, "fn": 0} for rule_id in sorted(rule_ids)}
        for mode in modes
    }
    durations = {mode: 0.0 for mode in totals}
    status_counts = {status.value: 0 for status in VerificationStatus}
    cases_with_false_positive_verification = 0

    for case in cases:
        static_start = time.perf_counter()
        static_result = scanner.scan_code(
            case.code, filename=f"{case.case_id}.py", use_llm=False
        )
        durations["static_only"] += (time.perf_counter() - static_start) * 1000

        verifier_start = time.perf_counter()
        verified_result = scanner.scan_code(
            case.code, filename=f"{case.case_id}.py", verify_findings=True
        )
        durations["ai_verified"] += (time.perf_counter() - verifier_start) * 1000

        static_predictions = {finding.rule_id for finding in static_result.vulnerabilities}
        static_by_id = {
            finding.finding_id: finding for finding in verified_result.vulnerabilities
        }
        verification_by_id = {
            verification.finding_id: verification
            for verification in verified_result.verification_results
        }
        if static_by_id.keys() != verification_by_id.keys():
            raise ValueError(
                f"Verifier did not return exactly one result per finding in {case.case_id}."
            )
        ai_predictions = {
            static_by_id[finding_id].rule_id
            for finding_id, verification in verification_by_id.items()
            if not (
                verification.verification_status
                == VerificationStatus.LIKELY_FALSE_POSITIVE
                and verification.confidence >= FALSE_POSITIVE_CONFIDENCE_THRESHOLD
            )
        }
        if any(
            verification.verification_status == VerificationStatus.LIKELY_FALSE_POSITIVE
            for verification in verification_by_id.values()
        ):
            cases_with_false_positive_verification += 1
        for verification in verification_by_id.values():
            status_counts[verification.verification_status.value] += 1

        for mode, predicted in (
            ("static_only", static_predictions),
            ("ai_verified", ai_predictions),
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
        "verification_provider": provider_name,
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
            "status_counts": status_counts,
            "cases_with_false_positive_verification": cases_with_false_positive_verification,
            "false_positive_confidence_threshold": FALSE_POSITIVE_CONFIDENCE_THRESHOLD,
            "note": (
                "AI-assisted metrics are a labeled evaluation projection: only "
                "'Likely false positive' decisions with confidence at or above "
                f"{FALSE_POSITIVE_CONFIDENCE_THRESHOLD:.0%} are excluded; Uncertain and "
                "lower-confidence findings remain counted conservatively. Static "
                "findings are never removed from scan results. Offline mock decisions "
                "are uncertainty-only and do not measure model accuracy."
            ),
        },
    }
