import json

import pytest

from securelens.benchmark import (
    DEFAULT_DATASET,
    format_markdown,
    load_dataset,
    run_benchmark,
)
from securelens.scanner import (
    MockLLMClient,
    Scanner,
    VerificationResult,
    VerificationStatus,
)


def test_benchmark_reports_static_and_mock_verification_separately():
    assert DEFAULT_DATASET.is_file()
    result = run_benchmark()

    static = result["modes"]["static_only"]
    ai_verified = result["modes"]["ai_verified"]
    for key in ("true_positives", "false_positives", "false_negatives", "f1"):
        assert static[key] == ai_verified[key]
    assert result["llm_comparison"]["status_counts"]["Uncertain"] > 0
    assert result["dataset"]["case_count"] > 0
    assert result["dataset"]["rule_count"] == 10
    assert static["true_positives"] == 10
    assert static["false_positives"] == 0
    assert static["false_negatives"] == 0
    assert "do not measure model accuracy" in format_markdown(result)


def test_benchmark_counts_known_false_positive_and_false_negative_cases(tmp_path):
    dataset = {
        "schema_version": 1,
        "cases": [
            {"id": "true-positive", "code": "result = eval(value)", "expected_rules": ["PY005"]},
            {
                "id": "false-positive",
                "code": "model.eval()",
                "expected_rules": [],
            },
            {
                "id": "false-negative",
                "code": "result = dynamic_execute(value)",
                "expected_rules": ["PY005"],
            },
        ],
    }
    dataset_path = tmp_path / "cases.json"
    dataset_path.write_text(json.dumps(dataset), encoding="utf-8")

    result = run_benchmark(dataset_path=dataset_path)
    metrics = result["modes"]["static_only"]
    assert metrics["true_positives"] == 1
    assert metrics["false_positives"] == 1
    assert metrics["false_negatives"] == 1


@pytest.mark.parametrize(("confidence", "expected_false_positives"), [(0.95, 0), (0.5, 1)])
def test_benchmark_scores_confident_false_positive_decisions_conservatively(
    tmp_path, confidence, expected_false_positives
):
    class ContextAwareMock(MockLLMClient):
        def verify_findings(self, code, static_findings):
            return [
                VerificationResult(
                    finding_id=finding.finding_id,
                    vulnerability_category=finding.title,
                    severity=finding.severity,
                    confidence=confidence,
                    evidence=["eval is called as a method on a model object."],
                    verification_status=VerificationStatus.LIKELY_FALSE_POSITIVE,
                    explanation="model.eval() switches a model to inference mode; it is not the builtin.",
                    recommended_remediation="No code change is needed.",
                )
                if code.lstrip().startswith("model.")
                else VerificationResult(
                    finding_id=finding.finding_id,
                    vulnerability_category=finding.title,
                    severity=finding.severity,
                    confidence=0.95,
                    evidence=["eval executes the supplied expression."],
                    verification_status=VerificationStatus.SUPPORTED,
                    explanation="The call is active code.",
                    recommended_remediation=finding.suggestion,
                )
                for finding in static_findings
            ]

    dataset = {
        "schema_version": 1,
        "cases": [
            {"id": "real-eval", "code": "eval(value)", "expected_rules": ["PY005"]},
            {"id": "torch-eval-mode", "code": "model.eval()", "expected_rules": []},
        ],
    }
    dataset_path = tmp_path / "cases.json"
    dataset_path.write_text(json.dumps(dataset), encoding="utf-8")

    result = run_benchmark(
        scanner=Scanner(llm_client=ContextAwareMock()),
        dataset_path=dataset_path,
    )
    assert result["modes"]["static_only"]["false_positives"] == 1
    assert (
        result["modes"]["ai_verified"]["false_positives"]
        == expected_false_positives
    )
    assert result["modes"]["ai_verified"]["true_positives"] == 1
    assert (
        result["llm_comparison"]["status_counts"]["Likely false positive"] == 1
    )


@pytest.mark.parametrize(
    "cases",
    [
        [{"id": "duplicate", "code": "", "expected_rules": []},
         {"id": "duplicate", "code": "", "expected_rules": []}],
        [{"id": "unknown", "code": "", "expected_rules": ["PY999"]}],
        [{"id": "bad-label", "code": "", "expected_rules": "PY005"}],
    ],
)
def test_dataset_rejects_invalid_cases(tmp_path, cases):
    dataset_path = tmp_path / "cases.json"
    dataset_path.write_text(
        json.dumps({"schema_version": 1, "cases": cases}), encoding="utf-8"
    )

    with pytest.raises(ValueError):
        load_dataset(dataset_path)
