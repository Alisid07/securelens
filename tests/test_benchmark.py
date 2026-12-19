import json

import pytest

from securelens.benchmark import format_markdown, load_dataset, run_benchmark
from securelens.scanner import Scanner


def test_benchmark_reports_static_and_summary_modes_consistently():
    result = run_benchmark()

    static = result["modes"]["static_only"]
    with_summary = result["modes"]["static_plus_llm"]
    for key in ("true_positives", "false_positives", "false_negatives", "f1"):
        assert static[key] == with_summary[key]
    assert result["llm_comparison"]["finding_changes_supported"] is False
    assert result["llm_comparison"]["cases_with_changed_findings"] == 0
    assert result["dataset"]["case_count"] > 0
    assert "not AI detection quality" in format_markdown(result)


def test_benchmark_counts_known_false_positive_and_false_negative_cases(tmp_path):
    dataset = {
        "schema_version": 1,
        "cases": [
            {"id": "true-positive", "code": "result = eval(value)", "expected_rules": ["PY005"]},
            {
                "id": "false-positive",
                "code": "# eval(value)",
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

    result = run_benchmark(Scanner(), dataset_path)
    metrics = result["modes"]["static_only"]
    assert metrics["true_positives"] == 1
    assert metrics["false_positives"] == 1
    assert metrics["false_negatives"] == 1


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
