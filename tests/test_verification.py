import json

import pytest

from securelens.exceptions import LLMVerificationError
from securelens.llm.verification import (
    build_verification_message,
    parse_verification_response,
)
from securelens.reporter import generate_markdown, generate_sarif
from securelens.scanner import (
    MockLLMClient,
    Scanner,
    VerificationResult,
    VerificationStatus,
)


def _finding():
    return Scanner().scan_code("result = eval(user_input)", use_llm=False).vulnerabilities[0]


def _response(finding, **overrides):
    item = {
        "finding_id": finding.finding_id,
        "vulnerability_category": finding.title,
        "severity": finding.severity.value,
        "confidence": 0.9,
        "evidence": ["The call to eval is on line 1."],
        "verification_status": "Supported",
        "explanation": "The input is passed to eval.",
        "recommended_remediation": finding.suggestion,
    }
    item.update(overrides)
    return json.dumps({"verifications": [item]})


def test_scanner_keeps_external_llm_opt_in_by_default():
    class TrackingClient:
        called = False

        def review(self, code, static_findings):
            self.called = True
            return "summary"

        def verify_findings(self, code, static_findings):
            self.called = True
            return []

    client = TrackingClient()
    result = Scanner(llm_client=client).scan_code(
        "eval(user_input)", use_llm=False
    )

    assert not client.called
    assert len(result.vulnerabilities) == 1
    assert result.verification_results == []


def test_verification_is_structured_and_never_removes_static_findings():
    code = "def run(value):\n    return eval(value)\n"
    scanner = Scanner(llm_client=MockLLMClient())
    result = scanner.scan_code(code, verify_findings=True)

    assert len(result.vulnerabilities) == 1
    assert len(result.verification_results) == 1
    verification = result.verification_results[0]
    assert verification.finding_id == result.vulnerabilities[0].finding_id
    assert verification.verification_status is VerificationStatus.UNCERTAIN
    assert result.to_dict()["verification_results"][0]["severity"] == "HIGH"


def test_likely_false_positive_is_advisory_and_static_finding_remains_reported():
    class FalsePositiveMock(MockLLMClient):
        def verify_findings(self, code, static_findings):
            finding = static_findings[0]
            return [
                VerificationResult(
                    finding_id=finding.finding_id,
                    vulnerability_category=finding.title,
                    severity=finding.severity,
                    confidence=0.95,
                    evidence=["eval is a method on a model object, not the builtin."],
                    verification_status=VerificationStatus.LIKELY_FALSE_POSITIVE,
                    explanation="model.eval() switches a model to inference mode.",
                    recommended_remediation="No code fix is required.",
                )
            ]

    result = Scanner(llm_client=FalsePositiveMock()).scan_code(
        "model.eval()", verify_findings=True
    )
    markdown = generate_markdown([result])
    sarif = json.loads(generate_sarif([result]))

    assert len(result.vulnerabilities) == 1
    assert result.verification_results[0].verification_status is (
        VerificationStatus.LIKELY_FALSE_POSITIVE
    )
    assert "Likely false positive" in markdown
    assert len(sarif["runs"][0]["results"]) == 1
    assert (
        sarif["runs"][0]["results"][0]["properties"]["securelens/verificationStatus"]
        == "Likely false positive"
    )


def test_scanner_rejects_incomplete_verification_instead_of_returning_partial_success():
    class IncompleteVerifier:
        def verify_findings(self, code, static_findings):
            return []

    scanner = Scanner(llm_client=IncompleteVerifier())
    with pytest.raises(LLMVerificationError, match="exactly one result"):
        scanner.scan_code(
            "eval(user_input)", use_llm=False, verify_findings=True
        )


def test_verifier_is_not_called_when_no_static_findings_exist():
    class TrackingMock(MockLLMClient):
        called = False

        def verify_findings(self, code, static_findings):
            self.called = True
            return super().verify_findings(code, static_findings)

    client = TrackingMock()
    result = Scanner(llm_client=client).scan_code("print('safe')", verify_findings=True)

    assert not client.called
    assert result.verification_results == []


def test_context_includes_nearby_numbered_lines_and_bounds_unrelated_source():
    code = "\n".join(f"line_{number}" for number in range(1, 15))
    finding = Scanner().scan_code("eval(value)", filename="sample.py").vulnerabilities[0]
    finding.line = 7

    payload = json.loads(build_verification_message(code, [finding], radius=2))
    context = payload["findings"][0]["source_context"]

    assert context == ["5: line_5", "6: line_6", "7: line_7", "8: line_8", "9: line_9"]


def test_parser_returns_all_three_supported_status_values():
    finding = _finding()
    statuses = (
        VerificationStatus.SUPPORTED,
        VerificationStatus.LIKELY_FALSE_POSITIVE,
        VerificationStatus.UNCERTAIN,
    )
    for status in statuses:
        result = parse_verification_response(
            _response(finding, verification_status=status.value), [finding]
        )
        assert result[0].verification_status is status


@pytest.mark.parametrize(
    "overrides",
    [
        {"finding_id": "not-a-static-finding"},
        {"severity": "CRITICAL"},
        {"confidence": 1.1},
        {"confidence": True},
        {"evidence": []},
        {"verification_status": "Ignore"},
        {"explanation": ""},
        {"recommended_remediation": ""},
    ],
)
def test_parser_rejects_invalid_verification_fields(overrides):
    finding = _finding()
    with pytest.raises(LLMVerificationError):
        parse_verification_response(_response(finding, **overrides), [finding])


def test_parser_rejects_missing_or_duplicate_static_findings():
    finding = _finding()
    with pytest.raises(LLMVerificationError, match="omitted"):
        parse_verification_response('{"verifications": []}', [finding])

    valid_item = json.loads(_response(finding))["verifications"][0]
    duplicate = json.dumps({"verifications": [valid_item, valid_item]})
    with pytest.raises(LLMVerificationError, match="duplicate"):
        parse_verification_response(duplicate, [finding])


def test_parser_rejects_non_json_responses():
    with pytest.raises(LLMVerificationError, match="valid JSON"):
        parse_verification_response("not json", [_finding()])
