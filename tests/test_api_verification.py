from fastapi.testclient import TestClient

from securelens import api
from securelens.exceptions import LLMVerificationError
from securelens.scanner import MockLLMClient


def test_api_keeps_verification_opt_in_by_default(monkeypatch):
    def unexpected_provider():
        raise AssertionError("provider factory must not run without explicit consent")

    monkeypatch.setattr("securelens.llm.create_llm_client", unexpected_provider)
    response = TestClient(api.app).post("/scan", json={"code": "eval(user_input)"})

    assert response.status_code == 200
    assert response.json()["verification_results"] == []
    assert len(response.json()["vulnerabilities"]) == 1


def test_api_verification_flag_returns_structured_mock_result(monkeypatch):
    monkeypatch.setattr("securelens.llm.create_llm_client", MockLLMClient)
    response = TestClient(api.app).post(
        "/scan",
        json={"code": "eval(user_input)", "verify_findings": True},
    )

    assert response.status_code == 200
    body = response.json()
    assert len(body["vulnerabilities"]) == 1
    assert body["verification_results"][0]["verification_status"] == "Uncertain"


def test_api_surfaces_invalid_verifier_response_as_upstream_error(monkeypatch):
    class BrokenVerifier:
        def verify_findings(self, code, static_findings):
            raise LLMVerificationError("invalid verification response")

    monkeypatch.setattr("securelens.llm.create_llm_client", BrokenVerifier)
    response = TestClient(api.app).post(
        "/scan",
        json={"code": "eval(user_input)", "verify_findings": True},
    )

    assert response.status_code == 502
    assert response.json()["detail"] == "invalid verification response"
