import json

from securelens.cli import main
from securelens.scanner import MockLLMClient


def test_cli_does_not_select_external_provider_without_verification(tmp_path, monkeypatch):
    source = tmp_path / "example.py"
    output = tmp_path / "report.json"
    source.write_text("eval(user_input)\n", encoding="utf-8")

    def unexpected_provider():
        raise AssertionError("provider factory must not be used by default")

    monkeypatch.setattr("securelens.llm.create_llm_client", unexpected_provider)

    assert main(["scan", str(source), "--no-llm", "--format", "json", "-o", str(output)]) == 0
    result = json.loads(output.read_text(encoding="utf-8"))["results"][0]
    assert result["verification_results"] == []
    assert len(result["vulnerabilities"]) == 1


def test_cli_verification_flag_uses_configured_client(tmp_path, monkeypatch):
    source = tmp_path / "example.py"
    output = tmp_path / "report.json"
    source.write_text("eval(user_input)\n", encoding="utf-8")
    calls = []

    def mock_provider():
        calls.append(True)
        return MockLLMClient()

    monkeypatch.setattr("securelens.llm.create_llm_client", mock_provider)

    assert main(
        [
            "scan",
            str(source),
            "--verify-findings",
            "--format",
            "json",
            "-o",
            str(output),
        ]
    ) == 0
    result = json.loads(output.read_text(encoding="utf-8"))["results"][0]
    assert calls == [True]
    assert result["verification_results"][0]["verification_status"] == "Uncertain"
