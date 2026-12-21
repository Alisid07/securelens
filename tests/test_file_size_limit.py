"""SECURELENS_MAX_FILE_SIZE is enforced everywhere code enters the scanner."""

import pytest

from securelens.cli import main
from securelens.config import reset_settings
from securelens.exceptions import FileTooLargeError
from securelens.scanner import Scanner

VULNERABLE = 'password = "hunter2hunter2"\n'


def test_scan_code_rejects_oversized_snippet():
    scanner = Scanner(max_file_size=10)
    with pytest.raises(FileTooLargeError) as exc:
        scanner.scan_code(VULNERABLE, use_llm=False)
    assert exc.value.limit == 10


def test_scan_file_rejects_oversized_file(tmp_path):
    big = tmp_path / "big.py"
    big.write_text(VULNERABLE * 10)
    with pytest.raises(FileTooLargeError):
        Scanner(max_file_size=50).scan_file(big, use_llm=False)


def test_directory_scan_skips_and_records_oversized_files(tmp_path):
    (tmp_path / "small.py").write_text(VULNERABLE)
    (tmp_path / "big.py").write_text(VULNERABLE * 10)
    scanner = Scanner(max_file_size=100)
    results = scanner.scan_directory(tmp_path, use_llm=False)
    assert [r.file.endswith("small.py") for r in results] == [True]
    assert len(scanner.skipped_files) == 1
    assert scanner.skipped_files[0][0].endswith("big.py")


def test_limit_comes_from_environment(monkeypatch):
    monkeypatch.setenv("SECURELENS_MAX_FILE_SIZE", "123")
    reset_settings()
    try:
        assert Scanner().max_file_size == 123
    finally:
        reset_settings()


def test_cli_reports_oversized_file_as_error(tmp_path, monkeypatch, capsys):
    big = tmp_path / "big.py"
    big.write_text(VULNERABLE * 10)
    monkeypatch.setenv("SECURELENS_MAX_FILE_SIZE", "50")
    reset_settings()
    try:
        assert main(["scan", str(big), "--no-llm"]) == 2
    finally:
        reset_settings()
    assert "exceeds" in capsys.readouterr().err


def test_cli_warns_about_skipped_files_in_directory(tmp_path, monkeypatch, capsys):
    (tmp_path / "small.py").write_text(VULNERABLE)
    (tmp_path / "big.py").write_text(VULNERABLE * 10)
    monkeypatch.setenv("SECURELENS_MAX_FILE_SIZE", "100")
    reset_settings()
    try:
        main(["scan", str(tmp_path), "--no-llm"])
    finally:
        reset_settings()
    assert "Skipped" in capsys.readouterr().err


def test_api_returns_413_for_oversized_snippet(monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from securelens import api

    monkeypatch.setattr(api._scanner, "max_file_size", 10)
    response = TestClient(api.app).post("/scan", json={"code": VULNERABLE})
    assert response.status_code == 413
