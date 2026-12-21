from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.testclient import TestClient

from securelens.api import _configure_cors
from securelens.config import Settings


def test_cors_is_disabled_when_no_origins_are_configured():
    app = FastAPI()
    _configure_cors(app, ())
    app.get("/")(lambda: {"ok": True})

    response = TestClient(app).options(
        "/",
        headers={
            "Origin": "https://untrusted.example",
            "Access-Control-Request-Method": "POST",
        },
    )

    assert response.headers.get("access-control-allow-origin") is None
    assert all(middleware.cls is not CORSMiddleware for middleware in app.user_middleware)


def test_cors_allows_only_configured_origins():
    app = FastAPI()
    _configure_cors(app, ("https://trusted.example",))
    app.get("/")(lambda: {"ok": True})
    client = TestClient(app)

    allowed = client.options(
        "/",
        headers={
            "Origin": "https://trusted.example",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    denied = client.options(
        "/",
        headers={
            "Origin": "https://untrusted.example",
            "Access-Control-Request-Method": "POST",
        },
    )

    assert allowed.headers["access-control-allow-origin"] == "https://trusted.example"
    assert denied.headers.get("access-control-allow-origin") is None


def test_cors_origins_are_parsed_from_environment(monkeypatch):
    monkeypatch.setenv(
        "SECURELENS_CORS_ORIGINS",
        " https://app.example ,https://admin.example ",
    )

    assert Settings().cors_origins == (
        "https://app.example",
        "https://admin.example",
    )
