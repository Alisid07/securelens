"""
SecureLens Web Dashboard — FastAPI backend

Run:
    uvicorn securelens.api:app --reload --port 8000

Endpoints:
    POST /scan         — scan submitted code snippet
    GET  /health       — health check
    GET  /rules        — list all static rules
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Optional

try:
    from fastapi import FastAPI, HTTPException
    from fastapi.responses import HTMLResponse
    from fastapi.middleware.cors import CORSMiddleware
    from pydantic import BaseModel
except ImportError:
    raise ImportError(
        "Web dashboard requires FastAPI. Install with:\n"
        "  pip install securelens[web]"
    )

from . import __version__
from .config import get_settings
from .exceptions import (
    FileTooLargeError,
    LLMProviderError,
    LLMTimeoutError,
    LLMVerificationError,
)
from .scanner import PYTHON_RULES, Scanner

app = FastAPI(
    title="SecureLens API",
    description="AI-powered code vulnerability reviewer",
    version=__version__,
)

def _configure_cors(app: FastAPI, allowed_origins: tuple[str, ...]) -> None:
    if allowed_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(allowed_origins),
            allow_methods=["GET", "POST"],
            allow_headers=["Content-Type"],
        )


_configure_cors(app, get_settings().cors_origins)

_scanner = Scanner()
_UI_PAGE = Path(__file__).parent / "ui" / "index.html"


# ─────────────────────────────────────────────
# Request / Response schemas
# ─────────────────────────────────────────────

class ScanRequest(BaseModel):
    code:     str
    filename: Optional[str] = "snippet.py"
    language: Optional[str] = "python"
    use_llm:  bool = False
    verify_findings: bool = False


class HealthResponse(BaseModel):
    status:    str
    version:   str
    timestamp: float


# ─────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────

@app.get("/health", response_model=HealthResponse)
def health():
    return HealthResponse(
        status="ok",
        version=__version__,
        timestamp=time.time(),
    )


@app.post("/scan")
def scan(request: ScanRequest):
    if not request.code.strip():
        raise HTTPException(status_code=400, detail="Code cannot be empty.")

    try:
        scanner = _scanner
        if request.verify_findings:
            from .llm import create_llm_client

            scanner = Scanner(llm_client=create_llm_client())
        result = scanner.scan_code(
            code=request.code,
            filename=request.filename or "snippet.py",
            language=request.language or "python",
            use_llm=request.use_llm,
            verify_findings=request.verify_findings,
        )
    except FileTooLargeError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    except LLMTimeoutError as exc:
        raise HTTPException(status_code=504, detail=str(exc)) from exc
    except (LLMProviderError, LLMVerificationError) as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except ImportError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return result.to_dict()


@app.get("/rules")
def list_rules():
    return [
        {
            "rule_id":    r.rule_id,
            "title":      r.title,
            "severity":   r.severity.value,
            "cwe":        r.cwe,
            "description": r.description,
            "suggestion": r.suggestion,
        }
        for r in PYTHON_RULES
    ]
@app.get("/ui", response_class=HTMLResponse, include_in_schema=False)
def ui() -> HTMLResponse:
    """Demo page, served from the API so its requests are same-origin."""
    return HTMLResponse(_UI_PAGE.read_text(encoding="utf-8"))


@app.get("/")
def root():
    return {
        "app": "SecureLens API",
        "status": "running",
        "docs": "/docs",
        "health": "/health",
        "ui": "/ui",
    }
