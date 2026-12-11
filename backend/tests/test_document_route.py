from __future__ import annotations

import csv
import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from models.document import DocumentAnalysisError
from routers import document as document_router
from routers.auth import require_auth, TokenData
from services.rate_limiter import limiter


@pytest.fixture(autouse=True)
def _disable_rate_limiting():
    """The endpoint is limited to 5 requests/hour; that is a production
    control, not something these behaviour tests should trip over."""
    previous = limiter.enabled
    limiter.enabled = False
    try:
        yield
    finally:
        limiter.enabled = previous


def create_client(authenticated: bool = True) -> TestClient:
    """Build a client for the document router.

    The endpoint now requires authentication (finding F5). Tests that exercise
    extraction/validation behaviour override the dependency with a fixed user;
    tests that assert the authorization boundary use ``authenticated=False``.
    """
    app = FastAPI()
    app.state.limiter = limiter
    app.include_router(document_router.router)

    if authenticated:
        async def _fake_user() -> TokenData:
            return TokenData(
                user_id="test-user",
                email="test@example.com",
                role="user",
            )

        app.dependency_overrides[require_auth] = _fake_user

    return TestClient(app)


def test_document_route_requires_authentication():
    """F5: anonymous callers must not be able to spend LLM budget."""
    response = create_client(authenticated=False).post(
        "/api/document/analyze",
        files={"file": ("brief.txt", b"launch brief", "text/plain")},
    )

    assert response.status_code == 401


def test_document_route_returns_valid_analysis(monkeypatch):
    async def fake_extract(content, filename):
        return "Northstar Labs launch brief"

    async def fake_analyze(text, filename):
        return {"company_name": "Northstar Labs", "team_source": "none"}

    monkeypatch.setattr(document_router, "extract_text_from_file", fake_extract)
    monkeypatch.setattr(document_router, "analyze_document", fake_analyze)

    response = create_client().post(
        "/api/document/analyze",
        files={"file": ("brief.txt", b"launch brief", "text/plain")},
    )

    assert response.status_code == 200
    assert response.json()["analysis"]["company_name"] == "Northstar Labs"


def test_document_route_rejects_legacy_doc_files():
    response = create_client().post(
        "/api/document/analyze",
        files={"file": ("brief.doc", b"legacy", "application/msword")},
    )

    assert response.status_code == 400
    assert "Unsupported file format" in response.json()["detail"]


def test_document_route_keeps_non_extractable_text_as_a_400(monkeypatch):
    async def empty_extract(content, filename):
        return ""

    monkeypatch.setattr(document_router, "extract_text_from_file", empty_extract)

    response = create_client().post(
        "/api/document/analyze",
        files={"file": ("scan.pdf", b"%PDF-1.4\nempty", "application/pdf")},
    )

    assert response.status_code == 400
    assert "Could not extract any text" in response.json()["detail"]


def test_document_route_returns_502_when_ai_analysis_fails(monkeypatch):
    async def fake_extract(content, filename):
        return "usable text"

    async def failing_analyze(text, filename):
        raise DocumentAnalysisError("AI could not analyze this document.")

    monkeypatch.setattr(document_router, "extract_text_from_file", fake_extract)
    monkeypatch.setattr(document_router, "analyze_document", failing_analyze)

    response = create_client().post(
        "/api/document/analyze",
        files={"file": ("brief.txt", b"usable text", "text/plain")},
    )

    assert response.status_code == 502
    assert response.json()["detail"] == "AI could not analyze this document."


def test_document_route_rejects_legacy_xls_files():
    response = create_client().post(
        "/api/document/analyze",
        files={"file": ("brief.xls", b"legacy", "application/vnd.ms-excel")},
    )

    assert response.status_code == 400
    assert "Unsupported file format" in response.json()["detail"]


def test_document_route_rejects_oversized_files():
    response = create_client().post(
        "/api/document/analyze",
        files={
            "file": (
                "large.txt",
                b"x" * (document_router.MAX_FILE_SIZE + 1),
                "text/plain",
            )
        },
    )

    # 413 is the correct status for an over-limit body; the previous 400 was
    # semantically wrong but harmless. Behaviour is otherwise unchanged.
    assert response.status_code == 413
    assert response.json()["detail"] == "File too large. Maximum size is 10MB."


def test_document_route_rejects_content_that_does_not_match_extension():
    """F7: a renamed non-PDF must not reach the parser."""
    response = create_client().post(
        "/api/document/analyze",
        files={"file": ("fake.pdf", b"this is plain text", "application/pdf")},
    )

    assert response.status_code == 400
    assert "does not match" in response.json()["detail"]


def test_document_route_rejects_binary_content_in_text_extension():
    """F7: .txt must decode as UTF-8."""
    response = create_client().post(
        "/api/document/analyze",
        files={"file": ("notes.txt", b"\xff\xfe\x00\x01", "text/plain")},
    )

    assert response.status_code == 400
    assert "not valid UTF-8" in response.json()["detail"]


@pytest.mark.parametrize(
    ("filename", "payload", "expected_detail"),
    [
        ("broken.pdf", b"%PDF-1.4\nnot a valid document", "Could not extract text from PDF file."),
        ("broken.docx", b"PK\x03\x04not a valid document", "Could not extract text from DOCX file."),
        ("broken.xlsx", b"PK\x03\x04not a valid document", "Could not extract text from XLSX file."),
    ],
)
@pytest.mark.filterwarnings(
    r"ignore:^PyPDF2 is deprecated\. Please move to the pypdf library instead\.$:"
    r"DeprecationWarning"
)
def test_document_route_sanitizes_malformed_supported_files(filename, payload, expected_detail):
    response = create_client().post(
        "/api/document/analyze",
        files={"file": (filename, payload, "application/octet-stream")},
    )

    assert response.status_code == 400
    assert response.json()["detail"] == expected_detail


def test_document_route_sanitizes_csv_field_limit_errors():
    previous_limit = csv.field_size_limit(128)
    try:
        response = create_client().post(
            "/api/document/analyze",
            files={"file": ("wide.csv", b"a" * 129, "text/csv")},
        )
    finally:
        csv.field_size_limit(previous_limit)

    assert response.status_code == 400
    assert response.json()["detail"] == "Could not parse CSV file."


def test_document_route_accepts_file_at_max_size(monkeypatch):
    captured = {}

    async def fake_extract(content, filename):
        captured["content_size"] = len(content)
        return "usable text"

    async def fake_analyze(text, filename):
        return {"company_name": "Northstar Labs", "team_source": "none"}

    monkeypatch.setattr(document_router, "extract_text_from_file", fake_extract)
    monkeypatch.setattr(document_router, "analyze_document", fake_analyze)

    response = create_client().post(
        "/api/document/analyze",
        files={
            "file": (
                "maximum.txt",
                b"x" * document_router.MAX_FILE_SIZE,
                "text/plain",
            )
        },
    )

    assert response.status_code == 200
    assert response.json()["file_size"] == document_router.MAX_FILE_SIZE
    assert captured["content_size"] == document_router.MAX_FILE_SIZE
