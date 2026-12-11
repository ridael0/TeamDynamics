"""
Document upload & analysis routes.

Security notes (see docs/audit/security-assessment.md, findings F5 and F7):

* The endpoint is authenticated. It used to be callable anonymously, which
  allowed anyone to burn LLM budget and to fuzz the parsers.
* Validation is defence in depth: extension *and* magic bytes, plus a hard
  byte cap that is enforced while streaming rather than after the fact.
* The uploaded bytes are never written to disk.
"""

import logging
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile

from models.document import DocumentAnalysisError
from routers.auth import require_auth, TokenData
from services.rate_limiter import limiter
from services.document_service import (
    DocumentExtractionError,
    analyze_document,
    extract_text_from_file,
)

logger = logging.getLogger(__name__)


router = APIRouter(prefix="/api/document", tags=["document"])

MAX_FILE_SIZE = 10 * 1024 * 1024  # 10MB
ALLOWED_EXTENSIONS = {".pdf", ".docx", ".txt", ".csv", ".xlsx"}

# Leading bytes that a real file of each type must start with. Extension
# checks alone are trivially bypassed by renaming a file.
MAGIC_BYTES = {
    ".pdf": (b"%PDF-",),
    # DOCX and XLSX are ZIP containers.
    ".docx": (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"),
    ".xlsx": (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"),
}

# Text formats have no reliable magic number; they are validated by decoding.
TEXT_EXTENSIONS = {".txt", ".csv"}


def _validate_magic(ext: str, content: bytes) -> None:
    """Reject files whose content does not match their extension."""
    expected = MAGIC_BYTES.get(ext)
    if expected and not content.startswith(expected):
        raise HTTPException(
            status_code=400,
            detail=f"File content does not match the {ext} format.",
        )
    if ext in TEXT_EXTENSIONS:
        try:
            content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise HTTPException(
                status_code=400,
                detail=f"File content is not valid UTF-8 text for {ext}.",
            ) from exc


@router.post("/analyze")
@limiter.limit("5/hour")
async def upload_and_analyze(
    request: Request,
    file: UploadFile = File(...),
    current_user: TokenData = Depends(require_auth),
):
    """Upload a document and analyze it with AI for simulation setup."""
    if not file.filename:
        raise HTTPException(status_code=400, detail="No filename provided.")

    # Check extension
    ext = Path(file.filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file format: {ext}. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}",
        )

    # Stream with a hard cap so an oversized body never fully materialises.
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(64 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_FILE_SIZE:
            raise HTTPException(
                status_code=413,
                detail=f"File too large. Maximum size is {MAX_FILE_SIZE // (1024 * 1024)}MB.",
            )
        chunks.append(chunk)
    content = b"".join(chunks)

    if len(content) == 0:
        raise HTTPException(status_code=400, detail="File is empty.")

    _validate_magic(ext, content)

    try:
        # Extract text
        text = await extract_text_from_file(content, file.filename)
        if not text or not text.strip():
            raise HTTPException(
                status_code=400,
                detail="Could not extract any text from the file. Please check the file content.",
            )

        # Bound the amount of untrusted text handed to the model. This limits
        # both prompt-injection surface and token spend.
        if len(text) > 200_000:
            text = text[:200_000]

        # Analyze with AI
        analysis = await analyze_document(text, file.filename)

        return {
            "filename": file.filename,
            "file_size": len(content),
            "extracted_length": len(text),
            "analysis": analysis,
        }

    except HTTPException:
        raise
    except DocumentExtractionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except DocumentAnalysisError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Unexpected document processing failure")
        raise HTTPException(
            status_code=500,
            detail="Document processing failed. Please try again.",
        ) from exc
