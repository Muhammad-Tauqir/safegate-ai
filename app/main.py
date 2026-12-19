"""FastAPI entry point: `uvicorn app.main:app` (specs.md 3, 7).

Every error leaves as {"error": "<code>", "message": "<human text>"}.
Routers for scan, download, red team and WhatsApp are added by their own issues.
"""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.config import STATIC_DIR, get_settings

log = logging.getLogger("safegate")

# Default machine code and message for each status we return.
ERROR_CODES: dict[int, tuple[str, str]] = {
    400: ("bad_request", "The request is not valid."),
    401: ("unauthorized", "A valid admin token is required."),
    404: ("not_found", "Not found. Scan results and cleaned files expire after 60 minutes."),
    405: ("method_not_allowed", "This method is not allowed here."),
    413: ("file_too_large", "The file is too large."),
    415: ("unsupported_type", "This file type is not supported."),
    429: ("rate_limited", "Too many scans. Please wait a minute and try again."),
    500: ("internal_error", "Something went wrong on our side. Please try again."),
}


class ApiError(Exception):
    """Raise from any route: `raise ApiError(413, "file_too_large", "Max size is 10 MB.")`."""

    def __init__(self, status: int, code: str | None = None, message: str | None = None):
        default_code, default_msg = ERROR_CODES.get(status, ERROR_CODES[500])
        self.status = status
        self.code = code or default_code
        self.message = message or default_msg
        super().__init__(self.message)


def error_response(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": code, "message": message})


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="SafeGate AI",
        version="0.1.0",
        docs_url=None if settings.is_prod else "/docs",
        redoc_url=None,
    )

    if settings.is_prod and settings.ADMIN_TOKEN == "change-me":
        log.warning("ADMIN_TOKEN is still 'change-me': set a real token in .env")

    @app.exception_handler(ApiError)
    async def _api_error(_: Request, exc: ApiError) -> JSONResponse:
        return error_response(exc.status, exc.code, exc.message)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        code, default_msg = ERROR_CODES.get(exc.status_code, (f"http_{exc.status_code}", "Request failed."))
        # Starlette's default details ("Not Found") are not user-friendly; keep ours for those.
        custom = isinstance(exc.detail, str) and exc.detail not in {"Not Found", "Method Not Allowed"}
        return error_response(exc.status_code, code, exc.detail if custom else default_msg)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        first = exc.errors()[0] if exc.errors() else {}
        field = ".".join(str(p) for p in first.get("loc", []) if p not in ("body", "query", "path"))
        detail = first.get("msg", "Invalid input")
        return error_response(400, "bad_request", f"{field}: {detail}" if field else detail)

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, exc: Exception) -> JSONResponse:
        log.exception("Unhandled error", exc_info=exc)
        code, msg = ERROR_CODES[500]
        return error_response(500, code, msg)

    @app.get("/health")
    async def health() -> dict:
        return {"ok": True}

    # Static frontend last, so /api/* and /health are matched first.
    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True, check_dir=False), name="static")
    return app


app = create_app()
