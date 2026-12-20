"""FastAPI entry point: `uvicorn app.main:app` (specs.md 3, 7).

Every error leaves as {"error": "<code>", "message": "<human text>"}.
Routers for scan, download, red team and WhatsApp are added by their own issues.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.config import STATIC_DIR, get_settings
from app.db import dispose_engines, get_engine
from app.errors import ERROR_CODES, ApiError, error_response
from app.ratelimit import RateLimiter, is_scan_request, retry_after_header
from app.routes import download, redteam, rules, scan, whatsapp

__all__ = ["ApiError", "app", "create_app"]

log = logging.getLogger("safegate")

# Multipart framing and form fields on top of the file itself.
BODY_SLACK_BYTES = 64 * 1024
ADMIN_TOKEN_MIN = 16


@asynccontextmanager
async def lifespan(_: FastAPI):
    get_engine()  # open the DB and create missing tables now, so a bad DB_URL fails at startup
    yield
    dispose_engines()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="SafeGate AI",
        version="0.1.0",
        docs_url=None if settings.is_prod else "/docs",
        redoc_url=None,
        lifespan=lifespan,
    )

    # ADMIN_TOKEN guards the red team and rule endpoints: never run prod with the default.
    if settings.is_prod and (settings.ADMIN_TOKEN == "change-me" or len(settings.ADMIN_TOKEN) < ADMIN_TOKEN_MIN):
        raise RuntimeError(
            f"ADMIN_TOKEN is the default or shorter than {ADMIN_TOKEN_MIN} chars: set a strong one in .env "
            "(e.g. `openssl rand -hex 32`). Refusing to start with APP_ENV=prod."
        )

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

    app.state.scan_limiter = RateLimiter(settings.RATE_LIMIT_PER_MIN)

    # Registered before _reject_huge_bodies, so it runs after it: an oversized body gets 413
    # without using up one of the client's scans. Both run before the body is read.
    @app.middleware("http")
    async def _rate_limit_scans(request: Request, call_next):
        if is_scan_request(request.method, request.url.path):
            ip = request.client.host if request.client else "unknown"
            wait = request.app.state.scan_limiter.hit(ip)
            if wait:
                code, msg = ERROR_CODES[429]
                resp = error_response(429, code, msg)
                resp.headers["Retry-After"] = retry_after_header(wait)
                return resp
        return await call_next(request)

    @app.middleware("http")
    async def _reject_huge_bodies(request: Request, call_next):
        # Refuse before the body is read when the client declares the size up front.
        # Uploads without Content-Length are still capped while streaming in app/intake.py.
        declared = request.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > get_settings().max_upload_bytes + BODY_SLACK_BYTES:
            return error_response(413, "file_too_large", f"The file is larger than {get_settings().MAX_UPLOAD_MB} MB.")
        return await call_next(request)

    @app.get("/health")
    async def health() -> dict:
        return {"ok": True}

    app.include_router(scan.router)
    app.include_router(download.router)
    app.include_router(redteam.router)
    app.include_router(rules.router)
    app.include_router(whatsapp.router)

    # Static frontend last, so /api/* and /health are matched first.
    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True, check_dir=False), name="static")
    return app


app = create_app()
