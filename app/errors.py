"""API error format: every error leaves as {"error": "<code>", "message": "<human text>"}."""

from __future__ import annotations

from fastapi.responses import JSONResponse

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
