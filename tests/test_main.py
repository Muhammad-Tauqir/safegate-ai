import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel

from app import main as app_main
from app.config import Settings
from app.main import ApiError, create_app


class Body(BaseModel):
    url: str


def make_client() -> TestClient:
    app: FastAPI = create_app()

    async def raises_api_error():
        raise ApiError(413, message="Max size is 10 MB.")

    async def crashes():
        raise RuntimeError("boom")

    async def needs_body(body: Body):
        return body

    for path, fn, method in [("/t/api-error", raises_api_error, "GET"),
                             ("/t/crash", crashes, "GET"),
                             ("/t/body", needs_body, "POST")]:
        app.add_api_route(path, fn, methods=[method])
        # The static mount at "/" catches everything, so test routes go in front of it.
        app.router.routes.insert(0, app.router.routes.pop())
    return TestClient(app, raise_server_exceptions=False)


client = make_client()


def assert_error(resp, status, code):
    assert resp.status_code == status
    body = resp.json()
    assert set(body) == {"error", "message"}
    assert body["error"] == code
    assert body["message"]
    return body


def test_health():
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"ok": True}


def test_unknown_api_path_is_json_404():
    assert_error(client.get("/api/does-not-exist"), 404, "not_found")


def test_wrong_method_is_json_405():
    assert_error(client.post("/health"), 405, "method_not_allowed")


def test_api_error_keeps_custom_message():
    body = assert_error(client.get("/t/api-error"), 413, "file_too_large")
    assert body["message"] == "Max size is 10 MB."


def test_validation_error_is_400():
    body = assert_error(client.post("/t/body", json={}), 400, "bad_request")
    assert "url" in body["message"]


def test_crash_is_generic_500_without_internals():
    body = assert_error(client.get("/t/crash"), 500, "internal_error")
    assert "boom" not in body["message"]


@pytest.mark.parametrize("token", ["change-me", "", "short-token"])
def test_prod_refuses_to_start_with_weak_admin_token(monkeypatch, token):
    monkeypatch.setattr(app_main, "get_settings", lambda: Settings(_env_file=None, APP_ENV="prod", ADMIN_TOKEN=token))
    with pytest.raises(RuntimeError, match="ADMIN_TOKEN"):
        create_app()


def test_prod_starts_with_strong_admin_token_and_dev_with_default(monkeypatch):
    monkeypatch.setattr(app_main, "get_settings", lambda: Settings(_env_file=None, APP_ENV="prod", ADMIN_TOKEN="x" * 32))
    assert create_app().docs_url is None  # prod also hides /docs
    monkeypatch.setattr(app_main, "get_settings", lambda: Settings(_env_file=None, APP_ENV="dev", ADMIN_TOKEN="change-me"))
    create_app()


def test_static_files_served():
    # app/static/.gitkeep exists in the repo; index.html arrives with issue #34.
    assert client.get("/.gitkeep").status_code == 200
