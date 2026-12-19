import pytest
from fastapi.testclient import TestClient
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from app.config import get_settings
from app.main import create_app
from app.ratelimit import RateLimiter

PHONE_A = {"X-Forwarded-For": "203.0.113.10"}
PHONE_B = {"X-Forwarded-For": "198.51.100.20"}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.delenv("RATE_LIMIT_PER_MIN", raising=False)
    get_settings.cache_clear()
    # What uvicorn does with FORWARDED_ALLOW_IPS=*: client.host comes from X-Forwarded-For.
    yield TestClient(ProxyHeadersMiddleware(create_app(), trusted_hosts="*"), raise_server_exceptions=False)
    get_settings.cache_clear()


def scan(client, headers):
    return client.post("/api/scan/file", files={"file": ("a.txt", b"hello")}, headers=headers)


def test_11th_scan_in_a_minute_returns_429(client):
    for i in range(10):
        assert scan(client, PHONE_A).status_code == 200, f"scan {i + 1}"
    resp = scan(client, PHONE_A)
    assert resp.status_code == 429
    assert resp.json() == {"error": "rate_limited", "message": "Too many scans. Please wait a minute and try again."}
    assert 1 <= int(resp.headers["Retry-After"]) <= 60


def test_two_phones_are_limited_separately(client):
    for _ in range(10):
        scan(client, PHONE_A)
    assert scan(client, PHONE_A).status_code == 429
    assert scan(client, PHONE_B).status_code == 200


def test_reads_are_not_limited(client):
    for _ in range(10):
        scan(client, PHONE_A)
    assert client.get("/health", headers=PHONE_A).status_code == 200
    assert client.get("/api/scans/recent", headers=PHONE_A).status_code == 200


def test_oversized_upload_does_not_use_a_scan(client, monkeypatch):
    big = {"Content-Length": str(50 * 1024 * 1024), **PHONE_A}
    for _ in range(12):
        assert client.post("/api/scan/file", content=b"x", headers=big).status_code == 413
    assert scan(client, PHONE_A).status_code == 200


def test_limit_is_configurable(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("RATE_LIMIT_PER_MIN", "2")
    get_settings.cache_clear()
    try:
        c = TestClient(create_app())
        assert [scan(c, {}).status_code for _ in range(3)] == [200, 200, 429]
    finally:
        get_settings.cache_clear()


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_window_slides():
    clock = FakeClock()
    rl = RateLimiter(limit=2, window=60, clock=clock)
    assert rl.hit("ip") == 0
    clock.now += 30
    assert rl.hit("ip") == 0
    assert rl.hit("ip") == pytest.approx(30)  # first hit expires in 30 s
    clock.now += 30
    assert rl.hit("ip") == 0  # first hit has left the window
    assert rl.hit("ip") > 0


def test_rejected_hits_do_not_extend_the_wait():
    clock = FakeClock()
    rl = RateLimiter(limit=1, window=60, clock=clock)
    rl.hit("ip")
    for _ in range(5):
        clock.now += 10
        rl.hit("ip")
    clock.now += 10  # 60 s after the only allowed hit
    assert rl.hit("ip") == 0


def test_idle_ips_are_swept():
    clock = FakeClock()
    rl = RateLimiter(limit=5, window=60, clock=clock)
    for i in range(100):
        rl.hit(f"10.0.0.{i}")
    clock.now += 400
    rl.hit("fresh")
    assert list(rl._hits) == ["fresh"]
