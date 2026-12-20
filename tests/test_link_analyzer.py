"""Link analyzer and POST /api/scan/url (issue #44; specs.md 8.9)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, SQLModel, create_engine, select

from app import link_analyzer as la
from app.config import Settings, get_settings
from app.models import WhoisCacheRow

S = Settings(_env_file=None)
OLD = datetime(2015, 1, 1, tzinfo=timezone.utc)


def ids(url: str, **kw) -> set[str]:
    kw.setdefault("fetch", False)
    kw.setdefault("whois_fn", lambda d: OLD)
    return {f.id for f in la.analyze_url(url, S, **kw).findings}


# --- brand / host checks --------------------------------------------------------


@pytest.mark.parametrize("url", [
    "https://easypaisa-reward.top/claim",   # brand inside the registered domain (the issue's case)
    "jazzcash-bonus.top",                   # no scheme typed
    "https://jazzcassh.com.pk/verify",      # typo, fuzzy >= 80
    "https://login.meezanbank-secure.com",
    "https://bisp-ehsaas.pk/register",      # short brand as a whole token
    "https://www.faceb00k.com",
])
def test_lookalikes_are_flagged(url):
    assert "LOOKALIKE_DOMAIN" in ids(url)


@pytest.mark.parametrize("url", [
    "https://www.easypaisa.com.pk/", "https://jazzcash.com.pk/x", "https://google.com",
    "https://accounts.google.com/signin", "https://wa.me/923001234567", "https://apply.com",
    "https://example.org/news", "https://dawn.com/news/123", "https://habib.edu.pk",
])
def test_official_and_ordinary_domains_are_not(url):
    assert not ids(url) & {"LOOKALIKE_DOMAIN", "BRAND_IN_URL"}


def test_brand_in_path_or_subdomain():
    assert "BRAND_IN_URL" in ids("https://evil.top/easypaisa/login")
    assert "BRAND_IN_URL" in ids("https://jazzcash.verify-account.top/")
    assert "BRAND_IN_URL" not in ids("https://jazzcash.com.pk/easypaisa")


def test_punycode_ip_and_http():
    assert "PUNYCODE_DOMAIN" in ids("https://xn--fcebook-8va.com")
    assert "PUNYCODE_DOMAIN" in ids("https://fаcebook.com")  # Cyrillic а
    got = ids("http://192.168.1.10/login")
    assert {"IP_URL", "NO_HTTPS"} <= got
    assert "NO_HTTPS" not in ids("easypaisa.com.pk")  # no scheme typed: not flagged


@pytest.mark.parametrize("raw", ["", "javascript:alert(1)", "ftp://x.com/a", "two words.com", "x" * 3000])
def test_bad_input_raises(raw):
    with pytest.raises(la.BadUrl):
        la.analyze_url(raw, S, fetch=False, use_whois=False)


# --- WHOIS ------------------------------------------------------------------------


def test_new_domain_and_whois_failure_is_info():
    young = datetime.now(timezone.utc) - timedelta(days=3)
    assert "NEW_DOMAIN" in ids("https://some-new-shop.top", whois_fn=lambda d: young)
    assert "NEW_DOMAIN" not in ids("https://some-old-shop.top", whois_fn=lambda d: OLD)

    def boom(d):
        raise OSError("whois down")
    report = la.analyze_url("https://some-shop.top", S, fetch=False, whois_fn=boom)
    f = next(f for f in report.findings if f.id == "WHOIS_UNAVAILABLE")
    assert f.severity == "info"


def test_whois_is_cached_24h(tmp_path):
    engine = create_engine(f"sqlite:///{(tmp_path / 'w.db').as_posix()}")
    SQLModel.metadata.create_all(engine)
    calls = []

    def lookup(d):
        calls.append(d)
        return OLD
    with Session(engine) as session:
        la.analyze_url("https://cached-shop.top/a", S, session, fetch=False, whois_fn=lookup)
        la.analyze_url("https://www.cached-shop.top/b", S, session, fetch=False, whois_fn=lookup)
        assert calls == ["cached-shop.top"]
        row = session.exec(select(WhoisCacheRow)).one()
        row.checked_at = datetime.now(timezone.utc) - timedelta(hours=25)
        session.add(row)
        session.commit()
        la.analyze_url("https://cached-shop.top", S, session, fetch=False, whois_fn=lookup)
        assert len(calls) == 2
    engine.dispose()


def test_brand_domains_skip_whois():
    calls = []
    ids("https://www.easypaisa.com.pk", whois_fn=lambda d: calls.append(d))
    assert calls == []


# --- shorteners and redirects -------------------------------------------------


def resolver_for(table: dict[str, str]):
    return lambda host: [table.get(host, "93.184.216.34")]


def client_for(routes: dict[str, httpx.Response], seen: list[str]):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return routes.get(str(request.url), httpx.Response(200))
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_shortener_is_followed_and_final_url_checked():
    seen: list[str] = []
    routes = {"https://bit.ly/abc": httpx.Response(301, headers={"location": "https://easypaisa-reward.top/claim"})}
    with client_for(routes, seen) as c:
        report = la.analyze_url("https://bit.ly/abc", S, client=c, resolver=resolver_for({}),
                                whois_fn=lambda d: OLD)
    got = {f.id for f in report.findings}
    assert {"SHORTENED_URL", "LOOKALIKE_DOMAIN"} <= got
    assert report.info.final == "https://easypaisa-reward.top/claim"
    assert report.info.redirects == ["https://easypaisa-reward.top/claim"]
    assert report.info.registered_domain == "easypaisa-reward.top"


@pytest.mark.parametrize("target,table", [
    ("http://127.0.0.1/admin", {}),
    ("http://169.254.169.254/latest/meta-data", {}),
    ("http://localhost:8000/", {}),
    ("http://app:8000/api/redteam/round", {}),
    ("http://[::1]/", {}),
    ("https://sneaky.example.com/", {"sneaky.example.com": "10.0.0.5"}),  # public name, private IP
    ("https://mapped.example.com/", {"mapped.example.com": "::ffff:127.0.0.1"}),
])
def test_redirect_to_internal_address_is_refused(target, table):
    seen: list[str] = []
    routes = {"https://bit.ly/x": httpx.Response(302, headers={"location": target})}
    with client_for(routes, seen) as c:
        report = la.analyze_url("https://bit.ly/x", S, client=c, resolver=resolver_for(table), use_whois=False)
    assert "REDIRECT_BLOCKED" in {f.id for f in report.findings}
    assert seen == ["https://bit.ly/x"]  # the internal address was never requested


def test_redirect_loop_stops_after_five_hops():
    seen: list[str] = []
    routes = {f"https://bit.ly/{i}": httpx.Response(302, headers={"location": f"https://bit.ly/{i + 1}"})
              for i in range(20)}
    with client_for(routes, seen) as c:
        report = la.analyze_url("https://bit.ly/0", S, client=c, resolver=resolver_for({}), use_whois=False)
    assert len(seen) == la.MAX_HOPS + 1
    assert len(report.info.redirects) == la.MAX_HOPS


def test_non_shorteners_are_not_fetched():
    seen: list[str] = []
    with client_for({}, seen) as c:
        la.analyze_url("https://example.org/page", S, client=c, resolver=resolver_for({}), use_whois=False)
    assert seen == []


def test_find_urls_in_text():
    text = "Mubarak! claim at jazzcash-bonus.top/claim. Also see file.txt, e.g. http://bit.ly/x)"
    assert la.find_urls(text) == ["jazzcash-bonus.top/claim", "http://bit.ly/x"]
    assert la.find_urls("hello how are you") == []


# --- API --------------------------------------------------------------------------


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    get_settings.cache_clear()
    monkeypatch.setattr(la, "_python_whois", lambda d: OLD)
    from app.main import create_app
    with TestClient(create_app(), raise_server_exceptions=False) as c:
        yield c


def test_scan_url_endpoint(client):
    r = client.post("/api/scan/url", json={"url": "https://easypaisa-reward.top/claim", "lang": "ur"})
    assert r.status_code == 200
    body = r.json()
    assert body["type"] == "url" and body["verdict"] in ("SUSPICIOUS", "HIGH_RISK")
    assert "LOOKALIKE_DOMAIN" in {f["id"] for f in body["findings"]}
    assert body["url"]["registered_domain"] == "easypaisa-reward.top"
    assert body["explanation"]["language"] == "ur"
    # stored: GET /api/scan/{job_id} rebuilds it
    assert client.get(f"/api/scan/{body['job_id']}").json()["url"]["input"] == "https://easypaisa-reward.top/claim"


def test_scan_url_official_site_has_no_threats(client):
    r = client.post("/api/scan/url", json={"url": "https://www.easypaisa.com.pk"})
    assert r.json()["verdict"] == "NO_THREATS_FOUND"


@pytest.mark.parametrize("payload", [{"url": "javascript:alert(1)"}, {"url": ""}, {}, {"url": "x.com", "lang": "fr"}])
def test_scan_url_rejects_bad_input(client, payload):
    r = client.post("/api/scan/url", json=payload)
    assert r.status_code == 400
