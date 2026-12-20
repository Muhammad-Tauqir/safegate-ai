"""Link analyzer (specs.md 8.9; issue #44, F-LM-1..3). Runs in the app, not the sandbox.

    report = analyze_url("https://easypaisa-reward.top/claim", settings, session)
    report.findings, report.info   # list[Finding], UrlInfo

Checks:
- LOOKALIKE_DOMAIN: the registered domain imitates a brand. Fuzzy match
  (rapidfuzz ratio >= 80, not exact) OR the brand sits INSIDE the registered
  domain as a token or substring (easypaisa-reward.top, jazzcash-bonus.top).
- BRAND_IN_URL: a brand name in the subdomain or path of a domain it doesn't own.
- PUNYCODE_DOMAIN: an xn-- label (or a non-ASCII host, which becomes one).
- IP_URL, NO_HTTPS.
- NEW_DOMAIN: WHOIS creation date < 30 days, cached in the DB for 24 h; a WHOIS
  failure is WHOIS_UNAVAILABLE (info), never an error.
- SHORTENED_URL: known shorteners are followed, max 5 hops, 5 s, no body read
  (HEAD, or GET with at most 100 KB). Every hop's host is resolved first and a
  private, loopback, link-local, reserved or internal address stops the walk
  (REDIRECT_BLOCKED): no request ever goes to 127.0.0.1, 169.254.169.254, app:8000…
  The final URL gets the same domain checks.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import logging
import re
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin, urlsplit

import httpx
import tldextract
from rapidfuzz import fuzz
from sqlmodel import Session, select

from app.config import Settings, get_settings
from app.findings import lookup
from app.models import Finding, UrlInfo, WhoisCacheRow

log = logging.getLogger("safegate.link")

URL_MAX = 2048
MAX_HOPS = 5
FETCH_BUDGET_S = 5.0
BODY_MAX = 100 * 1024
WHOIS_TIMEOUT_S = 5.0
WHOIS_CACHE = timedelta(hours=24)
NEW_DOMAIN_DAYS = 30
FUZZ_MIN = 80
FUZZ_MIN_LEN = 6  # "apply" vs "apple" scores 80: short words only match exactly
USER_AGENT = "SafeGate-LinkCheck/1.0"

# Bundled public suffix list: no network fetch, no cache dir (read-only container).
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# Official domains. The label (registered domain minus suffix) is what look-alikes copy.
BRAND_DOMAINS = (
    "easypaisa.com.pk", "jazzcash.com.pk", "bisp.gov.pk", "hbl.com", "meezanbank.com",
    "ubldigital.com", "nadra.gov.pk", "fbr.gov.pk", "pta.gov.pk", "sbp.org.pk",
    "bankalfalah.com", "mcb.com.pk", "abl.com", "nayapay.com", "sadapay.pk",
    "daraz.pk", "facebook.com", "google.com", "whatsapp.com", "instagram.com",
    "microsoft.com", "apple.com", "paypal.com", "amazon.com", "netflix.com",
)
# Other domains a brand legitimately uses (no finding for these).
BRAND_ALIASES = {
    "jazzcash": ("jazz.com.pk",), "easypaisa": ("telenor.com.pk",), "facebook": ("fb.com",),
    "whatsapp": ("wa.me",), "google": ("google.com.pk", "goo.gl", "youtube.com"),
    "ehsaas": ("pass.gov.pk",),
}
# Brand words that are not domains above but still get impersonated.
EXTRA_BRAND_WORDS = ("ehsaas",)
SUBSTRING_MIN = 5  # shorter brands (hbl, abl, mcb, pta, fbr, bisp) must match a whole token

SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "goo.gl", "ow.ly", "buff.ly",
    "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc", "t.ly", "bl.ink", "s.id", "v.gd",
    "shorte.st", "adf.ly", "lnkd.in", "bit.do",
})
BLOCKED_HOSTS = frozenset({"localhost", "app", "caddy", "metadata", "metadata.google.internal"})


@dataclass
class LinkReport:
    findings: list[Finding]
    info: UrlInfo
    notes: list[str] = field(default_factory=list)


def _f(finding_id: str, detail: str, location: str | None = None) -> Finding:
    spec = lookup(finding_id)
    return Finding(id=finding_id, category=spec.category, severity=spec.severity, title=spec.title,
                   detail=detail, location=location)


# --- parsing ---------------------------------------------------------------------


class BadUrl(ValueError):
    pass


_SCHEME_ONLY = re.compile(r"^[a-z][a-z0-9+.-]*:(?!\d)", re.IGNORECASE)


def normalize(raw: str) -> str:
    """Trim, add https:// when no scheme was typed. Raises BadUrl."""
    url = (raw or "").strip().strip("<>\"'")
    if not url or len(url) > URL_MAX or any(c.isspace() for c in url):
        raise BadUrl("not a single URL")
    if "://" not in url:
        if _SCHEME_ONLY.match(url):  # javascript:, data:, mailto: … (not host:port)
            raise BadUrl("only http(s) links can be checked")
        url = "https://" + url
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise BadUrl("only http(s) links can be checked")
    host = parts.hostname
    if "." not in host and not as_ip(host) and host != "localhost":
        raise BadUrl("no website name in the link")
    return url


def host_ascii(host: str) -> str:
    host = host.strip(".").lower()
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def as_ip(host: str) -> ipaddress._BaseAddress | None:
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


def registered_domain(host: str) -> str:
    ext = _extract(host)
    reg = getattr(ext, "top_domain_under_public_suffix", None)
    if reg is None:
        reg = ext.registered_domain
    return reg or host


# --- brand checks -------------------------------------------------------------


def _brands() -> dict[str, tuple[str, ...]]:
    out: dict[str, tuple[str, ...]] = {}
    for dom in BRAND_DOMAINS:
        label = _extract(dom).domain
        out[label] = (dom, *BRAND_ALIASES.get(label, ()))
    for word in EXTRA_BRAND_WORDS:
        out.setdefault(word, BRAND_ALIASES.get(word, ()))
    return out


BRANDS = _brands()
_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})


def owned_by_brand(reg: str) -> str | None:
    for brand, domains in BRANDS.items():
        if reg in domains:
            return brand
    return None


def brand_in_label(label: str) -> str | None:
    """The brand a domain label copies: fuzzy whole label/token, or brand inside it."""
    label = label.translate(_LEET)  # faceb00k -> facebook, paypa1 -> paypal
    tokens = [t for t in _TOKEN_SPLIT.split(label) if t]
    for brand in BRANDS:
        if brand in tokens:
            return brand
        if len(brand) >= SUBSTRING_MIN and brand in label:
            return brand
        for candidate in [label, *tokens]:
            if len(candidate) >= FUZZ_MIN_LEN and candidate != brand and fuzz.ratio(candidate, brand) >= FUZZ_MIN:
                return brand
    return None


def brand_checks(host: str, path: str) -> list[Finding]:
    reg = registered_domain(host)
    if owned_by_brand(reg):
        return []
    out = []
    label = _extract(host).domain
    brand = brand_in_label(label)
    if brand:
        out.append(_f("LOOKALIKE_DOMAIN",
                      f"'{reg}' looks like {brand} but is not its official website.", reg))
    rest = (host[: -len(reg)] if host.endswith(reg) else "") + " " + path.lower()
    words = set(_TOKEN_SPLIT.split(rest))
    named = next((b for b in BRANDS if b != brand and (b in words or (len(b) >= SUBSTRING_MIN and b in rest))), None)
    if named:
        out.append(_f("BRAND_IN_URL", f"The link mentions {named} but goes to '{reg}'.", reg))
    return out


# --- domain age (WHOIS) ---------------------------------------------------------

WhoisLookup = Callable[[str], datetime | None]


def _python_whois(domain: str) -> datetime | None:
    import whois
    data = whois.whois(domain)
    created = data.get("creation_date") if hasattr(data, "get") else getattr(data, "creation_date", None)
    if isinstance(created, list):
        created = min((c for c in created if isinstance(c, datetime)), default=None)
    if isinstance(created, datetime) and created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    return created if isinstance(created, datetime) else None


_whois_pool = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="whois")


def domain_created(domain: str, session: Session | None, lookup_fn: WhoisLookup | None = None
                   ) -> tuple[bool, datetime | None]:
    """(ok, creation date). Cached 24 h in whois_cache when a session is given."""
    now = datetime.now(timezone.utc)
    row = None
    if session is not None:
        row = session.exec(select(WhoisCacheRow).where(WhoisCacheRow.domain == domain)).first()
        if row is not None and row.checked_at and now - _aware(row.checked_at) < WHOIS_CACHE:
            return row.ok, _aware(row.created) if row.created else None
    fn = lookup_fn or _python_whois
    try:
        created = _whois_pool.submit(fn, domain).result(timeout=WHOIS_TIMEOUT_S)
        ok = True
    except Exception as exc:  # noqa: BLE001 - WHOIS failure is info, never an error
        log.info("whois %s failed: %s", domain, type(exc).__name__)
        created, ok = None, False
    if session is not None:
        row = row or WhoisCacheRow(domain=domain)
        row.created, row.ok, row.checked_at = created, ok, now
        session.add(row)
        session.commit()
    return ok, created


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# --- redirects ------------------------------------------------------------------

Resolver = Callable[[str], list[str]]


def _resolve(host: str) -> list[str]:
    return sorted({info[4][0] for info in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)})


def blocked_reason(host: str, resolver: Resolver) -> str | None:
    """Why we must not connect to host, or None. Every resolved address must be public."""
    h = host_ascii(host)
    if h in BLOCKED_HOSTS or h.endswith((".local", ".internal", ".localhost")) or "." not in h and not as_ip(h):
        return f"internal host name '{h}'"
    ip = as_ip(h)
    try:
        addrs = [str(ip)] if ip else resolver(h)
    except OSError:
        return None  # unresolvable: the request would fail anyway; not a block
    for a in addrs:
        addr = ipaddress.ip_address(a.split("%")[0])
        if getattr(addr, "ipv4_mapped", None):
            addr = addr.ipv4_mapped
        if not addr.is_global or addr.is_multicast:
            return f"'{h}' points to a private or internal address ({addr})"
    return None


@dataclass
class Walk:
    final: str
    hops: list[str]
    blocked: str | None = None
    error: str | None = None


def follow_redirects(url: str, client: httpx.Client | None = None, resolver: Resolver | None = None,
                     budget_s: float = FETCH_BUDGET_S) -> Walk:
    """Follow up to MAX_HOPS redirects by hand, checking every hop before connecting."""
    resolver = resolver or _resolve
    own = client is None
    client = client or httpx.Client(timeout=budget_s, follow_redirects=False, headers={"User-Agent": USER_AGENT})
    deadline = time.monotonic() + budget_s
    hops: list[str] = []
    try:
        for _ in range(MAX_HOPS + 1):
            parts = urlsplit(url)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                return Walk(url, hops, error="redirect to a non-web address")
            reason = blocked_reason(parts.hostname, resolver)
            if reason:
                return Walk(url, hops, blocked=reason)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return Walk(url, hops, error="took too long")
            resp = client.head(url, timeout=remaining)
            if resp.status_code in (405, 501):
                with client.stream("GET", url, timeout=remaining) as r:
                    for i, _chunk in enumerate(r.iter_bytes()):
                        if (i + 1) * 65536 >= BODY_MAX:
                            break
                    resp = r
            if not resp.is_redirect:
                return Walk(url, hops)
            nxt = urljoin(url, resp.headers.get("location", ""))
            hops.append(nxt)
            url = nxt
        return Walk(url, hops, error=f"more than {MAX_HOPS} redirects")
    except httpx.HTTPError as exc:
        return Walk(url, hops, error=type(exc).__name__)
    finally:
        if own:
            client.close()


# --- the analyzer ----------------------------------------------------------------


def _host_checks(url: str, session: Session | None, whois_fn: WhoisLookup | None,
                 use_whois: bool) -> list[Finding]:
    parts = urlsplit(url)
    raw_host = parts.hostname or ""
    host = host_ascii(raw_host)
    out: list[Finding] = []
    if parts.scheme == "http":
        out.append(_f("NO_HTTPS", "The link uses plain http, so the connection is not encrypted.", host))
    if as_ip(host):
        out.append(_f("IP_URL", f"The link goes to the bare address {host}, not a website name.", host))
        return out
    if any(label.startswith("xn--") for label in host.split(".")):
        out.append(_f("PUNYCODE_DOMAIN",
                      f"The website name '{raw_host}' uses letters from other alphabets that look like normal ones.", host))
    out += brand_checks(host, parts.path or "")
    reg = registered_domain(host)
    if use_whois and not owned_by_brand(reg) and reg not in SHORTENERS:
        ok, created = domain_created(reg, session, whois_fn)
        if not ok:
            out.append(_f("WHOIS_UNAVAILABLE", f"Could not look up when '{reg}' was registered.", reg))
        elif created and datetime.now(timezone.utc) - created < timedelta(days=NEW_DOMAIN_DAYS):
            days = max(0, (datetime.now(timezone.utc) - created).days)
            out.append(_f("NEW_DOMAIN", f"'{reg}' was registered only {days} days ago.", reg))
    return out


def analyze_url(raw: str, settings: Settings | None = None, session: Session | None = None, *,
                fetch: bool = True, use_whois: bool = True, whois_fn: WhoisLookup | None = None,
                client: httpx.Client | None = None, resolver: Resolver | None = None) -> LinkReport:
    """Check one link. Raises BadUrl for input that is not an http(s) URL."""
    settings = settings or get_settings()
    url = normalize(raw)
    host = host_ascii(urlsplit(url).hostname or "")
    findings = _host_checks(url, session, whois_fn, use_whois)
    info = UrlInfo(input=raw.strip()[:URL_MAX], final=None, registered_domain=registered_domain(host), redirects=[])
    notes: list[str] = []

    if registered_domain(host) in SHORTENERS or host in SHORTENERS:
        findings.append(_f("SHORTENED_URL", f"'{host}' is a link shortener that hides where it really goes.", host))
        if fetch:
            walk = follow_redirects(url, client=client, resolver=resolver)
            info.redirects = walk.hops[:MAX_HOPS]
            info.final = walk.final
            if walk.blocked:
                findings.append(_f("REDIRECT_BLOCKED", f"The link leads to {walk.blocked}; we did not open it.",
                                   urlsplit(walk.final).hostname))
            elif walk.error:
                notes.append(f"could not follow the link: {walk.error}")
            if walk.final != url and not walk.blocked:
                final_findings = _host_checks(walk.final, session, whois_fn, use_whois)
                seen = {(f.id, f.location) for f in findings}
                findings += [f for f in final_findings if (f.id, f.location) not in seen]
                info.registered_domain = registered_domain(host_ascii(urlsplit(walk.final).hostname or ""))
    return LinkReport(findings, info, notes)


URL_IN_TEXT = re.compile(r"(?:https?://|www\.)[^\s<>\"']+|\b(?:[a-z0-9-]+\.)+[a-z]{2,24}(?:/[^\s<>\"']*)?",
                         re.IGNORECASE)


def find_urls(text: str, limit: int = 5) -> list[str]:
    """Links in free text that have a real public suffix (so 'file.txt' or 'e.g.' don't count)."""
    out: list[str] = []
    for m in URL_IN_TEXT.finditer(text or ""):
        candidate = m.group(0).rstrip(".,;:!?)]}")
        host = urlsplit(candidate if "://" in candidate else "https://" + candidate).hostname or ""
        if _extract(host).suffix and candidate not in out:
            out.append(candidate)
        if len(out) == limit:
            break
    return out
