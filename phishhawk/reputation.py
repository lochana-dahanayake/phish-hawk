"""Optional third-party checks that need the network.

Keyless (on whenever online checks are enabled):
  * RDAP        - domain registration age (new domains are the strongest single phishing signal)
  * DNS-over-HTTPS (Cloudflare) - does the sender's domain exist / accept mail?
  * OpenPhish   - community feed of live phishing URLs

With an API key in the environment:
  * Google Safe Browsing   GOOGLE_SAFE_BROWSING_API_KEY
  * VirusTotal             VIRUSTOTAL_API_KEY

Only domains and URLs found in the email are sent, never the message text. Every call is
time-boxed and failures are reported as "unavailable" rather than breaking the analysis.
"""
from __future__ import annotations

import base64
import os
import time
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path

import httpx

from .parsing import ParsedEmail
from .signals import Signal, is_established, is_shared_platform

CACHE_DIR = Path(__file__).resolve().parents[1] / "data" / "cache"
OPENPHISH_FEED = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
TIMEOUT = httpx.Timeout(4.0, connect=3.0)
BUDGET_SECONDS = 7.0
_cache: dict[str, tuple[float, object]] = {}


def _cached(key: str, ttl: float, fn):
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < ttl:
        return hit[1]
    value = fn()
    _cache[key] = (time.time(), value)
    return value


def domain_age_days(client: httpx.Client, domain: str) -> int | None:
    def fetch():
        r = client.get(f"https://rdap.org/domain/{domain}", follow_redirects=True)
        if r.status_code != 200:
            return None
        for event in r.json().get("events", []):
            if event.get("eventAction") == "registration":
                when = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
                if when.tzinfo is None:
                    when = when.replace(tzinfo=timezone.utc)
                return (datetime.now(timezone.utc) - when).days
        return None
    return _cached(f"age:{domain}", 86400, fetch)


def dns_status(client: httpx.Client, domain: str) -> str:
    """'ok' | 'no_mail' (exists, cannot receive mail) | 'nxdomain' (does not exist)."""
    def fetch():
        def query(rtype):
            r = client.get("https://cloudflare-dns.com/dns-query", params={"name": domain, "type": rtype},
                           headers={"accept": "application/dns-json"})
            return r.json()
        mx = query("MX")
        if mx.get("Status") == 3:
            return "nxdomain"
        if mx.get("Answer"):
            return "ok"
        return "ok" if query("A").get("Answer") else "no_mail"
    return _cached(f"dns:{domain}", 3600, fetch)


def openphish_urls(client: httpx.Client) -> frozenset[str]:
    path = CACHE_DIR / "openphish.txt"

    def fetch():
        if not path.exists() or time.time() - path.stat().st_mtime > 6 * 3600:
            r = client.get(OPENPHISH_FEED, follow_redirects=True)
            r.raise_for_status()
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            path.write_text(r.text, encoding="utf-8")
        return frozenset(line.strip().rstrip("/").lower() for line in path.read_text(encoding="utf-8").splitlines() if line.strip())
    return _cached("openphish", 1800, fetch)


def safe_browsing(client: httpx.Client, urls: list[str], key: str) -> list[str]:
    body = {"client": {"clientId": "phish-hawk", "clientVersion": "3.0"},
            "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                           "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                           "threatEntries": [{"url": u} for u in urls]}}
    r = client.post("https://safebrowsing.googleapis.com/v4/threatMatches:find", params={"key": key}, json=body)
    r.raise_for_status()
    return sorted({m["threat"]["url"] for m in r.json().get("matches", [])})


def virustotal(client: httpx.Client, url: str, key: str) -> int | None:
    """Number of engines flagging the URL as malicious/suspicious (None if VirusTotal has no record)."""
    ident = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    r = client.get(f"https://www.virustotal.com/api/v3/urls/{ident}", headers={"x-apikey": key})
    if r.status_code == 404:
        return None
    r.raise_for_status()
    stats = r.json()["data"]["attributes"]["last_analysis_stats"]
    return int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))


def check(e: ParsedEmail) -> tuple[list[Signal], list[dict]]:
    """Run every available provider. Returns (signals, provider status rows for the UI)."""
    signals: list[Signal] = []
    status: dict[str, dict] = {}

    def note(name, state, detail=""):
        status[name] = {"provider": name, "status": state, "detail": detail}

    def full(url):
        return url if "://" in url else "http://" + url

    urls = [full(l.url) for l in e.links][:12]
    unknown = []
    for d in [e.from_domain] + [l.domain for l in e.links if not l.is_ip]:
        if d and d not in unknown and not is_established(d) and not is_shared_platform(d):
            unknown.append(d)
    unknown = unknown[:4]
    gsb_key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "")
    vt_key = os.environ.get("VIRUSTOTAL_API_KEY", "")

    with httpx.Client(timeout=TIMEOUT, headers={"user-agent": "phish-hawk/3.0"}) as client, \
            ThreadPoolExecutor(max_workers=8) as pool:
        jobs = {}
        for d in unknown:
            jobs[pool.submit(domain_age_days, client, d)] = ("age", d)
        if e.from_domain and e.from_domain in unknown:
            jobs[pool.submit(dns_status, client, e.from_domain)] = ("dns", e.from_domain)
        if urls:
            jobs[pool.submit(openphish_urls, client)] = ("openphish", None)
            if gsb_key:
                jobs[pool.submit(safe_browsing, client, urls, gsb_key)] = ("gsb", None)
            if vt_key:
                for u in urls[:3]:
                    jobs[pool.submit(virustotal, client, u, vt_key)] = ("vt", u)
        done, pending = wait(jobs, timeout=BUDGET_SECONDS)
        for f in pending:
            f.cancel()
            note({"age": "Domain age (RDAP)", "dns": "DNS", "openphish": "OpenPhish", "gsb": "Google Safe Browsing",
                  "vt": "VirusTotal"}[jobs[f][0]], "unavailable", "timed out")

        youngest: tuple[int, str] | None = None
        for f in done:
            kind, arg = jobs[f]
            try:
                result = f.result()
            except Exception as exc:  # network errors must never break an analysis
                note({"age": "Domain age (RDAP)", "dns": "DNS", "openphish": "OpenPhish", "gsb": "Google Safe Browsing",
                      "vt": "VirusTotal"}[kind], "unavailable", type(exc).__name__)
                continue
            if kind == "age":
                if result is not None and (youngest is None or result < youngest[0]):
                    youngest = (result, arg)
                status.setdefault("Domain age (RDAP)", {"provider": "Domain age (RDAP)", "status": "ok", "detail": ""})
                if result is not None:
                    status["Domain age (RDAP)"]["detail"] = (status["Domain age (RDAP)"]["detail"] + f" {arg}: {result} days;").strip()
            elif kind == "dns":
                note("DNS", "ok", f"{arg}: {result}")
                if result == "nxdomain":
                    signals.append(Signal("dns_nxdomain", 2.5, "reputation", "Sender domain does not exist", f"{arg} has no DNS records."))
                elif result == "no_mail":
                    signals.append(Signal("dns_no_mail", 0.6, "reputation", "Sender domain cannot receive mail", f"{arg} has no mail servers."))
            elif kind == "openphish":
                listed = [u for u in urls if u.rstrip("/").lower() in result]
                note("OpenPhish", "ok", f"{len(result)} live phishing URLs checked")
                if listed:
                    signals.append(Signal("openphish_hit", 6.0, "reputation", "Link is on the OpenPhish live phishing feed", listed[0]))
            elif kind == "gsb":
                note("Google Safe Browsing", "ok", f"{len(result)} match(es)")
                if result:
                    signals.append(Signal("safe_browsing_hit", 6.0, "reputation", "Google Safe Browsing flags a link", result[0]))
            elif kind == "vt":
                note("VirusTotal", "ok", status.get("VirusTotal", {}).get("detail", "") + f" {result if result is not None else 'no record'};")
                if result and result >= 2:
                    signals.append(Signal("virustotal_hit", min(6.0, 2.0 + result * 0.5), "reputation",
                                          f"{result} security vendors flag a link on VirusTotal", arg))
        if youngest:
            days, dom = youngest
            if days < 30:
                signals.append(Signal("domain_new", 3.0, "reputation", f"Domain registered only {days} days ago", f"{dom} — most phishing domains are used within days of registration."))
            elif days < 180:
                signals.append(Signal("domain_young", 1.4, "reputation", f"Domain is only {days // 30} months old", dom))
            elif days > 5 * 365 and len(unknown) == 1:
                signals.append(Signal("domain_old", -0.6, "reputation", f"Domain has existed for {days // 365} years", dom))

    if not gsb_key:
        note("Google Safe Browsing", "not configured", "set GOOGLE_SAFE_BROWSING_API_KEY")
    if not vt_key:
        note("VirusTotal", "not configured", "set VIRUSTOTAL_API_KEY")
    return signals, list(status.values())
