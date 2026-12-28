"""See through links that hide their destination behind a trusted site.

Two cases: mail-security gateways that rewrite every link (Safe Links, URL Defense), which are
harmless wrappers, and redirect endpoints on well-known sites (google.com/url?q=...), which attackers
use precisely because the visible domain is trusted. Nothing is fetched: the destination is read from
the link itself.
"""
from __future__ import annotations

import base64
import re
from urllib.parse import parse_qs, unquote, urlsplit

SCANNERS = ("safelinks.protection.outlook.com", "urldefense.proofpoint.com", "urldefense.com", "linkprotect.cudasvc.com", "protect-us.mimecast.com")
# Query parameters that carry a destination on redirect endpoints. redirect_uri and continue are left out on
# purpose: every normal "Sign in with ..." link has them.
REDIRECT_PARAMS = ("url", "q", "u", "uddg", "target", "dest", "destination", "goto", "redirect", "redirect_url", "link", "to", "adurl")


def _as_url(value: str) -> str | None:
    value = unquote(value).strip() if "%3a" in value.lower() else value.strip()
    return value if re.match(r"https?://[^\s/]+\.[^\s/]+", value, re.IGNORECASE) else None


def unwrap_once(url: str) -> tuple[str, bool] | None:
    """(destination, wrapper_is_a_security_scanner) or None when the link is not a wrapper."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        query = parse_qs(parts.query)
    except ValueError:
        return None
    scanner = any(host == s or host.endswith("." + s) for s in SCANNERS)
    if host == "urldefense.proofpoint.com" and "/v2/" in parts.path and "u" in query:
        return unquote(query["u"][0].replace("_", "/").replace("-", "%")), True
    if host == "urldefense.com" and "/v3/__" in parts.path:
        m = re.search(r"/v3/__(.+?)__;", url)
        return (m.group(1), True) if m else None
    if host.endswith("bing.com") and "u" in query and query["u"][0].startswith("a1"):
        token = query["u"][0][2:]
        try:
            target = _as_url(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)).decode("utf-8", "ignore"))
        except ValueError:
            target = None
        return (target, False) if target else None
    for name in REDIRECT_PARAMS:
        for value in query.get(name, []):
            target = _as_url(value)
            if target and (urlsplit(target).hostname or "").lower() != host:
                return target, scanner
    return None


def unwrap(url: str, depth: int = 4) -> tuple[str, bool] | None:
    """Follow nested wrappers. The flag is True only when every layer was a security scanner."""
    found, only_scanners = None, True
    for _ in range(depth):
        step = unwrap_once(url)
        if not step:
            break
        url, scanner = step
        only_scanners &= scanner
        found = url
    return (found, only_scanners) if found else None
