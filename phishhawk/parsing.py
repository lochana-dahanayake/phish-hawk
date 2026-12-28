"""Turn whatever the user gave us (.eml source, pasted headers + body, or just body text)
into one structured ParsedEmail that every detector works from."""
from __future__ import annotations

import html
import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from email import message_from_string, policy
from email.utils import getaddresses, parseaddr
from urllib.parse import urlsplit

import tldextract
from bs4 import BeautifulSoup, NavigableString

from . import attachments
from .unwrap import unwrap

# Offline public-suffix snapshot bundled with tldextract: never touches the network.
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

URL_RE = re.compile(r"(?:(?:https?|hxxps?|ftp)://|www\.)[^\s<>\"'\]\[(){}]+", re.IGNORECASE)
# A bare "domain.tld/path" such as bit.ly/3xAbc: only accepted with a path, to avoid matching prose.
BARE_URL_RE = re.compile(r"(?<![@\w./-])((?:[a-z0-9-]{1,63}\.){1,8}[a-z]{2,10}/[^\s<>\"')\]]+)", re.IGNORECASE)
# Lengths are bounded and matches start at a boundary: without that, a long run of letters takes
# quadratic time and one crafted email could hang the engine.
EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}")
MAX_BODY = 60_000          # characters of message text that are analysed: both ends of anything longer
KNOWN_HEADERS = {
    "from", "to", "cc", "bcc", "subject", "date", "reply-to", "return-path", "received", "message-id",
    "mime-version", "content-type", "delivered-to", "authentication-results", "x-mailer", "sender",
    "list-unsubscribe", "dkim-signature", "received-spf", "arc-authentication-results", "x-originating-ip",
    "content-transfer-encoding", "importance", "x-priority", "thread-topic", "in-reply-to", "references",
}
ATTACHMENT_NAME_RE = re.compile(
    r"\b[\w()\-.]{1,60}\.(?:html?|shtml|svg|exe|scr|js|vbs|docm|xlsm|iso|img|zip|rar|7z|lnk|hta|pdf|docx?|xlsx?)\b",
    re.IGNORECASE,
)


@dataclass
class Link:
    url: str            # as written in the email
    text: str = ""      # anchor text, when the link came from HTML
    host: str = ""      # lower-cased hostname
    domain: str = ""    # registrable domain (e.g. "paypal.com"); the IP itself for IP-literal hosts
    is_ip: bool = False
    via: str = ""       # host of the redirect or link-scanner this destination was hidden behind
    via_scanner: bool = False   # the wrapper was a mail-security gateway, which is harmless
    origin: str = "body"        # body | qr | attachment


@dataclass
class ParsedEmail:
    has_headers: bool = False
    subject: str = ""
    from_name: str = ""
    from_addr: str = ""
    from_domain: str = ""        # registrable domain of the From address
    reply_to_addr: str = ""
    reply_to_domain: str = ""
    return_path_addr: str = ""
    return_path_domain: str = ""
    to_addrs: list[str] = field(default_factory=list)
    auth: dict[str, str] = field(default_factory=dict)   # {"spf": "pass", "dkim": "fail", ...}
    auth_domains: dict[str, list[str]] = field(default_factory=dict)   # the domains those results are about
    is_reply: bool = False               # carries In-Reply-To / References
    full_source: bool = False            # has transport headers, so a missing header means something
    list_unsubscribe: bool = False
    body_text: str = ""
    body_was_html: bool = False
    links: list[Link] = field(default_factory=list)
    attachments: list[str] = field(default_factory=list)
    attachments_inferred: bool = False   # names were only mentioned in the text, not real MIME parts
    attachment_flags: list[tuple[str, str]] = field(default_factory=list)   # (finding, attachment name)
    hidden_splits: int = 0               # invisible fragments placed inside visible words
    parts_differ: bool = False           # the plain and HTML versions carry different messages
    image_only: bool = False             # nothing to read, only pictures (and usually a link)
    mixed_script: list[str] = field(default_factory=list)   # words mixing Latin with look-alike letters


def registrable_domain(host: str) -> str:
    """'mail.accounts.google.com' -> 'google.com'. Returns the input for IPs / unknown suffixes."""
    host = (host or "").strip().strip(".").lower()
    if not host:
        return ""
    return _extract(host).top_domain_under_public_suffix or host


def is_ip_host(host: str) -> bool:
    host = host.strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        # Decimal / hex encoded IPv4 ("http://3232235777/", "0xC0A80101") is an old obfuscation trick.
        return bool(re.fullmatch(r"\d{8,10}|0x[0-9a-f]{8}", host, re.IGNORECASE))


def make_link(url: str, text: str = "") -> Link | None:
    url = html.unescape(url).strip().rstrip(".,;:!?)>\"'")
    if not url or url.lower().startswith(("mailto:", "tel:", "#", "javascript:", "cid:", "data:")):
        return None
    normalised = re.sub(r"^hxxp", "http", url, flags=re.IGNORECASE)
    if "://" not in normalised:
        normalised = "http://" + normalised
    try:
        host = (urlsplit(normalised).hostname or "").lower()
    except ValueError:
        return None
    ip = bool(host) and is_ip_host(host)
    if not host or ("." not in host and not ip):
        return None
    return Link(url=url, text=" ".join(text.split())[:200], host=host,
                domain=host if ip else registrable_domain(host), is_ip=ip)


def clean_whitespace(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\xa0", " ").replace("​", "")
    text = re.sub(r"[ \t\f\v]+", " ", text)
    text = re.sub(r" ?\n ?", "\n", text)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


_LOOKALIKES = str.maketrans({
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ԛ": "q", "ԝ": "w", "ӏ": "l",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "У": "Y", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
    # Greek
    "ο": "o", "α": "a", "ν": "v", "ρ": "p", "ι": "i", "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O",
    "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
})
_INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u2060-\u2064\ufeff\u180e]")


def fold_lookalikes(text: str) -> tuple[str, list[str]]:
    """Undo letter-swapping ("РayРal" with Cyrillic Р). Only words that mix scripts are changed, so
    real Russian or Greek text is untouched. Returns (text, the words that were disguised)."""
    text = _INVISIBLE.sub("", text)
    if text.isascii():
        return text, []
    found: list[str] = []

    def fix(m: re.Match) -> str:
        word = m.group(0)
        folded = word.translate(_LOOKALIKES)
        if folded != word and re.search("[A-Za-z]", word) and folded.isascii():
            found.append(word)
            return folded
        return word

    text = re.sub(r"[^\W\d_]{3,}", fix, text)
    # Styled "mathematical" letters are another way to dodge filters.
    return "".join(unicodedata.normalize("NFKC", c) if 0x1D400 <= ord(c) <= 0x1D7FF else c for c in text), found


MAX_MARKUP = 1_500_000
MAX_DEPTH = 300
MAX_LINKS = 300
_VOID = {"br", "img", "hr", "meta", "link", "input", "area", "base", "col", "embed", "source", "track", "wbr"}


def _too_deep(markup: str) -> bool:
    """Thousands of nested tags take a tree parser minutes. Real mail never comes close to this depth."""
    depth = 0
    for m in re.finditer(r"<(/?)([a-zA-Z][a-zA-Z0-9]*)", markup):
        if m.group(2).lower() in _VOID:
            continue
        depth += -1 if m.group(1) else 1
        if depth > MAX_DEPTH:
            return True
    return False


def _flat_text(markup: str) -> tuple[str, list[tuple[str, str]]]:
    """Linear-time reading of abnormal HTML: the text without tags, and every link target."""
    anchors = [(html.unescape(m.group(1)), "") for m in re.finditer(r"(?:href|action)\s*=\s*[\"']?([^\s\"'<>]{4,2000})", markup, re.IGNORECASE)]
    return clean_whitespace(html.unescape(re.sub(r"<[^<>]{0,5000}>", " ", markup))), anchors[:MAX_LINKS]


_HIDDEN_STYLE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:\.0+)?(?:px|pt|em|%)?\s*(?:;|$|!)|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)", re.IGNORECASE)


def strip_hidden(markup: str) -> tuple[str, int]:
    """Drop elements the reader cannot see. Returns (markup, how many of them sat inside a word).

    Hidden preview text at the top of a newsletter is normal; hidden fragments that split words
    ("pass<span hidden>zz</span>word") exist only to fool filters."""
    if not _HIDDEN_STYLE.search(markup) or _too_deep(markup):
        return markup, 0
    soup = BeautifulSoup(markup, "html.parser")
    splits = 0
    for tag in soup.find_all(style=_HIDDEN_STYLE):
        if tag.decomposed:
            continue
        before, after = tag.previous_sibling, tag.next_sibling
        if isinstance(before, NavigableString) and isinstance(after, NavigableString) and str(before)[-1:].isalpha() and str(after)[:1].isalpha():
            splits += 1
        tag.decompose()
    soup.smooth()
    return str(soup), splits


def html_to_text(markup: str) -> tuple[str, list[tuple[str, str]]]:
    """Return (visible text, [(href, anchor text), ...]) for an HTML fragment."""
    markup = markup[:MAX_MARKUP]
    if _too_deep(markup):
        return _flat_text(markup)
    soup = BeautifulSoup(markup, "html.parser")
    for tag in soup.find_all(["b", "i", "u", "em", "strong", "span", "font"]):
        tag.unwrap()        # inline styling must not put a space in the middle of a word
    soup.smooth()
    for tag in soup(["script", "style", "head", "title", "meta"]):
        tag.decompose()
    anchors = [(a.get("href", ""), a.get_text(" ", strip=True)) for a in soup.find_all("a", href=True)]
    anchors += [(f.get("action", ""), "form") for f in soup.find_all("form", action=True)]
    for br in soup.find_all("br"):
        br.replace_with("\n")
    for block in soup.find_all(["p", "div", "tr", "li", "h1", "h2", "h3", "table"]):
        block.append("\n")
    return clean_whitespace(soup.get_text(" ")), anchors


def looks_like_html(text: str) -> bool:
    return bool(re.search(r"<\s*(?:html|body|div|table|a\s+href|p\b|br\s*/?|span|td|img)\b", text, re.IGNORECASE))


def _looks_like_headers(raw: str) -> bool:
    for line in raw.lstrip().splitlines()[:5]:
        name, sep, _ = line.partition(":")
        if sep and name.strip().lower() in KNOWN_HEADERS:
            return True
        if line.strip() and not line.startswith((" ", "\t")):
            return False
    return False


def _addr(value) -> tuple[str, str, str]:
    """Header value -> (display name, address, registrable domain)."""
    name, addr = parseaddr(str(value or ""))
    addr = addr.strip().lower()
    domain = registrable_domain(addr.rsplit("@", 1)[1]) if "@" in addr else ""
    return name.strip().strip('"'), addr, domain


class _Headers:
    """Header access that cannot raise. The modern email policy parses address headers strictly and
    throws on malformed ones ("To: someone@"), which phishing mail contains all the time; on any
    error we fall back to the raw, unparsed header text."""

    def __init__(self, raw: str, msg):
        self.msg = msg
        self.lenient = message_from_string(raw, policy=policy.compat32)

    def all(self, name: str) -> list[str]:
        try:
            return [str(v) for v in self.msg.get_all(name, [])]
        except Exception:
            return [str(v) for v in self.lenient.get_all(name, [])]

    def first(self, name: str) -> str:
        values = self.all(name)
        return values[0] if values else ""

    def has(self, name: str) -> bool:
        return self.lenient.get(name) is not None


def _parse_auth(headers: _Headers) -> tuple[dict[str, str], dict[str, list[str]]]:
    """SPF / DKIM / DMARC results and the domains they are about.

    Only the top-most Authentication-Results counts (plus others stamped by the same server): the
    receiving server adds its header above everything it was given, so any further down may have been
    written by the sender."""
    results: dict[str, str] = {}
    domains: dict[str, list[str]] = {}
    values = headers.all("Authentication-Results")
    if values:
        server = values[0].split(";", 1)[0].strip().lower()
        values = values[:1] + [v for v in values[1:] if v.split(";", 1)[0].strip().lower() == server]
    else:
        values = headers.all("ARC-Authentication-Results")[:1]
    for value in values:
        for mech, prop in (("spf", r"smtp\.mailfrom"), ("dkim", r"header\.[di]"), ("dmarc", r"header\.from")):
            for m in re.finditer(rf"\b{mech}\s*=\s*([a-z]+)([^;]*)", value, re.IGNORECASE):
                result = m.group(1).lower()
                if mech not in results or (mech == "dkim" and result == "pass"):   # one good signature is enough
                    results[mech] = result
                about = re.search(prop + r"\s*=\s*\"?(?:[^\s;@\"]*@)?([a-z0-9.-]+)", m.group(2), re.IGNORECASE)
                if about and result == "pass":
                    domains.setdefault(mech, []).append(registrable_domain(about.group(1)))
    if "spf" not in results:
        for value in headers.all("Received-SPF")[:1]:
            m = re.match(r"\s*([a-z]+)", value, re.IGNORECASE)
            if m:
                results["spf"] = m.group(1).lower()
    return results, domains


def _text_of_part(part) -> str:
    """Decoded text of a MIME part. The source is already a str, so a part without a transfer encoding
    must be used as it is: the stdlib would push it through ASCII and garble every non-English letter."""
    encoding = str(part.get("Content-Transfer-Encoding", "") or "").strip().lower()
    if encoding not in ("base64", "quoted-printable"):
        payload = part.get_payload()
        return payload if isinstance(payload, str) else ""
    data = part.get_payload(decode=True) or b""
    for charset in (part.get_content_charset() or "utf-8", "utf-8"):
        try:
            return data.decode(charset)
        except (LookupError, UnicodeDecodeError):
            continue
    return data.decode("latin-1")


def _words(text: str) -> set[str]:
    return set(re.findall(r"[^\W\d_]{4,}", URL_RE.sub(" ", text).lower()))


def parse_email(raw: str) -> ParsedEmail:
    raw = (raw or "").replace("\x00", "").lstrip("﻿")
    parsed = ParsedEmail()
    bodies_plain: list[str] = []
    bodies_html: list[str] = []

    inside = attachments.Findings()

    msg = None
    if _looks_like_headers(raw):
        try:
            msg = message_from_string(raw.lstrip(), policy=policy.default)
        except Exception:  # malformed input: fall back to treating everything as body
            msg = None
    if msg is not None:
        parsed.has_headers = True
        headers = _Headers(raw.lstrip(), msg)
        parsed.subject = clean_whitespace(headers.first("Subject"))
        parsed.from_name, parsed.from_addr, parsed.from_domain = _addr(headers.first("From"))
        _, parsed.reply_to_addr, parsed.reply_to_domain = _addr(headers.first("Reply-To"))
        _, parsed.return_path_addr, parsed.return_path_domain = _addr(headers.first("Return-Path"))
        parsed.to_addrs = [a.lower() for _, a in getaddresses(headers.all("To")) if "@" in a]
        parsed.auth, parsed.auth_domains = _parse_auth(headers)
        parsed.is_reply = headers.has("In-Reply-To") or headers.has("References")
        parsed.full_source = headers.has("Received") and headers.has("Message-ID")
        parsed.list_unsubscribe = headers.has("List-Unsubscribe")
        for part in msg.walk():
            if part.is_multipart():
                continue
            filename, ctype = part.get_filename(), part.get_content_type()
            if filename or ctype.startswith("image/"):
                if filename and part.get_content_disposition() != "inline":
                    parsed.attachments.append(str(filename))
                try:
                    payload = part.get_payload(decode=True) or b""
                except Exception:
                    payload = b""
                attachments.inspect(str(filename or "inline image"), ctype, payload, inside)
                continue
            if ctype not in ("text/plain", "text/html"):
                continue
            content = _text_of_part(part)
            (bodies_html if ctype == "text/html" or looks_like_html(content) else bodies_plain).append(content)
    else:
        (bodies_html if looks_like_html(raw) else bodies_plain).append(raw)

    anchors: list[tuple[str, str]] = []
    html_text = ""
    if bodies_html:
        parsed.body_was_html = True
        texts = []
        for markup in bodies_html:
            markup, splits = strip_hidden(markup[:MAX_MARKUP])
            parsed.hidden_splits += splits
            text, found = html_to_text(markup)
            texts.append(text)
            anchors.extend(found)
        html_text = "\n\n".join(t for t in texts if t)
    plain_text = clean_whitespace(html.unescape("\n\n".join(bodies_plain)))
    # Mail programs show the HTML part. Normally both say the same thing and the plain one is cleaner,
    # but a harmless plain part can be used to hide what the reader actually sees.
    if plain_text and html_text:
        shown_words, plain_words = _words(html_text), _words(plain_text)
        parsed.parts_differ = len(shown_words) >= 6 and len(plain_words) >= 6 and len(shown_words & plain_words) < 0.25 * len(shown_words)
    use_plain = plain_text and not parsed.parts_differ and len(plain_text) >= 0.5 * len(html_text)
    parsed.body_text = plain_text if use_plain else html_text or plain_text
    if len(parsed.body_text) > MAX_BODY:
        parsed.body_text = parsed.body_text[:MAX_BODY // 2] + "\n\n[…]\n\n" + parsed.body_text[-MAX_BODY // 2:]
    parsed.body_text, disguised = fold_lookalikes(parsed.body_text)
    parsed.subject, in_subject = fold_lookalikes(parsed.subject)
    parsed.from_name, in_name = fold_lookalikes(parsed.from_name)
    parsed.mixed_script = list(dict.fromkeys(in_name + in_subject + disguised))[:10]
    has_picture = any(re.search(r"<img\b", m, re.IGNORECASE) for m in bodies_html)
    parsed.image_only = has_picture and len(re.sub(r"\W", "", URL_RE.sub("", parsed.body_text))) < 25

    if not parsed.subject and not parsed.has_headers:
        # Pasted text often starts with "Subject: ..." even without real headers.
        m = re.match(r"\s*subject\s*:\s*(.+)", parsed.body_text, re.IGNORECASE)
        if m:
            parsed.subject = m.group(1).strip()

    seen: set[str] = set()

    def add(url: str, text: str = "", origin: str = "body") -> None:
        link = make_link(url, text)
        target = unwrap(link.url) if link else None
        inner = make_link(target[0], text) if target else None
        if link and inner:
            inner.via, inner.via_scanner = link.host, target[1]
            link = inner
        if link:
            link.origin = origin
        if link and link.url.lower() not in seen and len(parsed.links) < MAX_LINKS:
            seen.add(link.url.lower())
            parsed.links.append(link)

    for href, text in anchors:
        add(href, text)
    # A URL shown as anchor text is what the reader *sees*, not where the link goes: it is kept
    # on the Link as .text (for mismatch detection) and must not be listed as a link of its own.
    shown = {t.strip().rstrip("/").lower() for _, t in anchors if t}
    searchable = "\n".join([plain_text, html_text])
    for m in URL_RE.finditer(searchable):
        if m.group(0).rstrip(".,;:!?)>\"'/").lower() not in shown:
            add(m.group(0))
    for m in BARE_URL_RE.finditer(URL_RE.sub(" ", searchable)):
        add(m.group(1))

    for url in inside.qr_urls:
        add(url, "", "qr")
    for url, text in inside.links[:60]:
        add(url, text, "attachment")
    parsed.attachment_flags = list(dict.fromkeys(inside.flags))
    if len(parsed.body_text) < 200 and inside.text:   # "see attached": the message is in the PDF
        parsed.body_text = f"{parsed.body_text}\n\n{clean_whitespace(inside.text)}".strip()

    if not parsed.attachments:
        # "open the attached file Invoice.html": the user pasted text, so the attachment itself is gone.
        for m in re.finditer(r"attach(?:ed|ment)[^\n]{0,80}", parsed.body_text, re.IGNORECASE):
            parsed.attachments += [n.group(0).strip() for n in ATTACHMENT_NAME_RE.finditer(m.group(0) + ".")]
        parsed.attachments = parsed.attachments[:5]
        parsed.attachments_inferred = bool(parsed.attachments)
    return parsed


def model_text(subject: str, body: str, max_chars: int = 6000) -> str:
    """The exact text the language model sees, at training time and at inference time.

    URLs and addresses are masked: the model should judge *what the message says*; where the
    links really go is judged separately by the URL and sender checks.
    """
    body = clean_whitespace(body or "")
    body = EMAIL_RE.sub("[EMAIL]", URL_RE.sub("[URL]", body))
    body = re.sub(r"(?:\[URL\]\s*){2,}", "[URL] ", body)
    subject = clean_whitespace(subject or "").replace("\n", " ")
    subject = EMAIL_RE.sub("[EMAIL]", URL_RE.sub("[URL]", subject))
    text = f"Subject: {subject}\n\n{body}" if subject else body
    return text if len(text) <= max_chars else text[: max_chars // 2] + "\n\n" + text[-(max_chars // 2):]
