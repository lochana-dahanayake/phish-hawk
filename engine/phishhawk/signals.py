"""Explainable detectors. Each one looks at a ParsedEmail and may emit Signals.

A Signal carries a weight in log-odds ("evidence") units: positive pushes towards phishing,
negative towards legitimate. The engine adds them to the language model's opinion, so every
point of the final score can be traced back to a sentence the user can read.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from functools import lru_cache
from pathlib import Path

from .brands import BRANDS, FREE_HOSTING, FREEMAIL, RISKY_ATTACHMENT_EXT, SUSPICIOUS_TLDS, URL_SHORTENERS, brand_domains
from .parsing import EMAIL_RE, Link, ParsedEmail, registrable_domain

TOP_DOMAINS_FILE = Path(__file__).with_name("data") / "top_domains.txt"
HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "$": "s", "@": "a", "|": "l"})


@dataclass
class Signal:
    id: str
    weight: float
    category: str      # sender | links | content | authentication | reputation | model
    title: str
    detail: str = ""
    match: str = ""    # the exact words in the message that triggered it, for highlighting

    def to_dict(self):
        d = asdict(self)
        d.pop("match")
        d["weight"] = round(self.weight, 2)
        return d


@lru_cache(maxsize=1)
def top_domains() -> frozenset[str]:
    try:
        return frozenset(TOP_DOMAINS_FILE.read_text(encoding="utf-8").split())
    except OSError:
        return frozenset()


def is_established(domain: str) -> bool:
    """A popular, long-lived site that is not a free host, shortener or mailbox provider."""
    return bool(domain) and (domain in top_domains() or domain in brand_domains()) and not is_shared_platform(domain)


def is_shared_platform(host_or_domain: str) -> bool:
    return any(host_or_domain == h or host_or_domain.endswith("." + h) for h in FREE_HOSTING) \
        or host_or_domain in URL_SHORTENERS or host_or_domain in FREEMAIL


def tld(domain: str) -> str:
    return domain.rsplit(".", 1)[-1] if "." in domain else ""


def _edit_distance(a: str, b: str, limit: int = 2) -> int:
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


_BRAND_LABELS = {}   # "paypal" -> {"paypal.com", ...}
for _name, _domains in BRANDS.items():
    for _d in _domains:
        _BRAND_LABELS.setdefault(_d.split(".")[0], set()).update(_domains)
    _BRAND_LABELS.setdefault(_name.replace(" ", ""), set()).update(_domains)
# Short or dictionary-word labels would match innocent domains ("visa" in "visage", "wise" in "likewise").
_BRAND_LABELS = {k: v for k, v in _BRAND_LABELS.items() if len(k) >= 4 and k not in {"wise", "live", "zoom", "visa", "chase", "apple", "steam", "slack", "meta", "office", "windows", "dialog", "azure"}}
_BRAND_NAMES = {d.split(".")[0] for ds in BRANDS.values() for d in ds} | {n.replace(" ", "") for n in BRANDS}
_EXACT_ONLY = {"wise", "zoom", "visa", "chase", "apple", "steam", "slack", "dialog", "office", "ups", "dhl", "irs", "usps", "ebay"}


_DISPLAY = {"paypal": "PayPal", "linkedin": "LinkedIn", "docusign": "DocuSign", "github": "GitHub", "dhl": "DHL", "ups": "UPS",
            "usps": "USPS", "irs": "IRS", "hmrc": "HMRC", "hsbc": "HSBC", "mcafee": "McAfee", "metamask": "MetaMask",
            "icloud": "iCloud", "ebay": "eBay", "whatsapp": "WhatsApp", "tiktok": "TikTok", "onedrive": "OneDrive",
            "sharepoint": "SharePoint", "fedex": "FedEx", "aliexpress": "AliExpress", "youtube": "YouTube",
            "bankofamerica": "Bank of America", "wellsfargo": "Wells Fargo", "americanexpress": "American Express",
            "office365": "Office 365", "microsoftonline": "Microsoft", "steampowered": "Steam", "combank": "Commercial Bank"}


def brand_label(name: str) -> str:
    return _DISPLAY.get(name.lower(), name.title())


def lookalike_brand(host: str, domain: str) -> str | None:
    """Return the brand a hostname imitates ('paypa1-secure.com' -> 'paypal'), else None."""
    if not domain or domain in brand_domains() or domain in top_domains():
        return None
    name = domain.split(".", 1)[0]
    if name in _BRAND_NAMES and tld(domain) not in SUSPICIOUS_TLDS:
        return None
    full = host[: -len(domain)] + name if host.endswith(domain) else name   # subdomains + label, no TLD
    plain = full.translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")
    tokens = [t for t in re.split(r"[.\-_]", plain) if t]
    for label in _BRAND_LABELS:
        if label in tokens or (len(label) >= 6 and label in plain.replace("-", "").replace(".", "")):
            return label
    for token in set(tokens) | {name.translate(HOMOGLYPHS).replace("-", "")}:
        for label in _BRAND_LABELS:
            if len(label) >= 6 and token != label and _edit_distance(token, label, 1) <= 1:
                return label
    for label in _EXACT_ONLY:
        if label in tokens:
            return label
    return None


def brands_named(text: str) -> set[str]:
    low = text.lower()
    return {name for name in BRANDS if re.search(rf"(?<![a-z0-9]){re.escape(name)}(?![a-z0-9])", low)}


# ---------------------------------------------------------------------------- content patterns
P_CREDENTIAL = re.compile(
    r"(?:enter|confirm|verify|validate|provide|submit|update|re-?enter|sign in with|log ?in with|type)\b[^.\n]{0,60}"
    r"(?:password|passcode|pin\b|otp|one[- ]time|card (?:number|details)|cvv|security (?:code|question)|credentials|"
    r"recovery phrase|seed phrase|private key|social security|bank (?:card|account) details|login details|ssn\b)", re.I)
P_CREDENTIAL_2 = re.compile(r"(?:email|office 365|work|company|network|mailbox) (?:account )?(?:password|credentials)|secret recovery phrase|12[- ]word", re.I)
P_THREAT = re.compile(
    r"\byour (?:[\w'-]+ ){0,3}(?:account|access|mailbox|membership|service|subscription|wallet|profile|id|card|e-?mail)\b[^.\n]{0,45}"
    r"(?:suspend|terminat|deactivat|clos(?:ed|ure)|lock(?:ed)?\b|disabl|restrict|limited\b|delet|cancel|block(?:ed)?\b)|"
    r"(?:permanent(?:ly)?|immediate) (?:suspension|closure|deletion|termination)|will be (?:returned to (?:the )?sender|locked out)|"
    r"will not receive (?:this month'?s )?(?:salary|payment)|lose access to your|legal action will|arrest warrant", re.I)
P_DEADLINE = re.compile(
    r"within (?:the next )?\d{1,2} ?(?:hours?|hrs?|days?|minutes?)|immediately|urgent(?:ly)?|as soon as possible|right away|"
    r"final (?:notice|warning|reminder)|expires? (?:today|in \d+ (?:hours?|minutes?))|before (?:the )?end of (?:the )?day|act now|"
    r"last (?:warning|chance)|time[- ]sensitive|without delay", re.I)
P_GIFT_CARD = re.compile(r"gift ?cards?|(?:prepaid|store|shopping) (?:vouchers?|cards?)|itunes cards?|google play cards?|steam (?:wallet )?cards?|scratch (?:the|off)", re.I)
P_BANK_CHANGE = re.compile(
    r"(?:new|updated|change[ds]?|different) (?:bank(?:ing)?|remittance|payment|account) (?:account|details|instructions|information)|"
    r"change(?:d)? (?:of )?bank|routing(?: number)?:|all future payments|beneficiary (?:details|account)|unable to receive payments|"
    r"instead of the (?:one|account) on file|no longer accept (?:transfers|payments)", re.I)
# The sender asking for *their own* pay to go elsewhere. "We updated your direct deposit" is the harmless twin.
P_PAYROLL = re.compile(
    r"\b(?:my|me|i(?:'d|'ve| have| want| need| would)?)\b[^.\n?]{0,70}(?:direct deposit|payroll|salary|wages|pay ?(?:check|cheque|slip)?\b)[^.\n?]{0,70}"
    r"(?:chang|updat|switch|mov|new (?:bank|account)|another|different)|"
    r"\b(?:chang|updat|switch|mov)\w*[^.\n?]{0,25}\bmy (?:direct deposit|bank|payroll|salary|account (?:details|information))[^.\n?]{0,60}", re.I)
P_WIRE = re.compile(
    r"(?:send|process|make|set ?up|arrange|release|initiate|complete)\b[^.\n]{0,40}\b(?:wire|transfer|payment|deposit)\b[^.\n]{0,60}\b(?:today|now|morning|afternoon|asap|"
    r"immediately|urgent(?:ly)?|cut-?off|same[- ]day)|\b(?:urgent|same[- ]day|international) (?:wire|transfer|payment)\b|wire transfer", re.I)
P_LOGIN_TO_VIEW = re.compile(
    r"(?:sign|log) ?in (?:with|using) your (?:\w+ )?(?:e-?mail|mailbox|office|microsoft|google)|(?:enable|allow) (?:content|editing|macros)|"
    r"(?:ask|prompt)\w*[^.\n]{0,30}(?:mailbox|e-?mail) (?:login|password)", re.I)
P_CRYPTO = re.compile(r"\bbitcoin\b|\bbtc\b|\bbc1[a-z0-9]{20,}|\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b|\busdt\b|crypto ?(?:currency|wallet)|ethereum", re.I)
P_SECRECY = re.compile(
    r"keep (?:this|it) (?:between us|confidential|quiet|private)|strictly confidential|do not (?:discuss|mention) (?:this|it)|"
    r"do not contact the police|can(?:'|no)?t (?:take (?:any )?calls|talk (?:right now|on the phone)|call (?:right )?now)|"
    r"in (?:a|back to back) meetings?[^.\n]{0,30}(?:can'?t|cannot|unable)|reply (?:here|by email) only|discreet(?:ly)?\b|"
    r"(?:only (?:reachable|available)|reach me only) (?:by|via|on) (?:e-?mail|text)|e-?mail only\b|(?:tell|inform) (?:nobody|no one)|don'?t (?:tell|discuss)", re.I)
P_CALLBACK = re.compile(r"(?:call|contact|dial|phone)\b[^.\n]{0,60}(?:\+?\d[\d\s().-]{8,}\d)", re.I)
P_CHARGE = re.compile(r"(?:has been|was|will be) (?:charged|debited|renewed|deducted)|auto[- ]?renew|did(?: not|n'?t) (?:authori[sz]e|make|place) this|"
                      r"cancel(?:lation)?[^.\n]{0,30}refund|request a refund|dispute this (?:charge|transaction)", re.I)
P_PRIZE = re.compile(r"you(?: have|'ve) (?:won|been selected (?:to receive|as (?:a|the) winner)|been chosen)|lucky winner|"
                     r"claim your (?:prize|reward|winnings|refund|funds|inheritance)|(?:stand|act) as (?:the )?next of kin|"
                     r"deceased (?:client|customer)|your email (?:address )?(?:was|has been) selected|winning notification|"
                     r"eligible (?:to receive|for) a (?:tax )?refund|release of (?:the|your) funds?", re.I)
P_PERSONAL_INFO = re.compile(r"reply with your (?:full )?name|(?:send|provide|reply with)[^.\n]{0,40}(?:bank (?:name|account|details)|"
                             r"mobile number|phone number|date of birth|address)[^.\n]{0,40}", re.I)
P_GENERIC_GREETING = re.compile(r"^\s*(?:dear|hello|attention)[ ,]*(?:valued |email |account )?(?:customer|user|member|client|account holder|"
                                r"sir/?madam|sir or madam|friend|beneficiary|taxpayer|recipient|winner|beloved|colleague|employee|staff)\b", re.I | re.M)
P_QR = re.compile(r"scan (?:the|this) (?:qr|code)|qr code", re.I)
P_JOB_SCAM = re.compile(r"no (?:interview|experience) (?:is )?(?:needed|required)|(?:earn|make) \$?[\d,]+ (?:weekly|a day|per week|daily)|"
                        r"deposit (?:it|the check)|send the (?:remaining|rest)|registration fee|processing fee|work(?:ing)? from home", re.I)
P_REASSURE = re.compile(r"if (?:this|it) was you,? (?:you )?(?:don'?t|do not|can) |you can (?:safely )?ignore this (?:email|message)|"
                        r"no action is (?:required|needed)|you don'?t need to do anything|will never ask (?:you )?for your|"
                        r"if you didn'?t (?:request|make) (?:this|a)", re.I)
P_LOGIN_PATH = re.compile(r"log-?in|sign-?in|verif|secure|account|update|auth|confirm|unlock|restore|billing|webscr|password|wallet|owa|\.php", re.I)
P_EXEC_ROLE = re.compile(r"\b(?:ceo|cfo|coo|director|president|chairman|founder|manager|head of|vp|billing|support|security|"
                         r"helpdesk|help desk|hr|human resources|payroll|admin|department|dept|service|team|bank|recruit|hiring)\b", re.I)


def sender_signals(e: ParsedEmail) -> list[Signal]:
    out: list[Signal] = []
    if not e.from_addr:
        return out
    dom = e.from_domain
    host = e.from_addr.rsplit("@", 1)[-1]
    named = brands_named(f"{e.from_name} {e.subject}")
    display_brands = brands_named(e.from_name)

    look = lookalike_brand(host, dom)
    if look:
        out.append(Signal("sender_lookalike", 3.0, "sender", f"Sender domain imitates {brand_label(look)}",
                          f"“{dom}” is not owned by {brand_label(look)} but is written to look like it."))
    elif display_brands and dom not in FREEMAIL:
        legit = {d for b in display_brands for d in BRANDS[b]}
        if dom not in legit and not is_established(dom):
            brand = brand_label(sorted(display_brands)[0])
            out.append(Signal("sender_brand_mismatch", 2.5, "sender", f"Claims to be {brand} but is sent from another domain",
                              f"The display name says “{e.from_name}”, yet the address is at “{dom}”."))
    if dom in FREEMAIL:
        if display_brands or (named and not e.from_name):
            brand = brand_label(sorted(display_brands or named)[0])
            out.append(Signal("freemail_brand", 3.0, "sender", f"“{brand}” writing from a free mailbox",
                              f"{brand} does not send mail from {dom}."))
        elif P_EXEC_ROLE.search(e.from_name) or P_EXEC_ROLE.search(e.from_addr.split("@")[0].replace(".", " ").replace("_", " ")):
            out.append(Signal("freemail_role", 1.6, "sender", "Business role using a free mailbox",
                              f"“{e.from_name or e.from_addr}” presents as an organisation or official role but uses {dom}."))
    to_domains = {registrable_domain(a.rsplit("@", 1)[-1]) for a in e.to_addrs if "@" in a} - FREEMAIL - {dom}
    for to_dom in to_domains:
        label = to_dom.split(".", 1)[0]
        if len(label) >= 4 and (to_dom in e.from_name.lower() or re.search(rf"(?<![a-z0-9]){re.escape(label)}(?![a-z0-9])", e.from_name.lower())):
            out.append(Signal("impersonates_recipient_org", 2.2, "sender", "Poses as your own organisation from an outside address",
                              f"The display name “{e.from_name}” names {to_dom}, but the message comes from {dom}."))
            break
    if dom and dom not in FREEMAIL:
        for to_dom in to_domains:
            mine, theirs = to_dom.split(".", 1)[0], dom.split(".", 1)[0]
            folded = theirs.translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")
            if len(mine) >= 6 and mine != theirs and (folded == mine.translate(HOMOGLYPHS) or _edit_distance(mine, theirs, 1) == 1):
                out.append(Signal("lookalike_of_recipient", 3.2, "sender", "Sender domain imitates your own organisation",
                                  f"“{dom}” is one character away from “{to_dom}”."))
                break
    embedded = EMAIL_RE.search(e.from_name)
    if embedded and embedded.group(0).lower() != e.from_addr:
        out.append(Signal("display_name_address", 2.0, "sender", "Display name shows a different email address",
                          f"Shown as “{embedded.group(0)}” but really sent from “{e.from_addr}”."))
    if host.startswith("xn--") or ".xn--" in host:
        out.append(Signal("sender_punycode", 2.0, "sender", "Sender domain uses look-alike international characters", host))
    if tld(dom) in SUSPICIOUS_TLDS and not is_established(dom):
        out.append(Signal("sender_tld", 0.9, "sender", f"Sender uses a high-abuse domain ending (.{tld(dom)})", dom))
    if e.reply_to_domain and e.reply_to_domain != dom:
        if e.reply_to_domain in FREEMAIL and dom not in FREEMAIL:
            out.append(Signal("reply_to_freemail", 2.0, "sender", "Replies are diverted to a free mailbox",
                              f"From “{dom}” but replies go to “{e.reply_to_addr}”."))
        elif not is_established(dom):
            out.append(Signal("reply_to_mismatch", 0.8, "sender", "Reply-To points to a different domain",
                              f"From “{dom}” but replies go to “{e.reply_to_domain}”."))
    return out


def auth_signals(e: ParsedEmail) -> list[Signal]:
    out: list[Signal] = []
    a = e.auth
    if not a:
        return out
    if a.get("dmarc") == "fail":
        out.append(Signal("dmarc_fail", 2.2, "authentication", "DMARC failed", "The sender's domain says this message is not authorised."))
    if a.get("spf") in ("fail", "softfail"):
        out.append(Signal("spf_fail", 1.2 if a["spf"] == "fail" else 0.7, "authentication", f"SPF {a['spf']}",
                          "The sending server is not permitted to send for this domain."))
    if a.get("dkim") == "fail":
        out.append(Signal("dkim_fail", 0.9, "authentication", "DKIM signature failed", "The message was altered or not signed by the claimed domain."))
    # SPF and DKIM only prove that *some* domain sent the message. They say nothing about the From
    # address unless that domain is the same one, which is what DMARC checks.
    dom, about = e.from_domain, e.auth_domains
    aligned = [m for m in ("dmarc", "dkim", "spf") if a.get(m) == "pass" and dom in about.get(m, [])]
    elsewhere = sorted({d for m in ("dkim", "spf", "dmarc") if a.get(m) == "pass" for d in about.get(m, []) if d != dom})
    verified = bool(aligned) or (a.get("dmarc") == "pass" and not about.get("dmarc"))
    if verified and a.get("dmarc") != "fail":
        if is_established(dom):
            out.append(Signal("auth_established", -2.5, "authentication", f"Verified sender: {dom}",
                              "Authenticated for this exact domain, which is a well-known, established sender."))
        elif dom in FREEMAIL:
            out.append(Signal("auth_pass", -0.3, "authentication", "Passed sender authentication",
                              "Really sent from this mailbox provider (anyone can register there)."))
        elif not lookalike_brand(e.from_addr.rsplit("@", 1)[-1], dom):
            out.append(Signal("auth_pass", -1.0, "authentication", "Passed sender authentication (SPF/DKIM/DMARC)",
                              f"The message really comes from {dom}."))
    elif elsewhere and dom in brand_domains() and not any(_same_owner(dom, d) for d in elsewhere):
        out.append(Signal("auth_unaligned", 2.6, "authentication", f"Authenticated for {elsewhere[0]}, not for {dom}",
                          f"The checks passed for “{elsewhere[0]}”. Nothing proves that {dom} sent this, so the From address may be forged."))
    return out


def link_signals(e: ParsedEmail, url_scores: dict[str, float] | None = None) -> list[Signal]:
    out: list[Signal] = []
    if not e.links:
        return out
    url_scores = url_scores or {}
    seen: set[str] = set()

    def once(sig: Signal):
        if sig.id not in seen:
            seen.add(sig.id)
            out.append(sig)

    worst_url, worst_p = "", 0.0
    for link in e.links:
        d, host = link.domain, link.host
        established = is_established(d)
        if link.via and not link.via_scanner and not established and link.via != host:
            once(Signal("link_redirect", 1.6, "links", "Link hides behind a trusted site's redirect",
                        f"It starts at “{link.via}” but ends at “{host}”."))
        if link.origin == "qr":
            once(Signal("qr_link", 0.6 if established else 1.8, "links", "QR code contains a link", f"The code opens “{host}”. QR codes move you to a phone, away from link checks."))
        if link.is_ip:
            once(Signal("link_ip", 2.8, "links", "Link goes to a raw IP address", link.url))
            continue
        look = lookalike_brand(host, d)
        if look:
            once(Signal("link_lookalike", 3.0, "links", f"Link domain imitates {brand_label(look)}",
                        f"“{host}” is not a {brand_label(look)} domain."))
        if host.startswith("xn--") or ".xn--" in host:
            once(Signal("link_punycode", 2.2, "links", "Link uses look-alike international characters", host))
        if d in URL_SHORTENERS:
            once(Signal("link_shortener", 1.2, "links", "Shortened link hides the real destination", link.url))
        elif any(host == h or host.endswith("." + h) for h in FREE_HOSTING):
            once(Signal("link_free_hosting", 1.0, "links", "Link points to free hosting anyone can publish on", host))
        if tld(d) in SUSPICIOUS_TLDS and not established:
            once(Signal("link_tld", 0.9, "links", f"Link uses a high-abuse domain ending (.{tld(d)})", host))
        if "@" in link.url.split("//", 1)[-1].split("/", 1)[0]:
            once(Signal("link_userinfo", 2.0, "links", "Link hides its real host behind an “@”", link.url))
        shown = _shown_domain(link)
        if shown and shown != d and not (established and is_established(shown) and _same_owner(shown, d)):
            once(Signal("link_text_mismatch", 3.0, "links", "Link text shows one site but goes to another",
                        f"Displayed as “{shown}” but opens “{d}”."))
        if not established and d not in URL_SHORTENERS:
            if EMAIL_RE.search(link.url):
                once(Signal("link_prefilled_email", 1.0, "links", "Link carries the recipient's email address", link.url))
            if P_LOGIN_PATH.search(link.url.split("//", 1)[-1].partition("/")[2]) or host.count("-") >= 2 or host.count(".") >= 4:
                once(Signal("link_login_unknown", 0.8, "links", "Sign-in style link on an unfamiliar domain", link.url))
            p = url_scores.get(link.url, 0.0)
            if p > worst_p:
                worst_url, worst_p = link.url, p
    if worst_p >= 0.9:
        out.append(Signal("url_model", 0.4 + 0.8 * (worst_p - 0.9) / 0.1, "links", "URL pattern resembles known phishing URLs",
                          f"{worst_url} (URL model: {worst_p:.0%})"))

    domains = {l.domain for l in e.links}
    if e.from_domain and all(is_established(d) for d in domains) and not seen:
        own = {l.domain for l in e.links if l.domain == e.from_domain}
        if own or is_established(e.from_domain):
            out.append(Signal("links_established", -0.8, "links", "All links go to well-known, established sites",
                              ", ".join(sorted(domains))[:160]))
    return out


def _shown_domain(link: Link) -> str:
    """Registrable domain the anchor text *displays*, if the text looks like a URL or domain."""
    text = link.text.strip().lower()
    m = re.match(r"^(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/?#:]\S*)?$", text)
    return registrable_domain(m.group(1)) if m else ""


def _same_owner(a: str, b: str) -> bool:
    return any(a in ds and b in ds for ds in BRANDS.values())


_EXECUTABLE_EXT = {"exe", "scr", "js", "jse", "vbs", "vbe", "wsf", "hta", "bat", "cmd", "ps1", "lnk", "iso", "img", "msi", "docm", "xlsm"}
P_EXPIRY = re.compile(r"password[^.\n]{0,30}(?:has expired|is expiring|expires?\b|will expire|expired)|(?:mailbox|storage|quota)[^.\n]{0,40}"
                      r"(?:full|exceeded|limit)|(?:pending|undelivered|quarantined|held) (?:incoming )?(?:messages?|e-?mails?)|"
                      r"(?:re-?validate|re-?confirm|re-?activate|verify) your (?:mailbox|e-?mail|account)", re.I)
P_VOICEMAIL = re.compile(r"(?:new |missed )?(?:voice ?mail|voice message|voice ?note|audio message|fax (?:message|document))", re.I)


class Quote(str):
    """A tidied-up quotation that remembers the exact text it came from."""
    raw: str

    def __new__(cls, raw: str):
        self = super().__new__(cls, " ".join(raw.split())[:110])
        self.raw = raw
        return self


FILE_FLAGS = {   # finding in phishhawk/attachments.py -> weight, title, explanation
    "html_password_form": (3.4, "Attached web page asks for a password", "A login page sent as a file avoids link checks. No real service does this."),
    "html_script_redirect": (2.2, "Attached web page runs a hidden script or redirect", "It would send you somewhere else as soon as it is opened."),
    "double_extension": (3.4, "Attachment disguises a program as a document", "The real type is the last ending, not the first."),
    "disguised_executable": (3.6, "Attachment is really a program", "The file contents are a Windows program despite its name."),
    "office_macro": (2.2, "Office file contains macros", "Macros can run programs when the file is opened."),
    "encrypted_file": (1.2, "Password-protected attachment", "Encryption stops virus scanners from looking inside."),
    "archive_payload": (2.6, "Archive contains a program or web page", "Archives are used to get dangerous file types past mail filters."),
}


def content_signals(e: ParsedEmail) -> list[Signal]:
    out: list[Signal] = []
    text = f"{e.subject}\n{e.body_text}"
    has_link = bool(e.links)

    def hit(pattern):
        m = pattern.search(text)
        return Quote(m.group(0)) if m else None

    cred = hit(P_CREDENTIAL) or hit(P_CREDENTIAL_2)
    reassure = hit(P_REASSURE)
    if cred and not (reassure and "never ask" in reassure.lower()):
        out.append(Signal("asks_credentials", 1.4, "content", "Asks you to enter a password, code or card details", f"“…{cred}…”", match=cred.raw))
    threat = hit(P_THREAT)
    if threat:
        out.append(Signal("threat", 1.2, "content", "Threatens to suspend, lock or delete something", f"“…{threat}…”", match=threat.raw))
    expiry = hit(P_EXPIRY)
    if expiry and not threat and (has_link or e.attachments):
        out.append(Signal("account_expiry", 1.2, "content", "Says a password, mailbox or account needs re-validating", f"“…{expiry}…”", match=expiry.raw))
    voicemail = hit(P_VOICEMAIL)
    if voicemail and (has_link or e.attachments) and not is_established(e.from_domain):
        out.append(Signal("voicemail_lure", 1.2, "content", "Voicemail or fax notification with a link or attachment",
                          "A common lure: the “message” is a page that asks for your email password.", match=voicemail.raw))
    deadline = hit(P_DEADLINE)
    if deadline and (threat or cred or has_link is False):
        out.append(Signal("pressure", 0.7, "content", "Applies time pressure", f"“…{deadline}…”", match=deadline.raw))
    gift = hit(P_GIFT_CARD)
    if gift and re.search(r"(?:buy|purchase|pick up|grab|need you to get|i need)\b[^.\n]{0,70}(?:(?:gift ?|itunes |google play |steam |store |prepaid )cards?|vouchers?)|"
                          r"cards?\b[^.\n]{0,90}(?:codes?|scratch|photos?|pictures?|pins?)\b|(?:scratch|codes?)[^.\n]{0,60}cards?", text, re.I):
        out.append(Signal("gift_cards", 2.6, "content", "Asks for gift cards", f"“…{gift}…” — a hallmark of impersonation fraud.", match=gift.raw))
    bank = hit(P_BANK_CHANGE)
    if bank:
        out.append(Signal("payment_diversion", 1.8, "content", "Asks to change bank details or redirect payments", f"“…{bank}…”", match=bank.raw))
    payroll = hit(P_PAYROLL)
    if payroll and e.from_domain and not bank:
        out.append(Signal("payroll_diversion", 1.8, "content", "Asks to redirect someone's salary", f"“…{payroll}…” Confirm in person or by phone, never by replying.", match=payroll.raw))
    wire = hit(P_WIRE)
    if wire and not bank:
        out.append(Signal("wire_request", 1.0, "content", "Asks for a payment or transfer", f"“…{wire}…”", match=wire.raw))
    view = hit(P_LOGIN_TO_VIEW)
    if view and (has_link or e.attachments):
        out.append(Signal("login_to_view", 1.7, "content", "Wants your email login, or macros, to open a file", f"“…{view}…” Shared files do not need your mailbox password.", match=view.raw))
    if e.full_source and not e.is_reply and re.match(r"\s*(?:re|fwd?)\s*:", e.subject, re.I) and has_link:
        out.append(Signal("fake_reply", 1.0, "content", "Pretends to be a reply", "The subject says “Re:” but the message does not belong to any earlier conversation."))
    if e.hidden_splits >= 2:
        out.append(Signal("hidden_text", 2.4, "content", "Invisible characters inserted inside words", f"{e.hidden_splits} hidden fragments. This is only done to get past filters."))
    if e.mixed_script:
        out.append(Signal("mixed_script", 2.4, "content", "Words written with look-alike foreign letters", ", ".join(f"“{w}”" for w in e.mixed_script[:4])))
    if e.parts_differ:
        out.append(Signal("parts_differ", 1.4, "content", "Shows you one message and filters another", "The plain-text version and the version you see do not match."))
    if e.image_only and has_link:
        out.append(Signal("image_only", 1.4, "content", "The message is only a picture", "Text inside a picture cannot be checked, which is why scammers use it."))
    crypto = hit(P_CRYPTO)
    if crypto:
        out.append(Signal("crypto", 1.3, "content", "Involves cryptocurrency payment or wallets", f"“…{crypto}…”", match=crypto.raw))
    secrecy = hit(P_SECRECY)
    if secrecy:
        out.append(Signal("secrecy", 1.3, "content", "Asks for secrecy or avoids phone contact", f"“…{secrecy}…”", match=secrecy.raw))
    callback, charge = hit(P_CALLBACK), hit(P_CHARGE)
    if callback and charge:
        out.append(Signal("callback", 2.2, "content", "Unexpected charge with a phone number to “cancel”",
                          f"“…{callback}…” — callback scams push you to phone a fake support line.", match=callback.raw))
    prize = hit(P_PRIZE)
    if prize:
        out.append(Signal("windfall", 1.6, "content", "Promises money, a prize or a refund", f"“…{prize}…”", match=prize.raw))
    info = hit(P_PERSONAL_INFO)
    if info:
        out.append(Signal("asks_personal_info", 1.4, "content", "Asks you to reply with personal or bank details", f"“…{info}…”", match=info.raw))
    job = hit(P_JOB_SCAM)
    if job and (info or re.search(r"\bcheck\b|commission|fee", text, re.I)):
        out.append(Signal("job_scam", 1.6, "content", "Too-good-to-be-true job offer", f"“…{job}…”", match=job.raw))
    if hit(P_QR) and re.search(r"sign in|log ?in|re-?enrol|authenticat|verify", text, re.I):
        out.append(Signal("qr_code", 1.8, "content", "Asks you to scan a QR code to sign in", "QR codes are used to move you onto a phone, past email link scanning."))
    greeting = hit(P_GENERIC_GREETING)
    if greeting and (cred or threat or prize or has_link):
        out.append(Signal("generic_greeting", 0.5, "content", "Generic greeting instead of your name", f"“{greeting}”", match=greeting.raw))

    for flag, name in e.attachment_flags:
        weight, title, why = FILE_FLAGS[flag]
        out.append(Signal(flag, weight, "attachments", title, f"{name}: {why}"))
    explained = {name.split(" → ")[0] for _, name in e.attachment_flags}
    risky = [a for a in e.attachments if a not in explained and a.rsplit(".", 1)[-1].lower() in RISKY_ATTACHMENT_EXT]
    web_page = [a for a in risky if a.lower().endswith((".html", ".htm", ".shtml", ".svg"))]
    if e.attachments_inferred:
        # only mentioned in the text: keep web pages and executables, a .zip named in a mailing-list post is not evidence
        risky = [a for a in risky if a in web_page or a.rsplit(".", 1)[-1].lower() in _EXECUTABLE_EXT]
    if risky:
        weight = 1.6 if e.attachments_inferred or not web_page else 2.4
        out.append(Signal("risky_attachment", weight, "attachments", "Risky attachment type",
                          f"{', '.join(risky[:3])} — web-page and script attachments are a common way to steal passwords."))
    if reassure and not (threat or cred):
        out.append(Signal("reassurance", -0.7, "content", "Says no action is needed if you recognise the activity", f"“…{reassure}…”", match=reassure.raw))
    if e.list_unsubscribe and not (cred or threat):
        out.append(Signal("list_unsubscribe", -0.5, "content", "Bulk mail with a proper unsubscribe header", "Typical of legitimate newsletters and marketing."))
    return out


def all_signals(e: ParsedEmail, url_scores: dict[str, float] | None = None) -> list[Signal]:
    return sender_signals(e) + auth_signals(e) + link_signals(e, url_scores) + content_signals(e)
