"""Fuse the language model, the URL model, the rule signals and (optionally) third-party
reputation into one explained verdict."""
from __future__ import annotations

import math
from dataclasses import asdict

from . import reputation
from .brands import URL_SHORTENERS
from .parsing import model_text, parse_email
from .signals import Signal, all_signals, brand_label, is_established, is_shared_platform, lookalike_brand

# Fusion in log-odds space: score = sigmoid(BIAS + TEXT_WEIGHT * logit(p_text) + sum(signal weights)).
TEXT_WEIGHT = 0.75
TEXT_CLIP = 4.0          # the language model alone can move the score this far, never further
WORDING_ONLY_MAX = 2.0   # with no other red flag, wording can reach "suspicious" but not "phishing"
BIAS = -1.2              # prior: most mail is legitimate
PHISHING_AT = 0.72
SUSPICIOUS_AT = 0.30
MIN_TEXT_CHARS = 25
BODY_CHARS = 12000       # how much of the message is sent back for display
FULL_TRUST_CHARS = 160   # below this the language model's evidence is scaled down linearly


WINDOW_CHARS = 1300      # roughly what the model reads in one go
MAX_WINDOWS = 5


def windows(text: str) -> list[str]:
    """Split a long message into overlapping pieces, so a request buried at the end is read too."""
    if len(text) <= WINDOW_CHARS * 1.25:
        return [text]
    last = len(text) - WINDOW_CHARS
    count = min(MAX_WINDOWS, 1 + math.ceil(last / (WINDOW_CHARS * 0.85)))
    starts = [round(last * i / (count - 1)) for i in range(count)]
    return [text[s:s + WINDOW_CHARS] for s in starts]


def _logit(p: float) -> float:
    p = min(max(p, 1e-6), 1 - 1e-6)
    return math.log(p / (1 - p))


class Engine:
    """Loads the models once; analyze() is then cheap and thread-safe for inference."""

    def __init__(self, text_model=None, url_model=None, load_models: bool = True):
        self.text_model, self.url_model = text_model, url_model
        self.load_errors: dict[str, str] = {}
        if load_models:
            if self.text_model is None:
                try:
                    from .text_model import TextModel
                    self.text_model = TextModel()
                except Exception as exc:
                    self.load_errors["text_model"] = f"{type(exc).__name__}: {exc}"
            if self.url_model is None:
                try:
                    from .url_model import UrlModel
                    self.url_model = UrlModel()
                except Exception as exc:
                    self.load_errors["url_model"] = f"{type(exc).__name__}: {exc}"

    def analyze(self, raw: str, online: bool = False) -> dict:
        email = parse_email(raw)

        url_scores: dict[str, float] = {}
        if self.url_model and email.links:
            scored = [l for l in email.links if not l.is_ip and not is_established(l.domain) and l.domain not in URL_SHORTENERS]
            url_scores = dict(zip([l.url for l in scored], self.url_model.predict([l.url for l in scored])))

        signals = all_signals(email, url_scores)

        text_p = None
        text = model_text(email.subject, email.body_text)
        if self.text_model and len(email.body_text) + len(email.subject) >= MIN_TEXT_CHARS:
            scores = [float(p) for p in self.text_model.predict(windows(text))]
            # The opening decides, unless a later part is clearly worse. The bar is high because the end
            # of an honest newsletter (unsubscribe, terms, addresses) can look odd on its own.
            text_p, buried = scores[0], max(scores[1:], default=0.0)
            late = buried >= 0.93 and buried > text_p
            if late:
                text_p = buried
            evidence = TEXT_WEIGHT * max(-TEXT_CLIP, min(TEXT_CLIP, _logit(text_p)))
            # A one-liner carries little evidence either way; without this the model is
            # overconfident on short notifications ("Your plan was upgraded.").
            evidence *= min(1.0, max(0.4, len(text) / FULL_TRUST_CHARS))
            signals.append(Signal(
                "text_model", evidence, "model",
                "AI language model: wording reads like phishing" if text_p >= 0.5 else "AI language model: wording reads like normal mail",
                f"{text_p:.0%} phishing likelihood from the message text alone." + (" The suspicious part is further down the message." if late else "")))

        providers: list[dict] = []
        if online:
            rep_signals, providers = reputation.check(email)
            signals.extend(rep_signals)

        # Honest mail can read like a scam ("your document was rejected"). Calling it phishing takes at
        # least one thing besides the wording: a sender, link, file or request that is wrong in itself.
        if not any(s.weight > 0 and s.category != "model" for s in signals):
            for s in signals:
                if s.category == "model":
                    s.weight = min(s.weight, WORDING_ONLY_MAX)

        z = BIAS + sum(s.weight for s in signals)
        score = 1 / (1 + math.exp(-max(-30.0, min(30.0, z))))
        verdict = "phishing" if score >= PHISHING_AT else "suspicious" if score >= SUSPICIOUS_AT else "safe"
        signals.sort(key=lambda s: -abs(s.weight))

        return {
            "verdict": verdict,
            "score": round(score * 100),
            "probability": round(score, 4),
            "summary": _summary(verdict, signals),
            "text_probability": None if text_p is None else round(text_p, 4),
            "signals": [s.to_dict() for s in signals],
            "email": {
                "has_headers": email.has_headers, "subject": email.subject, "from_name": email.from_name,
                "from_address": email.from_addr, "from_domain": email.from_domain, "reply_to": email.reply_to_addr,
                "return_path": email.return_path_addr, "authentication": email.auth, "attachments": email.attachments,
                "body": email.body_text[:BODY_CHARS], "body_truncated": len(email.body_text) > BODY_CHARS,
                "highlights": _highlights(email.body_text[:BODY_CHARS], signals),
            },
            "links": [{**asdict(l), "imitates": brand_label(lookalike_brand(l.host, l.domain) or "") or None, "established": is_established(l.domain), "shared_platform": is_shared_platform(l.host) or is_shared_platform(l.domain),
                       "url_model": None if l.url not in url_scores else round(url_scores[l.url], 3)} for l in email.links[:40]],
            "online_checks": {"enabled": online, "providers": providers},
            "engine": {"text_model": self.text_model is not None, "url_model": self.url_model is not None, "errors": self.load_errors},
        }


def _highlights(body: str, signals: list[Signal]) -> list[dict]:
    """Where in the message each quoted phrase sits, without overlaps: [{start, end, signal}]."""
    spans = []
    for s in sorted(signals, key=lambda s: -abs(s.weight)):
        start = body.find(s.match) if s.match else -1
        if start < 0:
            continue
        end = start + len(s.match)
        while 0 < start and body[start - 1].isalnum() and body[start].isalnum():   # whole words only
            start -= 1
        while end < len(body) and body[end - 1].isalnum() and body[end].isalnum():
            end += 1
        if all(end <= o["start"] or start >= o["end"] for o in spans):
            spans.append({"start": start, "end": end, "signal": s.id})
    return sorted(spans, key=lambda o: o["start"])


def _summary(verdict: str, signals: list[Signal]) -> str:
    risks = [s.title for s in signals if s.weight > 0 and s.category != "model"][:3]
    trust = [s.title for s in signals if s.weight < 0 and s.category != "model"][:2]
    if verdict == "phishing":
        return ". ".join(risks) + "." if risks else "The wording strongly matches known phishing and scam emails."
    if verdict == "suspicious":
        return (". ".join(risks) + "." if risks else "The wording resembles phishing, though no technical red flags were found.")
    return ". ".join(trust) + "." if trust else "Nothing in the sender, links or wording points to phishing."
