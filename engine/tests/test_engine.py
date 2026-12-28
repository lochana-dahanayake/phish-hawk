"""Fast tests for the parser, the signals and the fusion logic. No model files needed:
the engine is given stub models so these run anywhere in a second or two.

    python -m pytest tests
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "eval"))

from challenge import load_challenge  # noqa: E402
from phishhawk.engine import Engine  # noqa: E402
from phishhawk.parsing import model_text, parse_email, registrable_domain  # noqa: E402
from phishhawk.signals import all_signals, lookalike_brand  # noqa: E402


class StubText:
    """Stands in for the transformer: always answers with the same probability."""
    def __init__(self, p):
        self.p = p

    def predict(self, texts):
        return [self.p] * len(texts)


def ids(raw):
    return {s.id for s in all_signals(parse_email(raw))}


# ------------------------------------------------------------------ parsing
def test_mime_parts_are_decoded_and_html_links_keep_their_anchor_text():
    raw = ("From: A <a@b.com>\nSubject: =?utf-8?B?SGVsbG8gd29ybGQ=?=\nMIME-Version: 1.0\n"
           "Content-Type: multipart/alternative; boundary=XX\n\n--XX\nContent-Type: text/plain\n"
           "Content-Transfer-Encoding: base64\n\nSGVsbG8gcGxhaW4gaHR0cDovL2V4YW1wbGUuY29tL2E=\n--XX\n"
           "Content-Type: text/html\nContent-Transfer-Encoding: quoted-printable\n\n"
           "<html><body><p>Hello <a href=3D\"http://evil.top/x\">https://paypal.com</a></p></body></html>\n--XX--\n")
    e = parse_email(raw)
    assert e.subject == "Hello world"
    assert "Hello plain" in e.body_text
    links = {l.domain: l.text for l in e.links}
    assert links["evil.top"] == "https://paypal.com"
    assert "paypal.com" not in links, "a URL that is only anchor text is not a destination"


def test_body_only_text_is_not_mistaken_for_headers():
    e = parse_email("Hi team, check http://bit.ly/x and tinyurl.com/abc now.")
    assert not e.has_headers and not e.from_addr
    assert [l.domain for l in e.links] == ["bit.ly", "tinyurl.com"]


def test_authentication_results_are_read():
    e = parse_email("From: x@github.com\nAuthentication-Results: mx; spf=pass; dkim=pass header.d=github.com; dmarc=pass\n\nhi")
    assert e.auth == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}


def test_model_text_masks_urls_and_addresses():
    text = model_text("Reset", "Go to https://example.com/reset?x=1 or mail help@example.com")
    assert "example.com" not in text and "[URL]" in text and "[EMAIL]" in text


def test_registrable_domain():
    assert registrable_domain("mail.accounts.google.com") == "google.com"
    assert registrable_domain("shop.example.co.uk") == "example.co.uk"


# ------------------------------------------------------------------ signals
def test_lookalike_domains_are_caught_and_innocent_ones_are_not():
    for host, brand in [("paypa1-resolution-center.com", "paypal"), ("amaz0n-support.co", "amazon"),
                        ("linkedin-mail-alerts.net", "linkedin"), ("rnicrosoft-login.com", "microsoft")]:
        assert lookalike_brand(host, registrable_domain(host)) == brand, host
    for host in ["paypal.com", "likewise.com", "visage.io", "snapple.com", "github.com"]:
        assert lookalike_brand(host, registrable_domain(host)) is None, host


def test_link_text_mismatch():
    raw = 'From: a@x.org\nSubject: s\n\n<a href="http://evil-site.top/login">https://www.paypal.com/signin</a>'
    assert "link_text_mismatch" in ids(raw)


def test_gift_card_request_from_free_mailbox():
    raw = "From: David Chen <ceo.office@gmail.com>\nSubject: quick task\n\nI need you to buy 5 Apple gift cards and send me the codes. Keep this between us."
    assert {"gift_cards", "freemail_role", "secrecy"} <= ids(raw)


def test_authenticated_established_sender_earns_trust():
    raw = ("From: GitHub <noreply@github.com>\nSubject: Reset\nAuthentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\n\n"
           "Reset here: https://github.com/password_reset/abc. If you didn't request this, you can ignore this email.")
    found = ids(raw)
    assert "auth_established" in found and "links_established" in found
    assert not {"asks_credentials", "threat", "sender_lookalike"} & found


def test_google_drive_link_from_a_colleague_is_not_a_red_flag():
    raw = "From: Sam <sam@acme-corp.com>\nSubject: notes\n\nNotes are here: https://docs.google.com/document/d/abc123/edit"
    assert not [s for s in all_signals(parse_email(raw)) if s.weight > 0]


# ------------------------------------------------------------------ fusion
def test_rules_can_overrule_a_fooled_language_model():
    """Polished phishing that reads like normal mail must still be caught by its structure."""
    engine = Engine(text_model=StubText(0.05), load_models=False)
    raw = ('From: "PayPal" <service@paypa1-secure-center.com>\nSubject: Receipt\n\n'
           'Thanks for your payment. <a href="http://paypa1-secure-center.com/signin">https://www.paypal.com</a>')
    assert engine.analyze(raw)["verdict"] == "phishing"


def test_trusted_sender_survives_a_nervous_language_model():
    engine = Engine(text_model=StubText(0.9), load_models=False)
    raw = ("From: GitHub <noreply@github.com>\nSubject: [GitHub] Please reset your password\n"
           "Authentication-Results: mx; spf=pass; dkim=pass header.d=github.com; dmarc=pass\n\n"
           "Use this link to reset your password: https://github.com/password_reset/abc\n"
           "If you didn't request this, you can ignore this email.")
    assert engine.analyze(raw)["verdict"] == "safe"


def test_wording_alone_is_never_called_phishing():
    engine = Engine(text_model=StubText(0.999999), load_models=False)
    result = engine.analyze("A perfectly ordinary sentence about lunch plans on Friday afternoon.")
    assert result["verdict"] == "suspicious"


def test_result_shape_is_stable_for_the_java_client():
    result = Engine(text_model=StubText(0.5), load_models=False).analyze("From: a@b.com\nSubject: hi\n\nhello there, how are you doing today?")
    assert {"verdict", "score", "probability", "summary", "text_probability", "signals", "email", "links", "online_checks", "engine"} <= set(result)
    assert all({"id", "weight", "category", "title", "detail"} <= set(s) for s in result["signals"])


def test_challenge_set_with_rules_only():
    """Structure alone (no language model) should already separate the hand-written challenge set."""
    engine = Engine(load_models=False)
    wrong = [c["id"] for c in load_challenge() if (engine.analyze(c["raw"])["verdict"] != "safe") != bool(c["label"])]
    assert not wrong, wrong


def test_posing_as_the_recipients_own_it_desk_from_outside():
    raw = ("From: acme-corp.com Server Admin <kapcsolat@emus.hu>\nTo: jo@acme-corp.com\nSubject: Password Expired\n\n"
           "The password to your mailbox has expired. Keep the same password: http://emus.hu/owa")
    assert {"impersonates_recipient_org", "account_expiry"} <= ids(raw)


def test_namesake_domains_are_not_lookalikes():
    for host in ["slack.net", "yahoo.com.au", "digital.yahoo.com.au", "amazon.de"]:
        assert lookalike_brand(host, registrable_domain(host)) is None, host


def test_attachment_mentioned_in_pasted_text():
    e = parse_email("Open the attached file Play_Voicemail_0043.html and sign in with your email password.")
    assert e.attachments == ["Play_Voicemail_0043.html"] and e.attachments_inferred
    assert "risky_attachment" in {s.id for s in all_signals(e)}
    quiet = parse_email("I attached the logs earlier. Unrelated: grab backup.zip from the mirror tomorrow.")
    assert "risky_attachment" not in {s.id for s in all_signals(quiet)}


def test_one_line_text_cannot_be_condemned_by_the_language_model_alone():
    engine = Engine(text_model=StubText(0.97), load_models=False)
    assert engine.analyze("Your plan was upgraded. Access new features now.")["verdict"] != "phishing"


def test_malformed_headers_never_crash_the_parser():
    """Phishing mail is full of broken address headers; the strict stdlib parser throws on them."""
    for raw in ["From: Bank <a@>\nTo: someone@\nSubject: hi\n\nPlease verify your account at http://x.top/login",
                "From: =?utf-8?B?!!!?= <@>\nTo: <>, ,,@\nReply-To: @\nSubject:\n\nbody text here for the test",
                "From:\nTo: \"unterminated <a@b.com\n\nhello there this is the body"]:
        assert parse_email(raw).has_headers
        Engine(load_models=False).analyze(raw)
