"""Tricks attackers use to get past filters. Every one of these once came back "safe".

The language model is replaced by a stub that is fully convinced the mail is harmless, so each test
proves the structural checks catch the trick on their own.
"""
import base64
import io
import sys
import time
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from phishhawk import files  # noqa: E402
from phishhawk.engine import Engine, windows  # noqa: E402
from phishhawk.parsing import parse_email  # noqa: E402
from phishhawk.unwrap import unwrap  # noqa: E402


class Fooled:
    def predict(self, texts):
        return [0.03] * len(texts)


ENGINE = Engine(text_model=Fooled(), load_models=False)


def run(raw):
    r = ENGINE.analyze(raw)
    return r, {s["id"] for s in r["signals"]}


def mail(body, headers="", sender="Sam Reed <sam@acme-corp.com>", subject="Document"):
    return f"From: {sender}\nTo: me@example.org\nSubject: {subject}\n{headers}\n{body}\n"


def with_attachment(name, data, ctype="application/octet-stream", text="Please see the attached file. Regards, Accounts"):
    return mail(f"--B\nContent-Type: text/plain\n\n{text}\n--B\nContent-Type: {ctype}; name=\"{name}\"\nContent-Transfer-Encoding: base64\n"
                f"Content-Disposition: attachment; filename=\"{name}\"\n\n{base64.b64encode(data).decode()}\n--B--", "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=B\n")


# ------------------------------------------------------------------ forged authentication
def test_passing_checks_for_another_domain_do_not_verify_the_sender():
    r, ids = run(mail("A payment of $480 was sent. See https://www.paypal.com/activity",
                      "Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=bulk.xyz; dkim=pass header.d=bulk.xyz; dmarc=none\n", "PayPal <service@paypal.com>"))
    assert "auth_unaligned" in ids and "auth_established" not in ids and r["verdict"] != "safe"


def test_only_the_receiving_servers_authentication_header_is_trusted():
    e = parse_email(mail("hi", "Authentication-Results: mx.example.org; spf=fail smtp.mailfrom=evil.top\nAuthentication-Results: fake; dkim=pass header.d=microsoft.com; dmarc=pass\n"))
    assert e.auth == {"spf": "fail"}


def test_bulk_senders_with_an_aligned_signature_stay_verified():
    _, ids = run(mail("Your receipt", "Authentication-Results: mx; spf=pass smtp.mailfrom=amazonses.com; dkim=pass header.d=amazonses.com; dkim=pass header.d=github.com; dmarc=pass header.from=github.com\n",
                      "GitHub <noreply@github.com>"))
    assert "auth_established" in ids and "auth_unaligned" not in ids


# ------------------------------------------------------------------ disguised links
@pytest.mark.parametrize("url, target", [
    ("https://www.google.com/url?q=http://203.0.113.9/login.php&sa=D", "http://203.0.113.9/login.php"),
    ("https://eur01.safelinks.protection.outlook.com/?url=http%3A%2F%2Fevil.top%2Fowa&data=05", "http://evil.top/owa"),
    ("https://urldefense.com/v3/__https://evil.top/a__;!!abc", "https://evil.top/a"),
    ("https://urldefense.proofpoint.com/v2/url?u=http-3A__evil.top_a&d=x", "http://evil.top/a"),
    ("https://www.bing.com/ck/a?!&&p=1&u=a1" + base64.urlsafe_b64encode(b"https://evil.top/a").decode().rstrip("="), "https://evil.top/a"),
    ("https://www.google.com/url?q=" + "https%3A%2F%2Fwww.youtube.com%2Fredirect%3Fq%3Dhttp%253A%252F%252Fevil.top%252Fa", "http://evil.top/a"),
])
def test_wrapped_links_are_followed_to_their_destination(url, target):
    assert unwrap(url)[0] == target


@pytest.mark.parametrize("url", ["https://github.com/a/b?tab=readme", "https://accounts.google.com/o/oauth2/auth?redirect_uri=https://app.example.com/cb",
                                 "https://www.google.com/search?q=weather+in+colombo"])
def test_ordinary_links_are_left_alone(url):
    assert unwrap(url) is None


def test_open_redirect_is_flagged_but_a_security_scanner_is_not():
    assert "link_redirect" in run(mail("Here: https://www.google.com/url?q=http://some-place.net/a"))[1]
    assert "link_redirect" not in run(mail("Here: https://eur01.safelinks.protection.outlook.com/?url=http%3A%2F%2Fsome-place.net%2Fa"))[1]


# ------------------------------------------------------------------ hidden and disguised text
def test_invisible_fragments_inside_words_are_removed_and_flagged():
    body = '<html><body><p>Enter your pass<span style="display:none">zz</span>word or your acc<span style="font-size:0">k</span>ount will be suspended</p><a href="http://x-portal.net">Go</a></body></html>'
    r, ids = run(mail(body, "Content-Type: text/html\n"))
    assert "password" in r["email"]["body"] and "account" in r["email"]["body"]
    assert {"hidden_text", "asks_credentials", "threat"} <= ids


def test_hidden_newsletter_preview_text_is_normal():
    body = '<html><body><div style="display:none">This week: gardening</div><p>Hello and welcome to the newsletter.</p></body></html>'
    assert "hidden_text" not in run(mail(body, "Content-Type: text/html\n"))[1]


def test_harmless_plain_part_cannot_hide_the_html_part():
    raw = mail("--B\nContent-Type: text/plain\n\nHi all, thanks for joining the planning meeting on Tuesday. The notes and slides are on the team drive as usual.\n--B\n"
               "Content-Type: text/html\n\n<p>Your mailbox expires today. Enter your password below or access will be suspended immediately.</p><a href='http://mail-secure.top/login'>Keep</a>\n--B--",
               "MIME-Version: 1.0\nContent-Type: multipart/alternative; boundary=B\n")
    r, ids = run(raw)
    assert "parts_differ" in ids and "mailbox" in r["email"]["body"]


def test_lookalike_letters_are_undone_but_real_cyrillic_is_untouched():
    r, ids = run(mail("Please c\u043enfirm your \u0420ay\u0420al p\u0430ssword"))
    assert "mixed_script" in ids and "PayPal password" in r["email"]["body"]
    r, ids = run(mail("Привет, встречаемся завтра в семь часов вечера у метро"))
    assert "mixed_script" not in ids and "Привет" in r["email"]["body"]


def test_picture_only_message_with_a_link():
    assert "image_only" in run(mail('<html><body><a href="http://some-portal.net/a"><img src="cid:x"></a></body></html>', "Content-Type: text/html\n"))[1]


def test_long_messages_are_read_to_the_end():
    parts = windows("a" * 5000 + "THE END")
    assert len(parts) > 2 and parts[-1].endswith("THE END") and windows("short") == ["short"]

    class TailReader:
        def predict(self, texts):
            return [0.97 if "vouchers" in t else 0.02 for t in texts]
    engine = Engine(text_model=TailReader(), load_models=False)
    assert engine.analyze("The garden club met on Sunday by the river. " * 80 + "Now buy the vouchers.")["text_probability"] == 0.97


def test_text_without_a_declared_charset_is_not_garbled():
    assert parse_email(mail("Su contraseña caducará mañana")).body_text == "Su contraseña caducará mañana"
    encoded = base64.b64encode("Su contraseña".encode("latin-1")).decode()
    assert parse_email(mail(encoded, "Content-Type: text/plain; charset=iso-8859-1\nContent-Transfer-Encoding: base64\n")).body_text == "Su contraseña"


# ------------------------------------------------------------------ attachments
def test_login_page_sent_as_a_file():
    r, ids = run(with_attachment("remittance.htm", b'<form action="http://steal.top/p.php"><input type="password"></form>', "text/html"))
    assert "html_password_form" in ids and r["verdict"] == "phishing"
    assert any(l["host"] == "steal.top" and l["origin"] == "attachment" for l in r["links"])


def test_program_hidden_in_an_archive_or_behind_a_double_extension():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("invoice.pdf.js", "x")
    assert "archive_payload" in run(with_attachment("invoice.zip", buffer.getvalue()))[1]
    assert "double_extension" in run(with_attachment("invoice.pdf.exe", b"MZ"))[1]
    assert "disguised_executable" in run(with_attachment("photo.jpg", b"MZ\x90\x00", "image/jpeg"))[1]


def test_qr_code_in_a_picture_is_read():
    zxingcpp = pytest.importorskip("zxingcpp")
    from PIL import Image
    code = zxingcpp.create_barcode("https://mfa-renew.top/scan", zxingcpp.BarcodeFormat.QRCode)
    out = io.BytesIO()
    Image.fromarray(code.to_image(scale=6)).save(out, "PNG")
    r, ids = run(with_attachment("scan-me.png", out.getvalue(), "image/png", "Scan the code to keep your access."))
    assert "qr_link" in ids and any(l["origin"] == "qr" and l["domain"] == "mfa-renew.top" for l in r["links"])


def test_damaged_attachments_are_ignored():
    for name, data in [("a.pdf", b"%PDF-1.7 broken"), ("a.zip", b"PK\x03\x04broken"), ("a.png", b"not a png"), ("a.html", b"\xff\xfe\x00")]:
        assert run(with_attachment(name, data, "image/png" if name.endswith("png") else "application/octet-stream"))[0]["verdict"]


# ------------------------------------------------------------------ quiet business fraud and its harmless twins
@pytest.mark.parametrize("body, signal", [
    ("I opened another account last week and need my salary moved to it. What do you need?", "payroll_diversion"),
    ("Can you process a wire transfer for me this morning? I am only reachable by email.", "wire_request"),
    ("The scan is here: https://files-lakeside.net/a and you can sign in with your work email to see it.", "login_to_view"),
])
def test_business_fraud_requests(body, signal):
    assert signal in run(mail(body))[1]


@pytest.mark.parametrize("body", [
    "Your payslip for May is in the HR system. We've updated your direct deposit as you asked on the portal.",
    "The client moved the meeting up to 2pm, can you send me the latest slides ASAP? Thanks!!",
    "You earned 200 points on your last order. Use them any time at checkout.",
])
def test_harmless_twins_raise_no_alarm(body):
    r, ids = run(mail(body))
    assert r["verdict"] == "safe" and not {"payroll_diversion", "wire_request", "login_to_view"} & ids


def test_sender_one_letter_away_from_your_own_domain():
    raw = "From: Dana <dana@brlghtline.com>\nTo: tom@brightline.com\nSubject: contract\n\nHello Tom, here it is."
    assert "lookalike_of_recipient" in run(raw)[1]
    assert "lookalike_of_recipient" not in run(raw.replace("brlghtline", "lakeside"))[1]


# ------------------------------------------------------------------ output used by the web app
def test_highlights_point_at_the_quoted_words():
    r, _ = run(mail("Hello. Please buy 5 Apple gift cards and send me the codes. Keep this between us."))
    body, spans = r["email"]["body"], r["email"]["highlights"]
    assert "gift card" in " ".join(body[s["start"]:s["end"]] for s in spans).lower()
    assert all(a["end"] <= b["start"] for a, b in zip(spans, spans[1:]))


# ------------------------------------------------------------------ uploads
def test_uploaded_files_become_raw_email():
    assert files.to_raw("a.eml", b"From: a@b.com\n\nhi") == ("From: a@b.com\n\nhi", "eml")
    assert files.to_raw("a.txt", "caf\u00e9".encode("latin-1"))[0] == "caf\u00e9"
    for name, data in [("a.bin", b"\x00\x01\x02"), ("a.pdf", b"%PDF-broken"), ("a.msg", b"\xd0\xcf\x11\xe0broken")]:
        with pytest.raises(files.UnreadableFile):
            files.to_raw(name, data)


def test_outlook_msg_keeps_sender_headers_html_and_attachments(monkeypatch):
    import olefile
    u = lambda s: s.encode("utf-16-le")  # noqa: E731
    streams = {"__substg1.0_007D001F": u("Received: by mx\r\nFrom: Bank <a@evil.top>\r\nSubject: Hello\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed;\r\n\tboundary=old\r\n"),
               "__substg1.0_1000001F": u("Open the page"), "__substg1.0_10130102": b"<p>Open <a href='http://evil.top/x'>the page</a></p>",
               "__attach_version1.0_#00000000/__substg1.0_3707001F": u("login.html"),
               "__attach_version1.0_#00000000/__substg1.0_37010102": b"<input type='password'>"}

    class FakeOle:
        def __init__(self, *_): pass
        def __enter__(self): return self
        def __exit__(self, *_): pass
        def exists(self, path): return path in streams
        def openstream(self, path): return io.BytesIO(streams[path])
        def listdir(self): return [k.split("/") for k in streams]
    monkeypatch.setattr(olefile, "OleFileIO", FakeOle)
    raw, kind = files.to_raw("mail.msg", b"\xd0\xcf\x11\xe0")
    r, ids = run(raw)
    assert kind == "msg" and r["email"]["from_address"] == "a@evil.top" and r["email"]["attachments"] == ["login.html"]
    assert "html_password_form" in ids and any(l["domain"] == "evil.top" for l in r["links"])


# ------------------------------------------------------------------ denial of service
@pytest.mark.parametrize("chunk", ["a", "1-", "a.", "x@", "my ", "verify ", "call 1", "a-b.", "http://a", "re-enter ", "cards ", "&lt;", "\u0430b"])
def test_crafted_megabyte_messages_are_handled_quickly(chunk):
    started = time.perf_counter()
    ENGINE.analyze(mail(chunk * (1_000_000 // len(chunk))))
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize("markup", ["<div>" * 50000 + "text", "<span style='display:none'>" * 20000 + "text", "<b>" * 50000 + "text", "<table><tr><td>" * 20000 + "text",
                                    "".join(f'<a href="http://h{i}.top/x">k</a>' for i in range(20000))])
def test_abnormal_html_is_handled_quickly(markup):
    started = time.perf_counter()
    r = ENGINE.analyze(mail("<html><body><a href='http://evil.top/x'>open</a>" + markup, "Content-Type: text/html\n"))
    assert time.perf_counter() - started < 6
    assert any(l["domain"] == "evil.top" for l in r["links"])
