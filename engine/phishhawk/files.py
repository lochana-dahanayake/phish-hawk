"""Turn an uploaded file (.eml, .msg, .pdf, .txt) into the raw text the engine analyses."""
from __future__ import annotations

import io
from email.message import EmailMessage
from email.utils import formataddr

from . import attachments

OLE_MAGIC = b"\xd0\xcf\x11\xe0"


class UnreadableFile(ValueError):
    """The message is safe to show to the user."""


def to_raw(name: str, data: bytes) -> tuple[str, str]:
    """(raw email text, input type)"""
    low = (name or "").lower()
    if data[:4] == OLE_MAGIC or low.endswith(".msg"):
        return _msg(data), "msg"
    if data[:5] == b"%PDF-" or low.endswith(".pdf"):
        return _pdf(data), "pdf"
    if b"\x00" in data[:2000] and data[:2] not in (b"\xff\xfe", b"\xfe\xff"):
        raise UnreadableFile("That file is not an email. Upload an .eml, .msg, .pdf or .txt file.")
    return _decode(data), "eml" if low.endswith(".eml") else "text"


def _decode(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def _pdf(data: bytes) -> str:
    found = attachments.Findings()
    try:
        attachments._pdf("upload.pdf", data, found)
    except Exception as exc:
        raise UnreadableFile("That PDF could not be read. It may be damaged.") from exc
    if any(flag == "encrypted_file" for flag, _ in found.flags):
        raise UnreadableFile("That PDF is password protected.")
    # Link targets are not part of a PDF's visible text, so they are listed after it.
    targets = list(dict.fromkeys([u for u, _ in found.links] + found.qr_urls))
    text = "\n".join([found.text.strip(), *targets]).strip()
    if not text:
        raise UnreadableFile("That PDF has no readable text. It is probably a scan or a picture.")
    return text


def _msg(data: bytes) -> str:
    """Outlook .msg: read the MAPI properties and rebuild an ordinary email."""
    import olefile

    try:
        ole = olefile.OleFileIO(io.BytesIO(data))
    except Exception as exc:
        raise UnreadableFile("That .msg file could not be read. It may be damaged.") from exc
    with ole:
        def prop(tag: str, prefix: str = "") -> str:
            for kind, encoding in (("001F", "utf-16-le"), ("001E", "cp1252")):
                path = f"{prefix}__substg1.0_{tag}{kind}"
                if ole.exists(path):
                    return ole.openstream(path).read().decode(encoding, "replace").rstrip("\x00")
            return ""

        def binary(tag: str, prefix: str = "") -> bytes:
            path = f"{prefix}__substg1.0_{tag}0102"
            return ole.openstream(path).read() if ole.exists(path) else b""

        message = EmailMessage()
        headers = prop("007D")
        plain, html = prop("1000"), binary("1013") or prop("1013").encode("utf-8")
        if not (headers or plain or html or prop("0037")):
            raise UnreadableFile("That .msg file does not contain an email message.")
        message.set_content(plain or "")
        if html:
            message.add_alternative(html.decode("utf-8", "replace"), subtype="html")
        folders = sorted({entry[0] for entry in ole.listdir() if entry[0].startswith("__attach_version1.0_")})
        for folder in folders[:25]:
            name = prop("3707", folder + "/") or prop("3704", folder + "/") or "attachment"
            mime = prop("370E", folder + "/") or "application/octet-stream"
            maintype, _, subtype = mime.partition("/")
            message.add_attachment(binary("3701", folder + "/"), maintype=maintype or "application", subtype=subtype or "octet-stream", filename=name)

        body = message.as_string()
        mime_headers, _, rest = body.partition("\n\n")
        if headers:   # the original transport headers, minus the ones describing the old MIME body
            keep, skipping = [], False
            for line in headers.replace("\r\n", "\n").split("\n"):
                if not line.strip():
                    continue
                if not line.startswith((" ", "\t")):
                    skipping = line.lower().startswith(("content-", "mime-version"))
                if not skipping:
                    keep.append(line)
            return "\n".join(keep) + "\n" + mime_headers + "\n\n" + rest
        one = lambda s: " ".join(s.split())  # noqa: E731
        top = [f"From: {formataddr((one(prop('0C1A')), one(prop('5D01') or prop('0C1F'))))}", f"To: {one(prop('0E04'))}", f"Subject: {one(prop('0037'))}"]
        return "\n".join(top) + "\n" + mime_headers + "\n\n" + rest
