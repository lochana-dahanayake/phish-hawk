"""Look inside attachments and inline images without ever running or opening them.

HTML pages (password forms, script redirects), PDFs (text and link targets), images (QR codes),
archives and Office files (executables, macros). Everything here treats its input as hostile: sizes
are capped, nothing is extracted to disk, and any parser error just means "nothing found".
"""
from __future__ import annotations

import io
import re
import zipfile
from dataclasses import dataclass, field

MAX_BYTES = 8_000_000
MAX_PIXELS = 25_000_000
EXECUTABLE = {"exe", "scr", "js", "jse", "vbs", "vbe", "wsf", "hta", "bat", "cmd", "ps1", "lnk", "iso", "img", "msi", "jar", "com", "pif", "cpl"}
DOCUMENT = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"}


@dataclass
class Findings:
    qr_urls: list[str] = field(default_factory=list)
    links: list[tuple[str, str]] = field(default_factory=list)   # (url, shown text)
    text: str = ""                                               # text found inside PDFs
    flags: list[tuple[str, str]] = field(default_factory=list)   # (flag id, attachment name)


def extension(name: str) -> str:
    return name.rsplit(".", 1)[-1].strip().lower() if "." in name else ""


def inspect(name: str, ctype: str, data: bytes, out: Findings) -> None:
    ext = extension(name)
    pieces = name.lower().split(".")
    if len(pieces) > 2 and pieces[-1] in EXECUTABLE and pieces[-2] in DOCUMENT:
        out.flags.append(("double_extension", name))
    if not data or len(data) > MAX_BYTES:
        return
    if data[:2] == b"MZ" and ext not in EXECUTABLE:
        out.flags.append(("disguised_executable", name))
    try:
        if data[:5] == b"%PDF-":
            _pdf(name, data, out)
        elif data[:4] == b"PK\x03\x04":
            _zip(name, data, out)
        elif ctype.startswith("image/") and ext != "svg" and "svg" not in ctype:
            out.qr_urls += read_qr(data)
        elif ext in {"html", "htm", "shtml", "xhtml", "svg"} or ctype in {"text/html", "image/svg+xml"}:
            _html(name, data, out)
    except Exception:   # hostile or damaged file: no evidence rather than a crash
        return


def read_qr(data: bytes) -> list[str]:
    """Text of every QR code in an image that looks like a link."""
    import zxingcpp
    from PIL import Image

    with Image.open(io.BytesIO(data)) as image:
        if image.width * image.height > MAX_PIXELS:
            return []
        found = zxingcpp.read_barcodes(image.convert("L"))
    return [b.text.strip() for b in found if re.match(r"(?:https?://|www\.)\S+$|(?:[\w-]+\.)+[a-z]{2,}/\S*$", b.text.strip(), re.IGNORECASE)]


def _html(name: str, data: bytes, out: Findings) -> None:
    from .parsing import html_to_text

    markup = data.decode("utf-8", "replace")
    if re.search(r"<input[^>]+type\s*=\s*[\"']?password", markup, re.IGNORECASE):
        out.flags.append(("html_password_form", name))
    if re.search(r"\batob\s*\(|unescape\s*\(|String\.fromCharCode|eval\s*\(|(?:window|document|top|self)\.location|location\.(?:href|replace)|http-equiv\s*=\s*[\"']?refresh",
                 markup, re.IGNORECASE):
        out.flags.append(("html_script_redirect", name))
    out.links += html_to_text(markup)[1]


def _pdf(name: str, data: bytes, out: Findings) -> None:
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(data))
    if reader.is_encrypted and not reader.decrypt(""):
        out.flags.append(("encrypted_file", name))
        return
    texts = []
    for page in reader.pages[:10]:
        texts.append(page.extract_text() or "")
        for ref in page.get("/Annots") or []:
            action = ref.get_object().get("/A")
            uri = action.get_object().get("/URI") if action else None
            if uri:
                out.links.append((str(uri), ""))
        for image in list(page.images)[:4]:
            out.qr_urls += read_qr(image.data)
    out.text += "\n".join(texts)[:20000]


def _zip(name: str, data: bytes, out: Findings) -> None:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()[:500]
        if any(e.filename.lower().endswith("vbaproject.bin") for e in entries):
            out.flags.append(("office_macro", name))
        if any(e.flag_bits & 1 for e in entries):
            out.flags.append(("encrypted_file", name))
        inner = [e.filename for e in entries if extension(e.filename) in EXECUTABLE | {"html", "htm"}]
        if inner and extension(name) not in {"docx", "xlsx", "pptx", "docm", "xlsm", "epub"}:
            out.flags.append(("archive_payload", f"{name} → {inner[0]}"))
