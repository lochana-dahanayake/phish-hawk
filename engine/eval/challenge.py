"""Loader for the hand-written challenge set (eval/challenge_set.txt)."""
from pathlib import Path

CHALLENGE_FILE = Path(__file__).with_name("challenge_set.txt")


def load_challenge(path=CHALLENGE_FILE):
    """Return a list of dicts: {id, label (1=phish, 0=legit), category, raw}."""
    items, current, lines = [], None, []

    def flush():
        if current is not None:
            current["raw"] = "\n".join(lines).strip() + "\n"
            items.append(current)

    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.startswith("=== "):
            flush()
            kind, category, ident = [p.strip() for p in line[4:].split("|")]
            current = {"id": ident, "label": 1 if kind == "phish" else 0, "category": category}
            lines = []
        elif current is not None:
            lines.append(line)
    flush()
    return items


def split_raw(raw):
    """Split a raw email into (headers dict, body text). Header names are lower-cased."""
    head, _, body = raw.partition("\n\n")
    headers = {}
    for line in head.splitlines():
        name, sep, value = line.partition(":")
        if sep:
            headers[name.strip().lower()] = value.strip()
    return headers, body.strip()
