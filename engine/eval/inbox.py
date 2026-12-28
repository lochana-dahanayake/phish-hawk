"""Run the engine over a folder of your own saved emails and list the false alarms.

    python eval/inbox.py D:/mail-samples            # every file in the folder is a legitimate email
    python eval/inbox.py D:/mail-samples --phishing # every file is a phishing email

Takes .eml, .msg, .pdf and .txt. Everything runs on this computer: online checks are off, nothing is
saved, and message text is not printed. Keep the folder outside the repo, because it holds private mail.
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from phishhawk.engine import Engine  # noqa: E402
from phishhawk.files import UnreadableFile, to_raw  # noqa: E402

TYPES = {".eml", ".msg", ".pdf", ".txt"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("folder", type=Path)
    ap.add_argument("--phishing", action="store_true", help="the folder holds phishing, so list what was missed")
    args = ap.parse_args()
    sys.stdout.reconfigure(errors="replace")   # file names can hold characters the console cannot show

    if not args.folder.is_dir():
        sys.exit(f"No such folder: {args.folder}")
    files = sorted(p for p in args.folder.rglob("*") if p.is_file() and p.suffix.lower() in TYPES)
    if not files:
        sys.exit(f"No .eml, .msg, .pdf or .txt files in {args.folder}")

    engine = Engine()
    if engine.load_errors:   # without the models the numbers would describe a different program
        sys.exit(f"Models did not load: {engine.load_errors}")

    verdicts, causes, wrong, unreadable = Counter(), Counter(), [], []
    for path in files:
        try:
            raw, _ = to_raw(path.name, path.read_bytes())
        except UnreadableFile as exc:
            unreadable.append((path, exc))
            continue
        result = engine.analyze(raw, online=False)
        verdicts[result["verdict"]] += 1
        if (result["verdict"] == "safe") == args.phishing:
            wrong.append((path, result))

    for path, result in sorted(wrong, key=lambda w: -w[1]["score"]):
        email = result["email"]
        print(f"\n{result['verdict'].upper()} {result['score']}  {path.relative_to(args.folder)}")
        print(f"   from {email['from_domain'] or '(unknown)'}, headers: {'yes' if email['has_headers'] else 'no'}")
        for s in result["signals"][:6]:
            print(f"   {s['weight']:+.2f}  {s['id']}: {s['title']}")
        causes.update(s["id"] for s in result["signals"] if (s["weight"] > 0) != args.phishing)

    total = sum(verdicts.values())
    print(f"\n{total} emails: " + ", ".join(f"{verdicts[v]} {v}" for v in ("safe", "suspicious", "phishing")))
    print(f"{'Missed' if args.phishing else 'False alarms'}: {len(wrong)} of {total}" + (f" ({len(wrong) / total:.0%})" if total else ""))
    if causes:
        print("Signals behind them: " + ", ".join(f"{name} x{n}" for name, n in causes.most_common(8)))
    for path, exc in unreadable:
        print(f"Skipped {path.name}: {exc}")


if __name__ == "__main__":
    main()
