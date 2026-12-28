"""Score the engine on datasets written by other people that no model here is ever trained on.

    python eval/external.py                  # all sets, prints a table, writes eval/results_external.json
    python eval/external.py --show 5         # also print the worst misses of each set

These are the numbers to trust. Held-out rows of a training corpus mostly show that a model learned
that corpus; these show whether it learned phishing.
"""
from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "eval"))

from evaluate import as_raw, metrics  # noqa: E402
from phishhawk.engine import Engine  # noqa: E402

RAW = ROOT / "data" / "raw"
SEED = 5


def load_sets(per_set: int) -> dict[str, list[tuple[str, int]]]:
    """{name: [(raw email, label), ...]}"""
    sets: dict[str, list[tuple[str, int]]] = {}

    def add(name, texts, labels):
        df = pd.DataFrame({"t": list(texts), "y": [int(v) for v in labels]}).drop_duplicates("t")
        df = df.sample(min(per_set, len(df)), random_state=SEED)
        sets[name] = list(zip(df["t"], df["y"]))

    davey = RAW / "DaveyD347__synthetic-phishing-emails" / "data"
    d = pd.read_json(davey / "challenge.jsonl", lines=True)
    add("daveyd_challenge (hand-written)", d["text"], d["label"])
    d = pd.read_json(davey / "test.jsonl", lines=True)
    add("daveyd_test (BEC, hijacks, payroll)", d["text"], d["label"])

    d = pd.read_json(RAW / "infosec4tc__phishing-email-detection-synthetic" / "phishing_emails_v1.jsonl", lines=True)
    add("infosec4tc", d["text"], d["label_int"])

    # Real, present-day legitimate mail (GitHub, Netflix, Steam, job alerts). The rows this dataset
    # calls "spam" are ordinary marketing, which is not phishing, so they are not used.
    d = pd.concat([pd.read_json(p, lines=True) for p in sorted((RAW / "joohans__korean-phishing-email" / "data").glob("email_*.jsonl"))])
    d = d[d["type"] == "not spam"]
    add("real modern mail, no headers (legit only)", [as_raw("", t, b) for t, b in zip(d["title"], d["text"])], [0] * len(d))
    # The same messages as they look with the full source pasted: simulated, since the originals lost their headers.
    top = "From: Service <no-reply@{0}>\nAuthentication-Results: mx.example.org; spf=pass smtp.mailfrom={0}; dkim=pass header.d={0}; dmarc=pass header.from={0}\n"
    add("  same mail, verified unknown sender", [top.format("mail-lakeside.com") + as_raw("", t, b) for t, b in zip(d["title"], d["text"])], [0] * len(d))
    add("  same mail, verified well-known sender", [top.format("netflix.com") + as_raw("", t, b) for t, b in zip(d["title"], d["text"])], [0] * len(d))

    # A held-out split of a dataset whose train split IS used: a check on languages, not on generalisation.
    d = pd.read_json(RAW / "Tamarillo__agent-phishing-scam-2026" / "data" / "validation.jsonl", lines=True)
    d = d[d["modality"] == "email"]
    add("tamarillo_val English*", d.loc[d["language"] == "en", "text"], d.loc[d["language"] == "en", "label"])
    add("tamarillo_val 9 other languages*", d.loc[d["language"] != "en", "text"], d.loc[d["language"] != "en", "label"])
    return sets


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-set", type=int, default=200)
    ap.add_argument("--show", type=int, default=0)
    ap.add_argument("--out", default=str(ROOT / "eval" / "results_external.json"))
    args = ap.parse_args()

    engine = Engine()
    out = []
    for name, rows in load_sets(args.per_set).items():
        with ThreadPoolExecutor(4) as pool:
            results = list(pool.map(lambda r: engine.analyze(r[0]), rows))
        labels = [y for _, y in rows]
        out.append(metrics(name, labels, results))
        wrong = [(r, raw, y) for r, (raw, y) in zip(results, rows) if (r["verdict"] != "safe") != bool(y)]
        for r, raw, y in sorted(wrong, key=lambda w: -abs(w[0]["score"] - 30))[: args.show]:
            sig = [(s["id"], s["weight"]) for s in r["signals"][:5]]
            print(f"   {'MISSED' if y else 'FALSE ALARM'} score={r['score']} text={r['text_probability']} {sig}\n      {' '.join(raw.split())[:330]}")
    Path(args.out).write_text(json.dumps(out, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
