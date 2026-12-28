"""Evaluate the whole engine (parser + models + signals), offline and reproducibly.

    python eval/evaluate.py            # challenge set + held-out rows of every dataset
    python eval/evaluate.py --quick    # challenge set only

Rows from the datasets are rebuilt into raw emails (From / Subject / body) and pushed through
exactly the same code path the API uses.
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

from challenge import load_challenge  # noqa: E402
from phishhawk.engine import Engine  # noqa: E402


def as_raw(sender: str, subject: str, body: str, receiver: str = "") -> str:
    head = []
    if sender and sender != "nan":
        head.append("From: " + " ".join(str(sender).split()))
    if receiver and receiver != "nan":
        head.append("To: " + " ".join(str(receiver).split())[:300])
    head.append("Subject: " + " ".join(str(subject).split()))
    return "\n".join(head) + "\n\n" + str(body)


def metrics(name, labels, results):
    n = len(labels)
    flagged = [r["verdict"] != "safe" for r in results]          # suspicious or phishing = "warned the user"
    strict = [r["verdict"] == "phishing" for r in results]
    pos = sum(labels)
    neg = n - pos
    row = {
        "set": name, "n": n,
        "accuracy": round(sum(f == bool(y) for f, y in zip(flagged, labels)) / max(1, n), 4),
        "phish_caught": None if not pos else round(sum(f for f, y in zip(flagged, labels) if y) / pos, 4),
        "phish_marked_phishing": None if not pos else round(sum(s for s, y in zip(strict, labels) if y) / pos, 4),
        "legit_flagged": None if not neg else round(sum(f for f, y in zip(flagged, labels) if not y) / neg, 4),
        "legit_marked_phishing": None if not neg else round(sum(s for s, y in zip(strict, labels) if not y) / neg, 4),
    }
    print(json.dumps(row))
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--per-source", type=int, default=600, help="max held-out rows per source")
    ap.add_argument("--no-text-model", action="store_true", help="rules + URL model only (ablation)")
    ap.add_argument("--shard", default="", metavar="I/N", help="score only part of the sets, to run several copies at once; writes eval/results.I.json")
    args = ap.parse_args()

    engine = Engine()
    if args.no_text_model:
        engine.text_model = None
    out = []

    challenge = load_challenge()
    results = [engine.analyze(c["raw"]) for c in challenge]
    for c, r in zip(challenge, results):
        ok = (r["verdict"] != "safe") == bool(c["label"])
        top = ", ".join(s["id"] for s in r["signals"][:4])
        print(f"  {'ok ' if ok else 'ERR'} {'PHISH' if c['label'] else 'LEGIT'} {r['verdict']:10s} {r['score']:3d}  text={r['text_probability']}  {c['id']:32s} {top}")
    out.append(metrics("challenge", [c["label"] for c in challenge], results))

    if not args.quick:
        df = pd.read_parquet(ROOT / "data" / "dataset.parquet")
        held = df[df["split"].isin(["test", "ood"])]
        misses = []
        shard, shards = (int(v) for v in args.shard.split("/")) if args.shard else (0, 1)
        for number, ((split, source), group) in enumerate(held.groupby(["split", "source"])):
            if number % shards != shard:
                continue
            group = group.sample(min(len(group), args.per_source), random_state=1)
            raws = [as_raw(s, sub, b, r) for s, sub, b, r in zip(group["sender"], group["subject"], group["body"], group["receiver"])]
            with ThreadPoolExecutor(5) as pool:
                results = list(pool.map(engine.analyze, raws))
            out.append(metrics(f"{split}/{source}", group["label"].tolist(), results))
            for (_, row), r in zip(group.iterrows(), results):
                if (r["verdict"] != "safe") != bool(row["label"]):
                    misses.append({"set": f"{split}/{source}", "label": int(row["label"]), "score": r["score"], "text_p": r["text_probability"],
                                   "signals": [s["id"] for s in r["signals"][:5]], "sender": row["sender"][:80], "subject": row["subject"][:100], "body": row["body"][:300]})
        (ROOT / "eval" / (f"misses.{shard}.json" if args.shard else "misses.json")).write_text(json.dumps(misses, indent=1), encoding="utf-8")
        print(f"{len(misses)} misclassified rows written to eval/misses.json")

    name = "results_rules_only.json" if args.no_text_model else "results.json"
    if args.shard:
        name = name.replace(".json", f".{args.shard.split('/')[0]}.json")
    (ROOT / "eval" / name).write_text(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
