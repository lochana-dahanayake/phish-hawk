"""Average the weights of the original and the refined language model.

Fine-tuning on new material makes a model forget some of the old. A weighted average of the two
checkpoints usually keeps the strengths of both. The mix is chosen on validation rows only; the
held-out and external test sets are never looked at here.

    python train/blend.py                    # prints a table for several mixes
    python train/blend.py --save 0.6         # writes models/text_blend
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from sklearn.metrics import roc_auc_score
from transformers import AutoModelForSequenceClassification, AutoTokenizer

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / "data", ROOT / "train", ROOT / "eval"):
    sys.path.insert(0, str(p))

import train_text  # noqa: E402
from phishhawk.parsing import model_text  # noqa: E402
from refine_text import RAW, text_of  # noqa: E402
from synth_gaps import generate_gaps  # noqa: E402
from train_text import predict  # noqa: E402


def validation() -> pd.DataFrame:
    df = pd.read_parquet(ROOT / "data" / "dataset.parquet", columns=["text", "label", "source", "split"])
    val = df[df["split"] == "val"]
    parts = [val[val["source"] == s].sample(min(n, int((val["source"] == s).sum())), random_state=3)[["text", "label", "source"]]
             for s, n in (("nazario", 90), ("llm_gpt", 110), ("ceas08", 70), ("trec07", 70), ("spamassassin", 90))]
    d = pd.read_json(RAW / "DaveyD347__synthetic-phishing-emails" / "data" / "validation.jsonl", lines=True).groupby("template_id").sample(17, random_state=3)
    parts.append(pd.DataFrame({"text": d["text"].map(text_of), "label": d["label"], "source": "daveyd_val"}))
    gaps = generate_gaps(100, seed=99)
    parts.append(pd.DataFrame({"text": [model_text(r["subject"], r["body"]) for r in gaps], "label": [r["label"] for r in gaps], "source": "gaps"}))
    return pd.concat(parts, ignore_index=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--a", default=str(ROOT / "models" / "text"))
    ap.add_argument("--b", default=str(ROOT / "models" / "text_v2"))
    ap.add_argument("--mix", type=float, nargs="*", default=[0.0, 0.3, 0.45, 0.6, 0.75, 1.0], help="share of the refined model")
    ap.add_argument("--save", type=float)
    ap.add_argument("--out", default=str(ROOT / "models" / "text_blend"))
    args = ap.parse_args()

    a = AutoModelForSequenceClassification.from_pretrained(args.a).state_dict()
    model = AutoModelForSequenceClassification.from_pretrained(args.b)
    b = {k: v.clone() for k, v in model.state_dict().items()}
    tok = AutoTokenizer.from_pretrained(args.a)
    train_text.PAD = tok.pad_token_id

    def mix(share):
        model.load_state_dict({k: (1 - share) * a[k] + share * b[k] if b[k].is_floating_point() else b[k] for k in b})

    if args.save is not None:
        mix(args.save)
        model.save_pretrained(args.out)
        tok.save_pretrained(args.out)
        print("saved", args.out)
        return
    rows = validation()
    enc, y = tok(rows["text"].tolist(), truncation=True, max_length=224), rows["label"].to_numpy()
    for share in args.mix:
        mix(share)
        p = predict(model, enc, torch.device("cpu"), 24)
        cells = []
        for source, idx in rows.groupby("source").indices.items():
            hit = (p[idx] >= 0.5)
            pos, neg = y[idx] == 1, y[idx] == 0
            cells.append(f"{source} {hit[pos].mean():.2f}/{hit[neg].mean():.2f}")
        balanced = np.mean([((p[i] >= 0.5) == (y[i] == 1)).mean() for i in rows.groupby("source").indices.values()])
        print(f"mix {share:.2f}  mean accuracy {balanced:.4f}  auc {roc_auc_score(y, p):.4f}  caught/false alarms: " + "  ".join(cells), flush=True)


if __name__ == "__main__":
    main()
