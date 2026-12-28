"""Score the original V2 system (Bi-LSTM on stop-word-stripped text, fed the raw email exactly as
the old Java app sent it) on the same held-out data as eval/evaluate.py, for a before/after table.

Needs the old artifacts phish_hawk_model.pth and vocab.pkl in the project root, plus NLTK stopwords.
    python eval/legacy_baseline.py   ->  eval/results_legacy.json
"""
from __future__ import annotations

import json
import pickle
import re
import sys
from pathlib import Path

import pandas as pd
import torch
import torch.nn as nn
from nltk.corpus import stopwords

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "eval"))

from challenge import load_challenge  # noqa: E402
from evaluate import as_raw  # noqa: E402

STOP = set(stopwords.words("english"))
MAX_LEN = 150


class SpamLSTM(nn.Module):
    def __init__(self, vocab_size):
        super().__init__()
        self.embedding = nn.Embedding(vocab_size, 100, padding_idx=0)
        self.lstm = nn.LSTM(100, 256, num_layers=2, bidirectional=True, batch_first=True)
        self.dropout = nn.Dropout(0.3)
        self.fc = nn.Linear(512, 1)
        self.sigmoid = nn.Sigmoid()

    def forward(self, x):
        _, (hidden, _) = self.lstm(self.embedding(x))
        return self.sigmoid(self.fc(torch.cat((hidden[-2], hidden[-1]), dim=1)))


def main():
    with open(ROOT / "vocab.pkl", "rb") as f:   # the project's own artifact from the original training run
        vocab = pickle.load(f)
    model = SpamLSTM(len(vocab))
    model.load_state_dict(torch.load(ROOT / "phish_hawk_model.pth", map_location="cpu", weights_only=True))
    model.eval()

    def predict(raws):
        rows = []
        for raw in raws:
            words = [w for w in re.sub(r"[^\w\s]", "", raw.lower()).split() if w not in STOP]
            seq = [vocab.get(w, 1) for w in words][:MAX_LEN]
            rows.append(seq + [0] * (MAX_LEN - len(seq)))
        out = []
        with torch.no_grad():
            for i in range(0, len(rows), 256):
                out += (model(torch.tensor(rows[i:i + 256])).squeeze(1) > 0.5).tolist()
        return out

    def row(name, labels, flagged):
        pos, neg = sum(labels), len(labels) - sum(labels)
        r = {"set": name, "n": len(labels),
             "accuracy": round(sum(f == bool(y) for f, y in zip(flagged, labels)) / len(labels), 4),
             "phish_caught": None if not pos else round(sum(f for f, y in zip(flagged, labels) if y) / pos, 4),
             "legit_flagged": None if not neg else round(sum(f for f, y in zip(flagged, labels) if not y) / neg, 4)}
        print(json.dumps(r))
        return r

    out = []
    challenge = load_challenge()
    out.append(row("challenge", [c["label"] for c in challenge], predict([c["raw"] for c in challenge])))
    df = pd.read_parquet(ROOT / "data" / "dataset.parquet")
    held = df[df["split"].isin(["test", "ood"])]
    for (split, source), group in held.groupby(["split", "source"]):
        group = group.sample(min(len(group), 600), random_state=1)
        raws = [as_raw(s, sub, b, r) for s, sub, b, r in zip(group["sender"], group["subject"], group["body"], group["receiver"])]
        out.append(row(f"{split}/{source}", group["label"].tolist(), predict(raws)))
    (ROOT / "eval" / "results_legacy.json").write_text(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
