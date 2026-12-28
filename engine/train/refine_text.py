"""Teach the existing language model the gaps found by eval/external.py, without retraining it from scratch.

Continues from models/text with a small targeted set mixed with a replay sample of the original
training data (so nothing already learned is lost). The lower layers stay frozen, which makes this
practical on a CPU: about 15-25 minutes on a laptop, against roughly 8 hours per epoch for a full run.

    python train/refine_text.py                 # models/text -> models/text_v2
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer, get_linear_schedule_with_warmup

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / "data", ROOT / "train", ROOT / "eval"):
    sys.path.insert(0, str(p))

import train_text  # noqa: E402
from phishhawk.parsing import model_text, parse_email  # noqa: E402
from phishhawk.signals import P_CREDENTIAL, P_THREAT  # noqa: E402
from synth_gaps import generate_gaps  # noqa: E402
from train_text import batches, predict, report  # noqa: E402

RAW = ROOT / "data" / "raw"
SEED = 13


def text_of(raw: str) -> str:
    e = parse_email(raw)
    return model_text(e.subject, e.body_text)


def new_rows() -> pd.DataFrame:
    parts = []

    def add(texts, labels, source):
        parts.append(pd.DataFrame({"text": list(texts), "label": [int(v) for v in labels], "source": source}))

    gaps = generate_gaps(3400)
    add([model_text(r["subject"], r["body"]) for r in gaps], [r["label"] for r in gaps], "gaps")

    # Only the train templates: this dataset keeps its test templates disjoint, and eval/external.py uses those.
    d = pd.read_json(RAW / "DaveyD347__synthetic-phishing-emails" / "data" / "train.jsonl", lines=True)
    d = d.groupby("template_id").sample(45, random_state=SEED)
    add(d["text"].map(text_of), d["label"], "daveyd")

    d = pd.read_json(RAW / "imnim__multiclass-email-classification" / "email_dataset.json")
    d = d.sample(700, random_state=SEED)
    add([model_text(s, b) for s, b in zip(d["subject"], d["body"])], [0] * len(d), "imnim")

    d = pd.read_json(RAW / "Tamarillo__agent-phishing-scam-2026" / "data" / "train.jsonl", lines=True)
    d = d[d["modality"] == "email"].copy()
    # Some rows labelled benign ask the reader to confirm bank details through a link. In a mailbox that
    # is what phishing looks like, so those labels are not used.
    risky = d["text"].map(lambda t: bool(P_CREDENTIAL.search(t) or P_THREAT.search(t)))
    d = d[~((d["label"] == 0) & risky)]
    texts = d["text"].map(text_of)
    # Long rows carry the payload at the end: train on that window, which is how the engine reads them.
    texts = [t[-1100:] if s.startswith("long_context") else t for t, s in zip(texts, d["stratum"])]
    add(texts, d["label"], "tamarillo")
    return pd.concat(parts, ignore_index=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--epochs", type=int, default=1)
    ap.add_argument("--replay", type=int, default=1800)
    ap.add_argument("--focus", nargs="*", default=[], metavar="SOURCE=N", help="extra replay rows per class from a source, e.g. nazario=900")
    ap.add_argument("--new-share", type=float, default=1.0, help="fraction of the new material to use")
    ap.add_argument("--batch", type=int, default=16)
    ap.add_argument("--lr", type=float, default=3e-5)
    ap.add_argument("--max-len", type=int, default=224)
    ap.add_argument("--freeze", type=int, default=3, help="how many of the 6 layers stay frozen")
    ap.add_argument("--threads", type=int, default=6)
    ap.add_argument("--base", default=str(ROOT / "models" / "text"))
    ap.add_argument("--out", default=str(ROOT / "models" / "text_v2"))
    args = ap.parse_args()

    torch.set_num_threads(args.threads)
    torch.manual_seed(SEED)
    rng = np.random.default_rng(SEED)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    df = pd.read_parquet(ROOT / "data" / "dataset.parquet")
    old = df[df["split"] == "train"]
    replay = old.groupby(["source", "label"], group_keys=False).sample(frac=min(1.0, args.replay / len(old)), random_state=SEED)[["text", "label", "source"]]
    for item in args.focus:
        source, count = item.split("=")
        for _, group in old[old["source"] == source].groupby("label"):
            replay = pd.concat([replay, group.sample(min(int(count), len(group)), random_state=SEED)[["text", "label", "source"]]])
    fresh = new_rows().sample(frac=args.new_share, random_state=SEED)
    train = pd.concat([fresh, replay], ignore_index=True).drop_duplicates("text")
    print(train.groupby(["source", "label"]).size().unstack(fill_value=0), len(train), flush=True)
    val = pd.concat([df[df["split"] == "val"].sample(400, random_state=SEED)[["text", "label"]],
                     pd.DataFrame([{"text": model_text(r["subject"], r["body"]), "label": r["label"]} for r in generate_gaps(200, seed=99)])], ignore_index=True)

    tok = AutoTokenizer.from_pretrained(args.base)
    train_text.PAD = tok.pad_token_id
    model = AutoModelForSequenceClassification.from_pretrained(args.base).to(device)
    for module in [model.roberta.embeddings, *model.roberta.encoder.layer[: args.freeze]]:
        module.requires_grad_(False)

    enc = lambda texts: tok(list(texts), truncation=True, max_length=args.max_len)  # noqa: E731
    x, y = enc(train["text"]), train["label"].to_numpy()
    xv, yv = enc(val["text"]), val["label"].to_numpy()
    report("before", yv, predict(model, xv, device, 32))

    params = [p for p in model.parameters() if p.requires_grad]
    opt = torch.optim.AdamW(params, lr=args.lr, weight_decay=0.01)
    steps = args.epochs * (len(train) // args.batch + 1)
    sched = get_linear_schedule_with_warmup(opt, int(0.06 * steps), steps)
    loss_fn = torch.nn.CrossEntropyLoss(label_smoothing=0.05)
    history, start = [], time.time()
    for epoch in range(args.epochs):
        model.train()
        total = 0.0
        for step, (_, ids, mask, labels) in enumerate(batches(x, y, args.batch, True, rng)):
            loss = loss_fn(model(input_ids=ids.to(device), attention_mask=mask.to(device)).logits, labels.to(device))
            opt.zero_grad(set_to_none=True)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(params, 1.0)
            opt.step()
            sched.step()
            total += loss.item()
            if step % 25 == 0:
                print(f"epoch {epoch + 1} step {step}/{steps // args.epochs} loss {total / (step + 1):.4f} ({time.time() - start:.0f}s)", flush=True)
        history.append(report(f"after epoch {epoch + 1}", yv, predict(model, xv, device, 32)))
        model.save_pretrained(args.out)
        tok.save_pretrained(args.out)
    Path(args.out, "refine.json").write_text(json.dumps({"base": Path(args.base).name, "rows": train.groupby("source").size().to_dict(), "args": {k: v for k, v in vars(args).items() if k not in ("base", "out")},
                                                         "validation": history}, indent=2))


if __name__ == "__main__":
    main()
