"""Fine-tune a transformer to judge the wording of an email (phishing/scam vs legitimate).

Run: python train/train_text.py [--model distilroberta-base] [--epochs 3]
Writes the model to models/text/ and a metrics report to models/text/metrics.json.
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
from sklearn.metrics import roc_auc_score
from transformers import AutoModelForSequenceClassification, AutoTokenizer, get_linear_schedule_with_warmup

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "eval"))

from challenge import load_challenge  # noqa: E402
from phishhawk.parsing import model_text, parse_email  # noqa: E402

MAX_LEN = 320


def batches(encodings, labels, batch_size, shuffle, rng):
    """Bucket by length so each batch pads to its own longest row (much faster than fixed padding)."""
    order = np.argsort([len(ids) for ids in encodings["input_ids"]], kind="stable")
    chunks = [order[i:i + batch_size] for i in range(0, len(order), batch_size)]
    if shuffle:
        rng.shuffle(chunks)
    for chunk in chunks:
        width = max(len(encodings["input_ids"][i]) for i in chunk)
        ids = np.full((len(chunk), width), PAD, dtype=np.int64)
        mask = np.zeros((len(chunk), width), dtype=np.int64)
        for row, i in enumerate(chunk):
            seq = encodings["input_ids"][i]
            ids[row, :len(seq)] = seq
            mask[row, :len(seq)] = 1
        yield chunk, torch.from_numpy(ids), torch.from_numpy(mask), (torch.tensor(labels[chunk]) if labels is not None else None)


@torch.no_grad()
def predict(model, encodings, device, batch_size=96):
    model.eval()
    probs = np.zeros(len(encodings["input_ids"]), dtype=np.float32)
    for chunk, ids, mask, _ in batches(encodings, None, batch_size, False, None):
        with torch.autocast("cuda", enabled=device.type == "cuda"):
            logits = model(input_ids=ids.to(device), attention_mask=mask.to(device)).logits
        probs[chunk] = torch.softmax(logits.float(), dim=-1)[:, 1].cpu().numpy()
    return probs


def report(name, y, p, threshold=0.5):
    pred = p >= threshold
    tp, fp = int((pred & (y == 1)).sum()), int((pred & (y == 0)).sum())
    fn, tn = int((~pred & (y == 1)).sum()), int((~pred & (y == 0)).sum())
    row = {
        "set": name, "n": int(len(y)), "accuracy": round((tp + tn) / max(1, len(y)), 4),
        "phish_recall": round(tp / max(1, tp + fn), 4) if tp + fn else None,
        "false_positive_rate": round(fp / max(1, fp + tn), 4) if fp + tn else None,
        "auc": round(float(roc_auc_score(y, p)), 4) if 0 < y.sum() < len(y) else None,
    }
    print("  ", row)
    return row


def main():
    global PAD
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="distilroberta-base")
    ap.add_argument("--epochs", type=int, default=3)
    ap.add_argument("--batch", type=int, default=32)
    ap.add_argument("--lr", type=float, default=3e-5)
    ap.add_argument("--out", default=str(ROOT / "models" / "text"))
    args = ap.parse_args()

    torch.manual_seed(13)
    rng = np.random.default_rng(13)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    df = pd.read_parquet(ROOT / "data" / "dataset.parquet")
    tok = AutoTokenizer.from_pretrained(args.model)
    PAD = tok.pad_token_id

    def encode(texts):
        return tok(list(texts), truncation=True, max_length=MAX_LEN)

    sets = {s: df[df["split"] == s].reset_index(drop=True) for s in ("train", "val", "test", "ood")}
    enc = {s: encode(d["text"]) for s, d in sets.items()}
    challenge = load_challenge()
    ch_parsed = [parse_email(c["raw"]) for c in challenge]
    ch_enc = encode([model_text(p.subject, p.body_text) for p in ch_parsed])
    ch_y = np.array([c["label"] for c in challenge])
    print({s: len(d) for s, d in sets.items()}, "device:", device)

    model = AutoModelForSequenceClassification.from_pretrained(args.model, num_labels=2).to(device)
    opt = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    steps = args.epochs * (len(sets["train"]) // args.batch + 1)
    sched = get_linear_schedule_with_warmup(opt, int(0.06 * steps), steps)
    scaler = torch.amp.GradScaler("cuda", enabled=device.type == "cuda")
    loss_fn = torch.nn.CrossEntropyLoss(label_smoothing=0.05)
    y_train = sets["train"]["label"].to_numpy()

    best, history = -1.0, []
    for epoch in range(args.epochs):
        model.train()
        start, running, seen = time.time(), 0.0, 0
        for step, (_, ids, mask, labels) in enumerate(batches(enc["train"], y_train, args.batch, True, rng)):
            with torch.autocast("cuda", enabled=device.type == "cuda"):
                logits = model(input_ids=ids.to(device), attention_mask=mask.to(device)).logits
            loss = loss_fn(logits.float(), labels.to(device))
            opt.zero_grad(set_to_none=True)
            scaler.scale(loss).backward()
            scaler.unscale_(opt)
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            scaler.step(opt)
            scaler.update()
            sched.step()
            running += loss.item()
            seen += 1
            if step % 400 == 0:
                print(f"epoch {epoch + 1} step {step} loss {running / seen:.4f} ({time.time() - start:.0f}s)", flush=True)
        print(f"== epoch {epoch + 1} done in {time.time() - start:.0f}s, mean loss {running / seen:.4f}")
        val = report("val", sets["val"]["label"].to_numpy(), predict(model, enc["val"], device))
        ch = report("challenge(text only)", ch_y, predict(model, ch_enc, device))
        history.append({"epoch": epoch + 1, "val": val, "challenge": ch})
        if val["auc"] > best:
            best = val["auc"]
            model.save_pretrained(args.out)
            tok.save_pretrained(args.out)

    model = AutoModelForSequenceClassification.from_pretrained(args.out).to(device)
    print("== final (best checkpoint)")
    results = [report("val", sets["val"]["label"].to_numpy(), predict(model, enc["val"], device))]
    p_test = predict(model, enc["test"], device)
    results.append(report("test", sets["test"]["label"].to_numpy(), p_test))
    for source, idx in sets["test"].groupby("source").indices.items():
        results.append(report(f"test/{source}", sets["test"]["label"].to_numpy()[idx], p_test[idx]))
    p_ood = predict(model, enc["ood"], device)
    for source, idx in sets["ood"].groupby("source").indices.items():
        results.append(report(f"ood/{source}", sets["ood"]["label"].to_numpy()[idx], p_ood[idx]))
    p_ch = predict(model, ch_enc, device)
    results.append(report("challenge(text only)", ch_y, p_ch))
    for c, p in zip(challenge, p_ch):
        print(f"   {'ok ' if (p >= 0.5) == bool(c['label']) else 'ERR'} {'PHISH' if c['label'] else 'LEGIT'} p={p:.3f} {c['id']}")
    Path(args.out, "metrics.json").write_text(json.dumps(
        {"base_model": args.model, "max_len": MAX_LEN, "history": history, "results": results}, indent=2))


if __name__ == "__main__":
    main()
