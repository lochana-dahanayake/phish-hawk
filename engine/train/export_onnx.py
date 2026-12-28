"""Export a trained checkpoint to a small, fast 8-bit ONNX model for serving.

    python train/export_onnx.py [--src models/text_v2]     -> models/text_onnx/
Refuses to finish if the exported model disagrees with the original on real held-out emails.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from onnxruntime.quantization import QuantType, quantize_dynamic
from transformers import AutoModelForSequenceClassification, AutoTokenizer

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from phishhawk.text_model import OnnxTextModel, TorchTextModel  # noqa: E402


class Logits(torch.nn.Module):
    def __init__(self, model):
        super().__init__()
        self.model = model

    def forward(self, input_ids, attention_mask):
        return self.model(input_ids=input_ids, attention_mask=attention_mask).logits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default=str(ROOT / "models" / "text_v2"))
    ap.add_argument("--out", default=str(ROOT / "models" / "text_onnx"))
    ap.add_argument("--check", type=int, default=200, help="held-out emails used to compare the two models")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    tok = AutoTokenizer.from_pretrained(args.src)
    model = AutoModelForSequenceClassification.from_pretrained(args.src, attn_implementation="eager").eval()
    enc = tok(["Hello there", "A slightly longer example sentence"], padding=True, return_tensors="pt")
    full = out / "full.onnx"
    axes = {0: "batch", 1: "tokens"}
    torch.onnx.export(Logits(model), (enc["input_ids"], enc["attention_mask"]), str(full), input_names=["input_ids", "attention_mask"], output_names=["logits"],
                      dynamic_axes={"input_ids": axes, "attention_mask": axes, "logits": {0: "batch"}}, opset_version=17)
    quantize_dynamic(str(full), str(out / "model.onnx"), weight_type=QuantType.QInt8, per_channel=True)
    full.unlink()
    shutil.copy(Path(args.src) / "tokenizer.json", out / "tokenizer.json")

    df = pd.read_parquet(ROOT / "data" / "dataset.parquet", columns=["text", "split"])
    texts = [t[:1300] for t in df.loc[df["split"] == "test", "text"].sample(args.check, random_state=2)]
    a, b = np.array(TorchTextModel(Path(args.src)).predict(texts, 16)), np.array(OnnxTextModel(out).predict(texts))
    agree, drift = float(((a >= 0.5) == (b >= 0.5)).mean()), float(np.abs(a - b).mean())
    info = {"source": Path(args.src).name, "size_mb": round((out / "model.onnx").stat().st_size / 1e6, 1), "checked_on": args.check, "same_decision": round(agree, 4), "mean_difference": round(drift, 4)}
    (out / "export.json").write_text(json.dumps(info, indent=2))
    print(info)
    if agree < 0.985:
        sys.exit("The 8-bit model disagrees with the original too often; not safe to use.")


if __name__ == "__main__":
    main()
