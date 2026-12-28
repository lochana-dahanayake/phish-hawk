"""The fine-tuned transformer that judges an email's wording.

Served with ONNX Runtime from an 8-bit model: PyTorch is only needed for training. If no exported
model exists yet, the PyTorch checkpoint is used instead.
"""
from __future__ import annotations

import os
from pathlib import Path

import numpy as np

MODELS = Path(__file__).resolve().parents[1] / "models"
ONNX_DIR = MODELS / "text_onnx"
MODEL_DIR = MODELS / "text"
MAX_LEN = 320


def _softmax_positive(logits: np.ndarray) -> list[float]:
    z = logits - logits.max(axis=-1, keepdims=True)
    e = np.exp(z)
    return (e[:, 1] / e.sum(axis=-1)).tolist()


class OnnxTextModel:
    def __init__(self, path: Path = ONNX_DIR, threads: int | None = None):
        import onnxruntime as ort
        from tokenizers import Tokenizer

        self.tokenizer = Tokenizer.from_file(str(path / "tokenizer.json"))
        self.tokenizer.enable_truncation(MAX_LEN)
        pad = self.tokenizer.token_to_id("<pad>")
        self.tokenizer.enable_padding(pad_id=pad, pad_token="<pad>")
        options = ort.SessionOptions()
        # Small servers: free memory after each run. Slightly slower, same answers.
        low_memory = os.environ.get("PHISHHAWK_LOW_MEMORY", "0") == "1"
        options.enable_cpu_mem_arena = options.enable_mem_pattern = not low_memory
        options.intra_op_num_threads = threads or int(os.environ.get("PHISHHAWK_THREADS", min(4, os.cpu_count() or 1)))
        self.session = ort.InferenceSession(str(path / "model.onnx"), options, providers=["CPUExecutionProvider"])

    def predict(self, texts: list[str]) -> list[float]:
        """Probability (0..1) that each text is phishing / scam."""
        probs: list[float] = []
        # One at a time: the 8-bit model scales its numbers per batch, so a text's score would
        # otherwise depend on which other texts happened to be read with it.
        for text in texts:
            batch = [self.tokenizer.encode(text)]
            ids = np.array([b.ids for b in batch], dtype=np.int64)
            mask = np.array([b.attention_mask for b in batch], dtype=np.int64)
            probs += _softmax_positive(self.session.run(None, {"input_ids": ids, "attention_mask": mask})[0])
        return probs


class TorchTextModel:
    def __init__(self, path: Path = MODEL_DIR, device: str | None = None):
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self.torch = torch
        self.device = torch.device(device or ("cuda" if torch.cuda.is_available() else "cpu"))
        self.tokenizer = AutoTokenizer.from_pretrained(path)
        self.model = AutoModelForSequenceClassification.from_pretrained(path).to(self.device).eval()

    def predict(self, texts: list[str], batch_size: int = 32) -> list[float]:
        probs: list[float] = []
        with self.torch.no_grad():
            for i in range(0, len(texts), batch_size):
                enc = self.tokenizer(texts[i:i + batch_size], truncation=True, max_length=MAX_LEN, padding=True, return_tensors="pt").to(self.device)
                probs += _softmax_positive(self.model(**enc).logits.float().cpu().numpy())
        return probs


def TextModel():
    return OnnxTextModel() if (ONNX_DIR / "model.onnx").exists() else TorchTextModel()
