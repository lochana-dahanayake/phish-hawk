"""Lexical URL classifier: character n-grams of the URL -> probability it is a phishing URL.

It only looks at how the URL is *written* (no network access), so it is one piece of
evidence among several, never a verdict on its own.

The model is a logistic regression over hashed n-grams. scikit-learn trains it, but needs about 130 MB of
memory just to be loaded, so small servers use PlainUrlModel: the same sum, from the exported weights.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path

import numpy as np

MODEL_PATH = Path(__file__).resolve().parents[1] / "models" / "url_model.joblib"
WEIGHTS_PATH = MODEL_PATH.with_name("url_weights.npz")   # written by train/export_url.py
N_FEATURES = 2 ** 20
NGRAMS = (1, 4)


def normalise_url(url: str) -> str:
    url = url.strip().lower()
    url = re.sub(r"^[a-z]+://", "", url)
    url = re.sub(r"^www\.", "", url)
    return url.rstrip("/")[:300]


def make_vectorizer():
    from sklearn.feature_extraction.text import HashingVectorizer

    # Stateless, so nothing but the classifier weights needs saving.
    return HashingVectorizer(analyzer="char", ngram_range=NGRAMS, n_features=N_FEATURES,
                             alternate_sign=False, norm="l2", lowercase=False)


class SklearnUrlModel:
    def __init__(self, path: Path = MODEL_PATH):
        import joblib

        self.clf = joblib.load(path)
        self.vec = make_vectorizer()

    def predict(self, urls: list[str]) -> list[float]:
        if not urls:
            return []
        return self.clf.predict_proba(self.vec.transform([normalise_url(u) for u in urls]))[:, 1].tolist()


def _murmur3(data: bytes) -> int:
    """MurmurHash3 (32 bit, seed 0), the hash HashingVectorizer uses."""
    h, whole = 0, len(data) & ~3
    for i in range(0, len(data), 4):
        k = int.from_bytes(data[i:i + 4], "little") * 0xCC9E2D51 & 0xFFFFFFFF
        h ^= ((k << 15 | k >> 17) & 0xFFFFFFFF) * 0x1B873593 & 0xFFFFFFFF
        if i < whole:
            h = ((h << 13 | h >> 19) & 0xFFFFFFFF) * 5 + 0xE6546B64 & 0xFFFFFFFF
    h ^= len(data)
    h = (h ^ h >> 16) * 0x85EBCA6B & 0xFFFFFFFF
    h = (h ^ h >> 13) * 0xC2B2AE35 & 0xFFFFFFFF
    return h ^ h >> 16


class PlainUrlModel:
    def __init__(self, path: Path = WEIGHTS_PATH):
        with np.load(path) as saved:   # plain arrays: numpy refuses pickled content by default
            self.weights, self.bias = saved["weights"], float(saved["bias"])

    def _one(self, url: str) -> float:
        text = re.sub(r"\s\s+", " ", normalise_url(url))
        counts: Counter[int] = Counter()
        for n in range(NGRAMS[0], NGRAMS[1] + 1):
            for gram, times in Counter(text[i:i + n] for i in range(len(text) - n + 1)).items():
                h = _murmur3(gram.encode("utf-8"))
                counts[(h if h < 2 ** 31 else 2 ** 32 - h) % N_FEATURES] += times
        norm = math.sqrt(sum(c * c for c in counts.values())) or 1.0
        z = self.bias + sum(float(self.weights[i]) * c for i, c in counts.items()) / norm
        return 1 / (1 + math.exp(-max(-700.0, min(700.0, z))))

    def predict(self, urls: list[str]) -> list[float]:
        return [self._one(u) for u in urls]


def UrlModel():
    return PlainUrlModel() if WEIGHTS_PATH.exists() else SklearnUrlModel()
