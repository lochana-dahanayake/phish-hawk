"""Lexical URL classifier: character n-grams of the URL -> probability it is a phishing URL.

It only looks at how the URL is *written* (no network access), so it is one piece of
evidence among several, never a verdict on its own.
"""
from __future__ import annotations

import re
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import HashingVectorizer

MODEL_PATH = Path(__file__).resolve().parents[1] / "models" / "url_model.joblib"


def normalise_url(url: str) -> str:
    url = url.strip().lower()
    url = re.sub(r"^[a-z]+://", "", url)
    url = re.sub(r"^www\.", "", url)
    return url.rstrip("/")[:300]


def make_vectorizer() -> HashingVectorizer:
    # Stateless, so nothing but the classifier weights needs saving.
    return HashingVectorizer(analyzer="char", ngram_range=(1, 4), n_features=2 ** 20,
                             alternate_sign=False, norm="l2", lowercase=False)


class UrlModel:
    def __init__(self, path: Path = MODEL_PATH):
        self.clf = joblib.load(path)
        self.vec = make_vectorizer()

    def predict(self, urls: list[str]) -> list[float]:
        if not urls:
            return []
        return self.clf.predict_proba(self.vec.transform([normalise_url(u) for u in urls]))[:, 1].tolist()
