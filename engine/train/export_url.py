"""Save the link model's weights as plain arrays, so a small server can run it without scikit-learn.

    python train/export_url.py     ->  models/url_weights.npz   (used instead of url_model.joblib when present)

Run it again after train_url.py, or delete the file: otherwise the old weights stay in use.
"""
from __future__ import annotations

import sys
from pathlib import Path

import joblib
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from phishhawk.url_model import MODEL_PATH, N_FEATURES, WEIGHTS_PATH  # noqa: E402


def export(to: Path = WEIGHTS_PATH) -> Path:
    clf = joblib.load(MODEL_PATH)
    assert clf.coef_.shape == (1, N_FEATURES) and list(clf.classes_) == [0, 1]
    np.savez(to, weights=clf.coef_[0], bias=clf.intercept_[0])
    return to


if __name__ == "__main__":
    print("wrote", export())
