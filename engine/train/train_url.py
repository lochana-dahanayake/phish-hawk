"""Train the lexical URL classifier on ~640k labelled URLs.

Run: python train/train_url.py   ->  models/url_model.joblib + models/url_metrics.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from phishhawk.url_model import MODEL_PATH, make_vectorizer, normalise_url  # noqa: E402

RAW = ROOT / "data" / "raw"

# Present-day legitimate URLs of the kinds found in real mail (deep links, tokens, tracking
# parameters). The public URL sets are mostly bare homepages, which teaches "long = phishing".
MODERN_LEGIT = [
    "https://github.com/password_reset/4f8a2c19d0e7b3",
    "https://docs.google.com/document/d/1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789/edit?usp=sharing",
    "https://www.amazon.com/gp/your-account/order-details?orderID=113-4429187-9921830",
    "https://accounts.google.com/AccountChooser?continue=https://myaccount.google.com/alert/nt/1730000000",
    "https://www.dropbox.com/scl/fo/a8s7d6f5g4h3/site-visit-photos?rlkey=p0o9i8u7&dl=0",
    "https://www.paypal.com/myaccount/transactions/details/8XK29471LP0338214",
    "https://calendar.google.com/calendar/event?action=RESPOND&eid=NTk4a2",
    "https://www.linkedin.com/comm/psettings/email-unsubscribe",
    "https://dashboard.stripe.com/payouts/po_1QF8a2LkdIwHu7ix",
    "https://www.dhl.com/en/express/tracking.html?AWB=4471982210",
    "https://mail.uniqlo.com/unsubscribe?u=8821",
    "https://newsletter.pragmaticengineer.com/p/the-pulse-118",
]


def load():
    k = RAW / "kmack__Phishing_urls" / "data"
    train = pd.read_parquet(next(k.glob("train-*.parquet")))
    test = pd.read_parquet(next(k.glob("test-*.parquet")))
    p = RAW / "pirocheto__phishing-url" / "data"
    extra = pd.concat([pd.read_parquet(p / "train.parquet"), pd.read_parquet(p / "test.parquet")])
    extra = pd.DataFrame({"text": extra["url"], "label": (extra["status"] == "phishing").astype(int)})
    return train, test, extra


def main():
    train, test, extra = load()
    cut = int(len(extra) * 0.8)
    extra = extra.sample(frac=1, random_state=13)
    fit = pd.concat([train, extra.iloc[:cut]], ignore_index=True).drop_duplicates("text")
    vec = make_vectorizer()
    x = vec.transform(fit["text"].map(normalise_url))
    clf = LogisticRegression(C=4.0, solver="saga", max_iter=60, n_jobs=-1)
    clf.fit(x, fit["label"])

    metrics = {}
    for name, frame in (("kmack_test", test), ("pirocheto_holdout", extra.iloc[cut:])):
        p = clf.predict_proba(vec.transform(frame["text"].map(normalise_url)))[:, 1]
        metrics[name] = {"n": len(frame), "accuracy": round(accuracy_score(frame["label"], p >= 0.5), 4),
                         "auc": round(roc_auc_score(frame["label"], p), 4),
                         "false_positive_rate_at_0.9": round(float(((p >= 0.9) & (frame["label"] == 0)).sum() / max(1, (frame["label"] == 0).sum())), 4),
                         "recall_at_0.9": round(float(((p >= 0.9) & (frame["label"] == 1)).sum() / max(1, (frame["label"] == 1).sum())), 4)}
    p = clf.predict_proba(vec.transform([normalise_url(u) for u in MODERN_LEGIT]))[:, 1]
    metrics["modern_legit_deep_links"] = {"n": len(p), "flagged_at_0.9": int((p >= 0.9).sum()),
                                           "scores": [round(float(v), 3) for v in p]}
    print(json.dumps(metrics, indent=2))
    joblib.dump(clf, MODEL_PATH, compress=3)
    (ROOT / "models" / "url_metrics.json").write_text(json.dumps(metrics, indent=2))
    print("saved", MODEL_PATH, f"{MODEL_PATH.stat().st_size / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
