"""Merge the public corpora and the synthetic set into one clean, de-duplicated dataset.

Output: data/dataset.parquet with columns
    text    - exactly what the language model sees (phishhawk.parsing.model_text)
    label   - 1 = phishing / scam / spam, 0 = legitimate
    source  - where the row came from
    split   - train | val | test | ood   (ood = sources/time ranges never trained on)
    sender, receiver, subject, body - kept so the full pipeline can be evaluated on the same rows

Run: python train/build_dataset.py
"""
from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "data"))

from phishhawk.parsing import clean_whitespace, html_to_text, looks_like_html, model_text  # noqa: E402
from synth import generate  # noqa: E402

RAW = ROOT / "data" / "raw"
AURA = RAW / "kudzaiprichard__aura-phishing-email-corpus"
CAP_PER_CLASS = 12000          # per source, so 2000s spam does not swamp everything else
SEED = 13
GPT_HEADER = re.compile(
    r"^\s*Subject:\s*(?P<subject>.*?)\s+From:\s*(?P<sender>[^<>\n]*?<[^<>\s]+@[^<>\s]+>|\S+@\S+)\s*"
    r"(?:To:\s*(?:[^<>\n]*?<[^<>\s]+@[^<>\s]+>|\S+@\S+)\s*)?(?P<body>.*)$",
    re.DOTALL | re.IGNORECASE,
)


def frame(sender, subject, body, label, source):
    return pd.DataFrame({"sender": sender, "subject": subject, "body": body, "label": label, "source": source})


def load_aura(name: str, source: str) -> pd.DataFrame:
    df = pd.read_csv(AURA / name, on_bad_lines="skip", low_memory=False)
    df = df.dropna(subset=["body", "label"])
    out = frame(df["sender"].fillna(""), df["subject"].fillna(""), df["body"], df["label"].astype(int), source)
    out["date"] = df["date"].astype(str).values
    out["receiver"] = df["receiver"].fillna("").astype(str).values
    return out


def load_all() -> pd.DataFrame:
    parts = [
        load_aura("CEAS_08.csv", "ceas08"),
        load_aura("TREC_07.csv", "trec07"),
        load_aura("SpamAssasin.csv", "spamassassin"),
        load_aura("Nazario_5.csv", "nazario"),      # Nazario phishing + Enron ham
        load_aura("Nigerian_5.csv", "nigerian"),    # 419 fraud + Enron ham
    ]

    gpt = pd.read_csv(RAW / "Dizzzy0x00__LLMGen-Phishing-Email-Dataset" / "GPT_Phishing_Email_dataset.csv")
    rows = []
    for content, label in zip(gpt["content"].astype(str), gpt["label"]):
        m = GPT_HEADER.match(content)
        rows.append((m["sender"], m["subject"], m["body"], int(label)) if m else ("", "", content, int(label)))
    g = pd.DataFrame(rows, columns=["sender", "subject", "body", "label"])
    g["source"] = "llm_gpt"
    parts.append(g)

    dk = pd.read_json(RAW / "darkknight25__phishing_benign_email_dataset" / "phishing and benign email dataset.jsonl", lines=True)
    parts.append(frame(dk["spoofed_sender"], dk["subject"], dk["body"], (dk["label"] == "phishing").astype(int), "darkknight"))

    synth = pd.DataFrame(generate(19000, seed=7))
    synth["source"] = "synthetic"
    parts.append(synth[["sender", "subject", "body", "label", "source"]])

    df = pd.concat(parts, ignore_index=True)
    df["date"] = df.get("date", "").fillna("") if "date" in df else ""
    return df


def clean_body(body: str) -> str:
    body = str(body)
    if looks_like_html(body):
        body = html_to_text(body)[0]
    return clean_whitespace(body)


def main():
    rng = np.random.default_rng(SEED)
    df = load_all()
    print("raw rows:", len(df))

    df["body"] = df["body"].map(clean_body)
    df["subject"] = df["subject"].astype(str).map(clean_whitespace)
    df["sender"] = df["sender"].astype(str)
    df["receiver"] = df["receiver"].fillna("").astype(str) if "receiver" in df else ""
    df["text"] = [model_text(s, b) for s, b in zip(df["subject"], df["body"])]
    df = df[df["body"].str.len().between(20, 60000)]

    # De-duplicate on a normalised prefix: campaigns repeat the same text with tiny changes,
    # and a duplicate straddling train/test would inflate every score.
    key = df["text"].str.lower().str.replace(r"[^a-z]+", "", regex=True).str[:400]
    df["dedupe"] = key.map(lambda k: hashlib.md5(k.encode()).hexdigest())
    df = df.drop_duplicates("dedupe")
    print("after cleaning + dedupe:", len(df))

    # Cap the big, old corpora per class.
    kept = []
    for (source, label), group in df.groupby(["source", "label"]):
        if len(group) > CAP_PER_CLASS and source != "synthetic":
            group = group.sample(CAP_PER_CLASS, random_state=SEED)
        kept.append(group)
    df = pd.concat(kept, ignore_index=True)

    # Splits. Out-of-distribution: a dataset never trained on, plus the newest real phishing.
    year = df["date"].astype(str).str.extract(r"((?:19|20)\d\d)")[0].fillna("0").astype(int)
    df["split"] = "train"
    ood = (df["source"] == "darkknight") | ((df["source"] == "nazario") & (df["label"] == 1) & (year >= 2021))
    df.loc[ood, "split"] = "ood"
    rest = df.index[~ood]
    draw = pd.Series(rng.random(len(rest)), index=rest)
    df.loc[draw.index[draw < 0.10], "split"] = "test"
    df.loc[draw.index[(draw >= 0.10) & (draw < 0.15)], "split"] = "val"

    df = df[["text", "label", "source", "split", "sender", "receiver", "subject", "body"]].sample(frac=1, random_state=SEED)
    out = ROOT / "data" / "dataset.parquet"
    df.to_parquet(out, index=False)
    print(df.groupby(["source", "label"]).size().unstack(fill_value=0))
    print(df.groupby(["split", "label"]).size().unstack(fill_value=0))
    print(f"wrote {len(df)} rows -> {out}")


if __name__ == "__main__":
    main()
