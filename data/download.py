"""Download the public datasets used to train Phish-Hawk into data/raw/ (git-ignored).

Downloaded files are untrusted data: they are only ever parsed as CSV/Parquet/JSONL.
"""
from pathlib import Path
from huggingface_hub import hf_hub_download

RAW = Path(__file__).parent / "raw"

# (repo_id, filename)
FILES = [
    ("kudzaiprichard/aura-phishing-email-corpus", "CEAS_08.csv"),
    ("kudzaiprichard/aura-phishing-email-corpus", "Nazario.csv"),
    ("kudzaiprichard/aura-phishing-email-corpus", "Nazario_5.csv"),
    ("kudzaiprichard/aura-phishing-email-corpus", "Nigerian_Fraud.csv"),
    ("kudzaiprichard/aura-phishing-email-corpus", "Nigerian_5.csv"),
    ("kudzaiprichard/aura-phishing-email-corpus", "SpamAssasin.csv"),
    ("kudzaiprichard/aura-phishing-email-corpus", "TREC_07.csv"),
    ("zefang-liu/phishing-email-dataset", "Phishing_Email.csv"),
    ("Dizzzy0x00/LLMGen-Phishing-Email-Dataset", "GPT_Phishing_Email_dataset.csv"),
    ("darkknight25/phishing_benign_email_dataset", "phishing and benign email dataset.jsonl"),
    ("cybersectony/PhishingEmailDetectionv2.0", "data/train-00000-of-00001.parquet"),
    ("cybersectony/PhishingEmailDetectionv2.0", "data/test-00000-of-00001.parquet"),
    ("luongnv89/phishing-email", "332-high-quality.jsonl"),
    ("kmack/Phishing_urls", "data/train-00000-of-00001-d8afc95a165ea87b.parquet"),
    ("kmack/Phishing_urls", "data/test-00000-of-00001-4d6cbda5297196e7.parquet"),
    ("pirocheto/phishing-url", "data/train.parquet"),
    ("pirocheto/phishing-url", "data/test.parquet"),
    # Used by train/refine_text.py
    ("Tamarillo/agent-phishing-scam-2026", "data/train.jsonl"),
    ("Tamarillo/agent-phishing-scam-2026", "data/validation.jsonl"),
    ("imnim/multiclass-email-classification", "email_dataset.json"),
    ("DaveyD347/synthetic-phishing-emails", "data/train.jsonl"),
    # Never trained on, only for eval/external.py
    ("DaveyD347/synthetic-phishing-emails", "data/test.jsonl"),
    ("DaveyD347/synthetic-phishing-emails", "data/challenge.jsonl"),
    ("infosec4tc/phishing-email-detection-synthetic", "phishing_emails_v1.jsonl"),
    ("joohans/korean-phishing-email", "data/email_train.jsonl"),
    ("joohans/korean-phishing-email", "data/email_test.jsonl"),
]


def main():
    for repo, name in FILES:
        target = RAW / repo.replace("/", "__")
        path = hf_hub_download(repo, name, repo_type="dataset", local_dir=target)
        print(f"ok  {repo}/{name} -> {Path(path).stat().st_size / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
