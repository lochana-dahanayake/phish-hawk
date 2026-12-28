"""Fetch the trained models from this project's GitHub release and verify them.

    python download_models.py            # about 93 MB, into models/

Checksums are pinned here because the link model is a pickle, which must never be loaded from an
unverified file.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

import httpx

RELEASE = "https://github.com/lochana-dahanayake/phish-hawk-AI/releases/download/v3.1.0"
FILES = {   # release asset -> (where it goes, sha256)
    "model.onnx": ("text_onnx/model.onnx", "cb90d8fc70625a7ca5c7fb71e6137990d501a242d6cbcc2e725770c803e6863a"),
    "tokenizer.json": ("text_onnx/tokenizer.json", "f8da17d35e2c125bfe3e790a148095d18c60056a78557267702ae04ebf8bd3c4"),
    "url_model.joblib": ("url_model.joblib", "f75a7ef9d1f4c428fd2ce5e50720fd705c9a40a7494c734a67db8cca1dae3ac0"),
}


def sha256(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--to", type=Path, default=Path(__file__).resolve().parent / "models")
    ap.add_argument("--force", action="store_true", help="replace models that differ, such as ones you trained yourself")
    args = ap.parse_args()
    for asset, (place, expected) in FILES.items():
        target = args.to / place
        if target.exists():
            if sha256(target) == expected:
                print(f"ok        {place}")
                continue
            if not args.force:
                print(f"kept      {place} (differs from the release; use --force to replace it)")
                continue
        target.parent.mkdir(parents=True, exist_ok=True)
        partial = target.with_name(target.name + ".part")
        with httpx.stream("GET", f"{RELEASE}/{asset}", follow_redirects=True, timeout=60) as r, partial.open("wb") as f:
            r.raise_for_status()
            for chunk in r.iter_bytes():
                f.write(chunk)
        if sha256(partial) != expected:
            partial.unlink()
            sys.exit(f"{asset} does not match its checksum, so it was discarded.")
        partial.replace(target)
        print(f"fetched   {place}")


if __name__ == "__main__":
    main()
