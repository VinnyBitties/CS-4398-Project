"""Verify candidate Authenticode signatures and select balanced benign PE rows."""
from __future__ import annotations

import argparse
import csv
import hashlib
import random
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CORPUS = ROOT / "ML training data/pe-official"
TRAIN_LIMITS = {
    "Microsoft-Sysinternals-Nano": 20,
    "NotepadPlusPlus-8.9.9.1-x64": 6,
    "VideoLAN-VLC-3.0.24-x64": 20,
}
EXPECTED_SIGNER = {
    "Microsoft-Sysinternals-Nano": ("microsoft corporation", "microsoft windows publisher"),
    # The subject encodes '+' as '\\+' in OpenSSL's slash-form output.
    "NotepadPlusPlus-8.9.9.1-x64": ("notepad",),
    "VideoLAN-VLC-3.0.24-x64": ("videolan",),
}


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def signer_subjects(output: str) -> list[str]:
    result = []
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("Subject:"):
            result.append(stripped.removeprefix("Subject:").strip())
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus-dir", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--osslsigncode", type=Path, required=True)
    parser.add_argument("--ca-file", type=Path, required=True,
                        help="PEM trust roots for Authenticode chain validation")
    parser.add_argument("--seed", type=int, default=4398)
    args = parser.parse_args()
    corpus = args.corpus_dir if args.corpus_dir.is_absolute() else ROOT / args.corpus_dir
    manifest = corpus / "manifest.csv"
    with manifest.open(newline="", encoding="utf-8") as stream:
        rows: list[dict[str, Any]] = list(csv.DictReader(stream))

    groups: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        if row["status"] == "candidate":
            groups.setdefault(row["source_group"], []).append(row)
    candidates_to_verify = []
    for group, limit in TRAIN_LIMITS.items():
        candidates = groups.get(group, [])[:]
        random.Random(args.seed + sum(group.encode())).shuffle(candidates)
        candidates_to_verify.extend(candidates[:max(limit, limit * 2)])
    verify_hashes = {row["sample_sha256"] for row in candidates_to_verify}

    verified = []
    for index, row in enumerate(rows, 1):
        if row["status"] != "candidate":
            row["signature_status"] = "not_checked_duplicate"
            row["signer_subject"] = ""
            continue
        if row["sample_sha256"] not in verify_hashes:
            row["signature_status"] = "not_checked_sample_limit"
            row["signer_subject"] = ""
            continue
        path = corpus / row["sample_local_path"]
        if file_sha256(path) != row["sample_sha256"]:
            row["signature_status"] = "rejected_hash_mismatch"
            row["signer_subject"] = ""
            continue
        command = [str(args.osslsigncode), "verify", "-CAfile", str(args.ca_file), "-in", str(path)]
        process = subprocess.run(command, capture_output=True, text=True, timeout=60)
        output = process.stdout + "\n" + process.stderr
        subjects = signer_subjects(output)
        expected = EXPECTED_SIGNER[row["source_group"]]
        signer = next((subject for subject in subjects
                       if any(name in subject.casefold() for name in expected)), "")
        if process.returncode == 0 and "Signature verification: ok" in output and signer:
            row["signature_status"] = "verified"
            row["signer_subject"] = signer
            row["label_basis"] = "official_distribution_and_valid_authenticode_signature"
            verified.append(row)
        else:
            row["signature_status"] = "rejected_signature_or_publisher_mismatch"
            row["signer_subject"] = " | ".join(subjects)
        if index % 50 == 0:
            print(f"verified {index}/{len(rows)} manifest entries", flush=True)

    by_group: dict[str, list[dict[str, Any]]] = {}
    for row in verified:
        by_group.setdefault(row["source_group"], []).append(row)
    selected = []
    for group, limit in TRAIN_LIMITS.items():
        candidates = by_group.get(group, [])
        random.Random(args.seed + sum(group.encode())).shuffle(candidates)
        chosen = candidates[:limit]
        if len(chosen) < limit:
            print(f"warning: {group}: only {len(chosen)} signed files; requested {limit}")
        for row in candidates:
            row["training_selection"] = "selected" if row in chosen else "verified_not_selected"
        selected.extend(chosen)

    selected_hashes = [row["sample_sha256"] for row in selected]
    if len(set(selected_hashes)) != len(selected_hashes):
        raise ValueError("selected training files contain duplicate SHA-256 values")
    fields = list(dict.fromkeys(key for row in rows for key in row))
    with manifest.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    train_manifest = corpus / "train-manifest.csv"
    with train_manifest.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(selected)
    counts = Counter(row["source_group"] for row in verified)
    print("Verified candidate counts:", dict(counts))
    print("Training selection:", dict(Counter(row["source_group"] for row in selected)))


if __name__ == "__main__":
    main()
