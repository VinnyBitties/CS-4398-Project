"""Download a fresh PortableApps-focused PE evaluation cohort.

Samples are read for static analysis only and never executed. The experiment
adds previously scored PortableApps validation samples to development, so this
script creates new hash-disjoint validation/test samples from the same pinned
source revision.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import sys
import time
import urllib.error
import zipfile
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any

from download_pe_subset import (
    REPO_ID, REVISION, download_archive, extract_pe,
    load_used_provenance, list_archives, make_record, save_checkpoint,
)


DEFAULT_OUT = Path("ML training data/pe-refinement")
MAX_ARCHIVE_BYTES = 100 * 1024 * 1024
# Fresh targeted evaluation after adding independent, signed publisher samples:
# 20 PortableApps and 20 malware validation records, plus up to 19 PortableApps
# and 26 malware records for test. Duplicate archives may reduce benign counts.
# The diagnostic targets the observed false-positive
# source group; it is not a broad external benchmark.
PLAN = {
    (0, "PortableApps"): {"validation": 20, "test": 19},
    (1, "malware_samples"): {"validation": 20, "test": 26},
}


def source_group(path: str) -> str:
    parts = PurePosixPath(path).parts
    if parts and parts[0] == "malware_samples":
        return "malware_samples"
    return parts[1] if len(parts) > 1 else "unknown"


def candidates_by_group(root: Path, existing_manifest: Path, seed: int) -> dict[tuple[int, str], list[dict[str, Any]]]:
    used_hashes, used_archives = load_used_provenance(root)
    manifests = [existing_manifest,
                 root / "ML training data/pe-refinement/manifest.csv",
                 root / "ML training data/pe-official/manifest.csv",
                 root / "ML training data/pe-official-evaluation/manifest.csv"]
    for manifest in manifests:
        if not manifest.is_file():
            continue
        with manifest.open(newline="", encoding="utf-8") as stream:
            for row in csv.DictReader(stream):
                digest = row.get("sample_sha256", "").lower()
                if digest:
                    used_hashes.add(digest)
                archive = row.get("archive_repo_path", "").lower()
                if archive:
                    used_archives.add(archive)

    result = {}
    for (label, group), _counts in PLAN.items():
        base = "malware_samples" if label == 1 else "benign_samples"
        rows = []
        for item in list_archives(base):
            path = item["path"]
            if source_group(path) != group or int(item["size"]) > MAX_ARCHIVE_BYTES:
                continue
            if path.lower() in used_archives or PurePosixPath(path).stem.lower() in used_hashes:
                continue
            rows.append({
                "path": path, "archive_size": int(item["size"]), "label": label,
                "source_group": group,
            })
        random.Random(seed + label + sum(group.encode("utf-8"))).shuffle(rows)
        needed = sum(_counts.values())
        if len(rows) < needed:
            raise ValueError(f"{group}: only {len(rows)} unused archives under 100 MiB; need {needed}")
        result[(label, group)] = rows
    return result


def write_outputs(out_dir: Path, records: list[dict[str, Any]]) -> None:
    manifest = out_dir / "manifest.csv"
    with manifest.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(records[0]))
        writer.writeheader()
        writer.writerows(records)
    counts = Counter((row["split"], row["label"], row["source_group"]) for row in records)
    summary = {
        "dataset_repo": REPO_ID, "dataset_revision": REVISION,
        "records": len(records), "counts": {
            f"{split}|{label}|{group}": count
            for (split, label, group), count in sorted(counts.items())
        },
        "sha256_unique": len({row["sample_sha256"] for row in records}),
        "limitations": [
            "Same-source evaluation only; labels are source-derived and unverified.",
            "SHA separation does not establish software-group or malware-family independence.",
            "Samples are prepared for static analysis only and must not be executed.",
        ],
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--seed", type=int, default=9448)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    out_dir = args.out_dir if args.out_dir.is_absolute() else root / args.out_dir
    prior_manifest = root / "ML training data/pe-holdout/manifest.csv"
    try:
        candidates = candidates_by_group(root, prior_manifest, args.seed)
        for key, rows in candidates.items():
            label, group = key
            needed = sum(PLAN[key].values())
            print(f"class={label} group={group}: {len(rows)} unused candidates; "
                  f"selecting {needed}; planned compressed bytes="
                  f"{sum(x['archive_size'] for x in rows[:needed]):,}", flush=True)
        if args.dry_run:
            return

        out_dir.mkdir(parents=True, exist_ok=True)
        checkpoint = out_dir / "records.jsonl"
        records = ([json.loads(line) for line in checkpoint.read_text(encoding="utf-8").splitlines() if line]
                   if checkpoint.exists() else [])
        selected_hashes = {row["sample_sha256"] for row in records}
        if len(selected_hashes) != len(records):
            raise ValueError("progress checkpoint has duplicate sample hashes")
        excluded_hashes, _ = load_used_provenance(root)
        for manifest in (prior_manifest,
                         root / "ML training data/pe-refinement/manifest.csv",
                         root / "ML training data/pe-official/manifest.csv",
                         root / "ML training data/pe-official-evaluation/manifest.csv"):
            if manifest.is_file():
                with manifest.open(newline="", encoding="utf-8") as stream:
                    excluded_hashes.update(row.get("sample_sha256", "").lower()
                                           for row in csv.DictReader(stream))
        checkpoint_paths = {row["archive_repo_path"] for row in records}
        audit_path = out_dir / "download-audit.jsonl"

        for key, quotas in PLAN.items():
            label, group = key
            for split, target in quotas.items():
                existing = sum(row["label"] == label and row["source_group"] == group
                               and row["split"] == split for row in records)
                for candidate in candidates[key]:
                    if existing >= target:
                        break
                    if candidate["path"] in checkpoint_paths:
                        continue
                    archive_path = out_dir / "archives" / candidate["path"]
                    sample_class = "benign" if label == 0 else "malware"
                    try:
                        zip_sha = download_archive(candidate, archive_path)
                        sample_path, sha, size, member, encrypted = extract_pe(
                            archive_path, out_dir / "samples" / sample_class
                        )
                        if sha in excluded_hashes or sha in selected_hashes:
                            if sha not in selected_hashes:
                                sample_path.unlink(missing_ok=True)
                            archive_path.unlink(missing_ok=True)
                            audit = {**candidate, "status": "duplicate_skipped", "sample_sha256": sha}
                        else:
                            record = make_record(candidate, archive_path, zip_sha, sample_path,
                                                 sha, size, member, encrypted, split, out_dir)
                            records.append(record)
                            selected_hashes.add(sha)
                            checkpoint_paths.add(candidate["path"])
                            save_checkpoint(checkpoint, records)
                            existing += 1
                            audit = {**candidate, "status": "selected", "sample_sha256": sha}
                            print(f"prepared {split} {group}: {existing}/{target}", flush=True)
                        with audit_path.open("a", encoding="utf-8") as stream:
                            stream.write(json.dumps(audit, sort_keys=True) + "\n")
                    except (OSError, ValueError, zipfile.BadZipFile, urllib.error.URLError) as exc:
                        archive_path.unlink(missing_ok=True)
                        with audit_path.open("a", encoding="utf-8") as stream:
                            stream.write(json.dumps({**candidate, "status": "rejected",
                                                     "reason": str(exc)[:300]}, sort_keys=True) + "\n")
                        print(f"skip {candidate['path']}: {exc}", file=sys.stderr, flush=True)
                        time.sleep(0.1)
                if existing < target:
                    raise RuntimeError(f"{group}/{split}: prepared {existing}/{target}")

        write_outputs(out_dir, records)
        print(json.dumps(json.loads((out_dir / "summary.json").read_text()), indent=2))
    except (OSError, json.JSONDecodeError, urllib.error.URLError, ValueError, RuntimeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
