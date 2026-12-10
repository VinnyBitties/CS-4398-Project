"""Build Sentinel-compatible static content records from a labeled ZIP archive.

Files are read in place; Office documents are not extracted to the filesystem
or executed. Only compact analyzer reports and provenance are written.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ProcessPoolExecutor
import csv
import hashlib
import json
import os
import random
import signal
import sys
import zipfile
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend" / "scripts"))

import content_analyze
from config import STATIC_FEATURE_SCHEMA_VERSION
from static_features import extract_static_features

MAX_FILE_BYTES = content_analyze.MAX_FILE_BYTES
SPLIT_RATIOS = (("train", 0.70), ("validation", 0.15), ("test", 0.15))
_WORKER_ARCHIVE: zipfile.ZipFile | None = None
_FILE_TIMEOUT_SECONDS = 15


class AnalysisTimeout(Exception):
    pass


def _timeout_handler(signum: int, frame: Any) -> None:
    raise AnalysisTimeout("per-file static analysis deadline exceeded")


def _init_worker(archive_path: str) -> None:
    global _WORKER_ARCHIVE
    _WORKER_ARCHIVE = zipfile.ZipFile(archive_path)


def _analyze_member(task: tuple[str, int, int]) -> dict[str, Any]:
    assert _WORKER_ARCHIVE is not None
    member_name, label, expected_size = task
    if expected_size > MAX_FILE_BYTES:
        return {"skip": "over_50_mib"}
    try:
        if hasattr(signal, "SIGALRM"):
            signal.signal(signal.SIGALRM, _timeout_handler)
            signal.alarm(_FILE_TIMEOUT_SECONDS)
        with _WORKER_ARCHIVE.open(member_name) as source:
            data = source.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            return {"skip": "over_50_mib_actual"}
        if len(data) != expected_size:
            return {"skip": "zip_size_mismatch"}
        sha256 = hashlib.sha256(data).hexdigest()
        filename = PurePosixPath(member_name).name
        detected = content_analyze.detect_bytes(data, filename)
        detected["size"] = len(data)
        detected["truncated"] = False
        findings = content_analyze.filename_warnings(filename, detected)
        analyzed, _, _ = content_analyze.analyze_detected(data, detected, filename)
        findings = content_analyze.dedupe(findings + analyzed)
        file_type = {
            "category": detected["category"], "format": detected["format"],
            "extension_mismatch": detected["extension_mismatch"], "truncated": False,
        }
        compact_findings = []
        for item in findings:
            compact = {"id": item["id"], "severity": item["severity"]}
            # Preserve only an aggregate count; don't store strings extracted
            # from macro source in the training corpus.
            if item["id"] in {"macro_autoexec", "macro_suspicious_keywords"}:
                evidence = item.get("evidence")
                if isinstance(evidence, list):
                    compact["evidence_count"] = len(evidence)
            compact_findings.append(compact)
        content_report = {
            "category": detected["category"], "format": detected["format"],
            "risk_level": content_analyze.risk_level(findings),
            "findings": compact_findings,
        }
        features = extract_static_features(file_type, content_report)
        return {
            "sha256": sha256, "label": label, "format": detected["format"],
            "category": detected["category"], "member": member_name, "file_size": len(data),
            "record": {"modality": "content", "label": label, "file_type": file_type,
                       "content_analysis": content_report},
            "feature_digest": hashlib.sha256(json.dumps(features, sort_keys=True).encode()).hexdigest(),
        }
    except AnalysisTimeout:
        return {"skip": "analysis_timeout"}
    except Exception as exc:
        return {"skip": f"analysis_error:{type(exc).__name__}"}
    finally:
        if hasattr(signal, "SIGALRM"):
            signal.alarm(0)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _assign_splits(records: list[dict[str, Any]], seed: int) -> None:
    rng = random.Random(seed)
    strata: dict[tuple[int, str], list[dict[str, Any]]] = defaultdict(list)
    for row in records:
        strata[(row["label"], row["format"])].append(row)
    for rows in strata.values():
        rng.shuffle(rows)
        n = len(rows)
        n_train = max(1, int(n * 0.70))
        n_validation = max(1, int(n * 0.15)) if n >= 10 else int(n * 0.15)
        n_test = n - n_train - n_validation
        if n_test < 0:
            n_validation = max(0, n_validation + n_test)
            n_test = 0
        for index, row in enumerate(rows):
            row["split"] = "train" if index < n_train else "validation" if index < n_train + n_validation else "test"


def read_archive(archive_path: Path, seed: int, limit_per_class: int | None = None,
                 workers: int = 4) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    records_by_sha: dict[str, dict[str, Any]] = {}
    conflicts: set[str] = set()
    skipped: Counter[str] = Counter()
    selected_by_label: Counter[int] = Counter()
    tasks = []
    with zipfile.ZipFile(archive_path) as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            parts = [part.lower() for part in PurePosixPath(info.filename).parts]
            if "benign" in parts:
                label = 0
            elif "malicious" in parts:
                label = 1
            else:
                skipped["outside_labeled_class_folders"] += 1
                continue
            if limit_per_class is not None and selected_by_label[label] >= limit_per_class:
                skipped["pilot_limit"] += 1
                continue
            selected_by_label[label] += 1
            if info.file_size > MAX_FILE_BYTES:
                skipped["over_50_mib"] += 1
                continue
            tasks.append((info.filename, label, info.file_size))

    with ProcessPoolExecutor(max_workers=workers, initializer=_init_worker,
                             initargs=(str(archive_path),)) as pool:
        for completed, result in enumerate(pool.map(_analyze_member, tasks, chunksize=4), start=1):
            if "skip" in result:
                skipped[result["skip"]] += 1
            else:
                sha = result["sha256"]
                if sha in conflicts:
                    skipped["duplicate_label_conflict"] += 1
                elif sha in records_by_sha:
                    if records_by_sha[sha]["label"] != result["label"]:
                        del records_by_sha[sha]
                        conflicts.add(sha)
                        skipped["duplicate_label_conflict"] += 2
                    else:
                        skipped["duplicate_same_label"] += 1
                else:
                    records_by_sha[sha] = result
            if completed % 250 == 0:
                print(f"Analyzed {completed}/{len(tasks)} entries; retained {len(records_by_sha)}",
                      file=sys.stderr, flush=True)
    records = list(records_by_sha.values())
    _assign_splits(records, seed)
    summary = {
        "source_archive": archive_path.name, "source_sha256": _sha256_file(archive_path),
        "feature_schema_version": STATIC_FEATURE_SCHEMA_VERSION,
        "label_source": "dataset folder label; source labels not independently adjudicated",
        "records_analyzed": len(tasks), "records_retained": len(records),
        "conflicting_hashes": len(conflicts),
        "labels": dict(Counter("malicious" if row["label"] else "benign" for row in records)),
        "splits": {split: dict(Counter("malicious" if row["label"] else "benign"
                                      for row in records if row["split"] == split))
                   for split, _ in SPLIT_RATIOS},
        "formats": dict(Counter(row["format"] for row in records)),
        "categories": dict(Counter(row["category"] for row in records)),
        "skipped": dict(skipped),
        "split_method": "deterministic stratified by label and detected format; SHA-256 deduplicated",
        "split_seed": seed,
    }
    return records, summary


def write_outputs(records: list[dict[str, Any]], summary: dict[str, Any], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    fields = ["sha256", "label", "split", "format", "category", "file_size",
              "archive_member", "feature_schema_version", "feature_digest"]
    with (out_dir / "manifest.csv").open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=fields)
        writer.writeheader()
        for row in sorted(records, key=lambda item: item["sha256"]):
            writer.writerow({
                "sha256": row["sha256"], "label": row["label"], "split": row["split"],
                "format": row["format"], "category": row["category"], "file_size": row["file_size"],
                "archive_member": row["member"], "feature_schema_version": STATIC_FEATURE_SCHEMA_VERSION,
                "feature_digest": row["feature_digest"],
            })
    for split, _ in SPLIT_RATIOS:
        payload = [row["record"] for row in records if row["split"] == split]
        (out_dir / f"{split}.json").write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--limit-per-class", type=int)
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()
    try:
        if args.limit_per_class is not None and args.limit_per_class < 1:
            raise ValueError("--limit-per-class must be positive")
        max_workers = min(16, os.cpu_count() or 1)
        if not 1 <= args.workers <= max_workers:
            raise ValueError(f"--workers must be between 1 and {max_workers}")
        records, summary = read_archive(args.archive, args.seed, args.limit_per_class, args.workers)
        if {row["label"] for row in records} != {0, 1}:
            raise ValueError("The retained corpus must contain both label classes")
        write_outputs(records, summary, args.out_dir)
    except (OSError, zipfile.BadZipFile, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
