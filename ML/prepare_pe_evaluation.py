"""Analyze selected PE holdout files and export records for PE evaluation.

The source binaries are read as data only and are never executed. Per-sample
reports omit the analyzer's large strings sample and unrelated resource detail.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "malware_detection"))
from analyze import DEFAULT_MAX_BYTES, analyze_file  # noqa: E402


REPORT_FIELDS = (
    "schema_version", "filename", "file_size", "sha256", "yara", "hash_reputation",
    "pe", "sections", "parser_warnings", "imports", "delay_imports", "strings", "summary",
)


def compact_report(report: dict[str, Any]) -> dict[str, Any]:
    result = {key: report[key] for key in REPORT_FIELDS if key in report and key != "strings"}
    strings = report.get("strings")
    count = strings.get("count") if isinstance(strings, dict) else None
    if type(count) is not int:
        count = report.get("summary", {}).get("string_count")
    if type(count) is int and count >= 0:
        result["strings"] = {"count": count}
    return result


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--subset-dir", type=Path, default=ROOT / "ML training data/pe-holdout")
    parser.add_argument("--max-bytes", type=int, default=300 * 1024 * 1024)
    parser.add_argument("--yara-timeout", type=int, default=5)
    args = parser.parse_args()
    subset_dir = args.subset_dir.resolve()
    manifest = subset_dir / "manifest.csv"
    report_root = subset_dir / "reports"
    failures_path = subset_dir / "analysis-failures.jsonl"
    if args.max_bytes <= 0:
        parser.error("--max-bytes must be positive")

    try:
        with manifest.open(newline="", encoding="utf-8") as stream:
            rows = list(csv.DictReader(stream))
        if not rows:
            raise ValueError("selection manifest contains no PE records")
        expected_counts: dict[tuple[str, int], int] = {}
        for row in rows:
            key = (row["split"], int(row["label"]))
            expected_counts[key] = expected_counts.get(key, 0) + 1
        if not all((split, label) in expected_counts for split in ("validation", "test") for label in (0, 1)):
            raise ValueError("manifest must contain benign and malicious records in validation and test")

        records_by_split: dict[str, list[dict[str, Any]]] = {"validation": [], "test": []}
        failures = []
        for index, row in enumerate(rows, start=1):
            split = row["split"]
            label = int(row["label"])
            expected_sha256 = row["sample_sha256"].lower()
            sample_path = subset_dir / row["sample_local_path"]
            report_path = report_root / split / f"{expected_sha256}.json"
            report_path.parent.mkdir(parents=True, exist_ok=True)
            try:
                if report_path.is_file():
                    record = json.loads(report_path.read_text(encoding="utf-8"))
                    report = record.get("report", {})
                    if (record.get("label") == label and record.get("sha256") == expected_sha256
                            and report.get("sha256") == expected_sha256):
                        if "strings" not in report:
                            # Older interrupted preparations retained the same
                            # count in summary but omitted the extractor field.
                            report["strings"] = {"count": report["summary"]["string_count"]}
                            report_path.write_text(json.dumps(record, separators=(",", ":")) + "\n",
                                                   encoding="utf-8")
                        records_by_split[split].append(record)
                        if index % 25 == 0:
                            print(f"analyzed/reused {index}/{len(rows)}", flush=True)
                        continue
                if sha256_file(sample_path) != expected_sha256:
                    raise ValueError("sample SHA-256 does not match the selection manifest")
                raw_report = analyze_file(sample_path, max_bytes=args.max_bytes,
                                          yara_timeout=args.yara_timeout)
                if raw_report.get("sha256") != expected_sha256:
                    raise ValueError("analyzer SHA-256 does not match the selection manifest")
                record = {
                    "modality": "pe", "label": label, "sha256": expected_sha256,
                    "report": compact_report(raw_report),
                }
                temporary = report_path.with_suffix(".json.part")
                temporary.write_text(json.dumps(record, separators=(",", ":")) + "\n", encoding="utf-8")
                temporary.replace(report_path)
                records_by_split[split].append(record)
            except Exception as exc:
                failures.append({"index": index, "sha256": expected_sha256,
                                 "sample_path": str(sample_path), "error": f"{type(exc).__name__}: {exc}"})
                print(f"failed {index}/{len(rows)} {expected_sha256}: {exc}", file=sys.stderr, flush=True)
            if index % 25 == 0:
                print(f"analyzed {index}/{len(rows)}", flush=True)

        failures_path.write_text("".join(json.dumps(item) + "\n" for item in failures), encoding="utf-8")
        for split, records in records_by_split.items():
            expected = sum(count for (partition, _label), count in expected_counts.items()
                           if partition == split)
            if len(records) != expected:
                raise ValueError(f"{split}: prepared {len(records)} valid PE records; expected {expected}. "
                                 f"See {failures_path}")
            out = subset_dir / f"{split}.json"
            temporary = out.with_suffix(".json.part")
            temporary.write_text(json.dumps(records, separators=(",", ":")) + "\n", encoding="utf-8")
            temporary.replace(out)
        print(json.dumps({
            "reports": sum(map(len, records_by_split.values())),
            "validation_records": len(records_by_split["validation"]),
            "test_records": len(records_by_split["test"]),
            "counts_by_split_and_label": {
                f"{split}_{label}": sum(row["split"] == split and int(row["label"]) == label
                                         for row in rows)
                for split in ("validation", "test") for label in (0, 1)
            },
            "failures": len(failures), "reports_dir": str(report_root),
        }, indent=2))
    except (OSError, csv.Error, json.JSONDecodeError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
