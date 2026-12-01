"""Build an experimental PE training set with prior PortableApps examples.

The 30 PortableApps records come from the earlier validation partition that
identified the source-specific false-positive pattern. That partition is
therefore training data for this experiment and must not be reused for scoring.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def compact(report: dict[str, Any]) -> dict[str, Any]:
    result = {key: value for key, value in report.items() if key != "strings"}
    strings = report.get("strings")
    count = strings.get("count") if isinstance(strings, dict) else None
    if type(count) is int:
        result["strings"] = {"count": count}
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path,
                        default=ROOT / "ML training data/pe-refinement/train.json")
    args = parser.parse_args()
    development_dir = ROOT / "ML training data/development"
    holdout_dir = ROOT / "ML training data/pe-holdout"

    development_manifest = json.loads((development_dir / "manifest.json").read_text())
    records = []
    for entry in development_manifest["records"]:
        report_path = development_dir.parent / entry["static_report_path"]
        report = json.loads(report_path.read_text(encoding="utf-8"))
        digest = entry["sample_sha256"].lower()
        if report.get("sha256", "").lower() != digest:
            raise ValueError(f"development report SHA mismatch: {report_path}")
        records.append({"modality": "pe", "label": int(entry["publisher_label"]),
                        "sha256": digest, "report": compact(report)})

    with (holdout_dir / "manifest.csv").open(newline="", encoding="utf-8") as stream:
        portable_hashes = {
            row["sample_sha256"].lower()
            for row in csv.DictReader(stream)
            if row["split"] == "validation" and row["source_group"] == "PortableApps"
            and row["label"] == "0"
        }
    old_validation = json.loads((holdout_dir / "validation.json").read_text(encoding="utf-8"))
    added = []
    for row in old_validation:
        digest = row.get("sha256", "").lower()
        if digest not in portable_hashes:
            continue
        if int(row["label"]) != 0:
            raise ValueError(f"PortableApps record is not benign: {digest}")
        added.append({"modality": "pe", "label": 0, "sha256": digest,
                      "report": compact(row["report"])})

    expected = len(portable_hashes)
    if len(added) != expected or expected == 0:
        raise ValueError(f"expected {expected} prior PortableApps reports; found {len(added)}")
    existing_hashes = {row["sha256"] for row in records}
    if existing_hashes & {row["sha256"] for row in added}:
        raise ValueError("development and added PortableApps records overlap by SHA-256")
    records.extend(added)
    if len({row["sha256"] for row in records}) != len(records):
        raise ValueError("training records contain duplicate SHA-256 values")

    output = args.out if args.out.is_absolute() else ROOT / args.out
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(records, separators=(",", ":")) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(output), "development_records": len(records) - len(added),
                      "added_portableapps_benign": len(added), "training_records": len(records),
                      "sha256_unique": True}, indent=2))


if __name__ == "__main__":
    main()
