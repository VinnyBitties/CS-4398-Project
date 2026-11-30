"""Combine the PortableApps-refined set with signed publisher PE records."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-records", type=Path,
                        default=ROOT / "ML training data/pe-refinement/train.json")
    parser.add_argument("--official-records", type=Path,
                        default=ROOT / "ML training data/pe-official/train.json")
    parser.add_argument("--out", type=Path,
                        default=ROOT / "ML training data/pe-official/train.json")
    args = parser.parse_args()
    base_path = args.base_records if args.base_records.is_absolute() else ROOT / args.base_records
    official_path = args.official_records if args.official_records.is_absolute() else ROOT / args.official_records
    output = args.out if args.out.is_absolute() else ROOT / args.out

    base = json.loads(base_path.read_text(encoding="utf-8"))
    official = json.loads(official_path.read_text(encoding="utf-8"))
    if not isinstance(base, list) or not isinstance(official, list):
        raise ValueError("base and official training files must contain JSON arrays")
    for index, row in enumerate(official):
        if row.get("modality") != "pe" or row.get("label") != 0:
            raise ValueError(f"official record {index} is not a benign PE row")
        digest = row.get("sha256", "").lower()
        if row.get("report", {}).get("sha256", "").lower() != digest:
            raise ValueError(f"official record {index} has mismatched report SHA-256")
    base_hashes = {row.get("sha256", "").lower() for row in base}
    official_hashes = {row["sha256"].lower() for row in official}
    if "" in base_hashes or len(base_hashes) != len(base):
        raise ValueError("base training records require unique SHA-256 values")
    if len(official_hashes) != len(official):
        raise ValueError("official training records contain duplicate SHA-256 values")
    overlap = base_hashes & official_hashes
    if overlap:
        raise ValueError(f"official corpus overlaps base training by {len(overlap)} hashes")

    records = base + official
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(records, separators=(",", ":")) + "\n", encoding="utf-8")
    print(json.dumps({"base_records": len(base), "verified_official_benign_records": len(official),
                      "combined_training_records": len(records), "sha256_overlap": 0,
                      "output": str(output)}, indent=2))


if __name__ == "__main__":
    main()
