"""Assemble the scoped PortableApps PE refinement records and evaluation set."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATA = ROOT / "ML training data/portableapps-official"
ERROR_REVIEW = ROOT / "ML training data/pe-official-evaluation/authenticode-v2-error-review.json"
ERROR_TEST = ROOT / "ML training data/pe-official-evaluation/test.json"
CLAUDE_ADDITIONS = ROOT / "ML training data/pe-official/verified-benign-additions.json"


def read_records(path: Path) -> list[dict[str, Any]]:
    rows = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError(f"{path} must contain a JSON array of records")
    return rows


def validate_rows(rows: list[dict[str, Any]], role: str) -> None:
    for index, row in enumerate(rows):
        report = row.get("report")
        if (row.get("modality") != "pe" or row.get("label") != 0 or
                not isinstance(row.get("sha256"), str) or not isinstance(report, dict) or
                report.get("sha256", "").lower() != row["sha256"].lower()):
            raise ValueError(f"{role} record {index} must be a benign PE row with matching report SHA-256")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA)
    args = parser.parse_args()
    data = args.data_dir if args.data_dir.is_absolute() else ROOT / args.data_dir

    claude = read_records(CLAUDE_ADDITIONS)
    previous_test = read_records(ERROR_TEST)
    review = json.loads(ERROR_REVIEW.read_text(encoding="utf-8"))
    false_positive_hashes = {
        row["sha256"] for row in review.get("errors", [])
        if row.get("label") == 0 and row.get("predicted") == 1
    }
    consumed = [row for row in previous_test if row.get("sha256") in false_positive_hashes]
    if len(false_positive_hashes) != 11 or len(consumed) != 11:
        raise ValueError("Expected the 11 reviewed PortableApps false positives from the prior cohort")
    portableapps = read_records(data / "benign-train.json")
    additions = claude + consumed + portableapps
    validate_rows(additions, "development addition")
    addition_hashes = [row["sha256"].lower() for row in additions]
    if len(set(addition_hashes)) != len(addition_hashes):
        raise ValueError("PortableApps refinement additions contain duplicate hashes")
    (data / "benign-development-additions.json").write_text(
        json.dumps(additions, separators=(",", ":")) + "\n", encoding="utf-8")

    benign_eval = read_records(data / "benign-evaluation.json")
    malicious_eval = read_records(data / "malware-evaluation/malicious-evaluation.json")
    for index, row in enumerate(benign_eval):
        if row.get("modality") != "pe" or row.get("label") != 0:
            raise ValueError(f"benign evaluation row {index} is not a benign PE")
    for index, row in enumerate(malicious_eval):
        if row.get("modality") != "pe" or row.get("label") != 1:
            raise ValueError(f"malicious evaluation row {index} is not a malicious PE")
    evaluation = benign_eval + malicious_eval
    evaluation_hashes = [row.get("sha256", "").lower() for row in evaluation]
    if "" in evaluation_hashes or len(set(evaluation_hashes)) != len(evaluation_hashes):
        raise ValueError("evaluation records require unique SHA-256 values")
    if set(addition_hashes) & set(evaluation_hashes):
        raise ValueError("training additions overlap the new evaluation records")
    (data / "evaluation.json").write_text(
        json.dumps(evaluation, separators=(",", ":")) + "\n", encoding="utf-8")
    print(json.dumps({"development_additions": len(additions),
                      "consumed_prior_errors": len(consumed),
                      "new_official_app_training": len(portableapps),
                      "evaluation_records": len(evaluation),
                      "benign_evaluation": len(benign_eval),
                      "malicious_evaluation": len(malicious_eval),
                      "sha256_train_evaluation_overlap": 0,
                      "output": str(data)}, indent=2))


if __name__ == "__main__":
    main()
