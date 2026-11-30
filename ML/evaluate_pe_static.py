"""Select a PE static-ML threshold on validation data and evaluate on test data.

Records use the train_static.py JSON shape, for example
{"modality":"pe","label":0,"report":{...}}. Keep train, validation, and
test samples separate; an optional training file enables an explicit SHA audit.
This tool reports model performance, not real-world malware-detection efficacy.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.metrics import (
    accuracy_score, balanced_accuracy_score, confusion_matrix, fbeta_score,
    precision_score, recall_score, roc_auc_score,
)

from config import STATIC_PE_FEATURE_COLUMNS, STATIC_PE_FEATURE_SCHEMA_VERSION
from static_features import extract_pe_features


def read_records(path: Path) -> list[dict[str, Any]]:
    records = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(records, list) or any(not isinstance(row, dict) for row in records):
        raise ValueError(f"{path}: expected an array of record objects")
    return records


def record_sha256(row: dict[str, Any]) -> str | None:
    value = row.get("sha256")
    if value is None and isinstance(row.get("report"), dict):
        value = row["report"].get("sha256")
    if value is None:
        return None
    value = str(value).lower()
    if len(value) != 64 or any(char not in "0123456789abcdef" for char in value):
        raise ValueError("record sha256 must be a 64-character hexadecimal digest")
    return value


def predict_records(model: Any, records: list[dict[str, Any]], partition: str) -> tuple[np.ndarray, np.ndarray]:
    expected = {"modality": "pe", "version": STATIC_PE_FEATURE_SCHEMA_VERSION,
                "columns": list(STATIC_PE_FEATURE_COLUMNS)}
    if getattr(model, "sentinel_static_feature_schema_", None) != expected:
        raise ValueError(f"model schema mismatch; expected {STATIC_PE_FEATURE_SCHEMA_VERSION}")
    labels: list[int] = []
    vectors: list[list[int | float]] = []
    seen: set[str] = set()
    for index, row in enumerate(records):
        if row.get("modality") != "pe" or type(row.get("label")) is not int or row["label"] not in (0, 1):
            raise ValueError(f"{partition} record {index}: expected PE modality and integer label 0 or 1")
        digest = record_sha256(row)
        if digest is not None and digest in seen:
            raise ValueError(f"{partition} contains duplicate SHA-256 {digest}")
        if digest is not None:
            seen.add(digest)
        features = extract_pe_features(row.get("report"))
        labels.append(row["label"])
        vectors.append([features[column] for column in STATIC_PE_FEATURE_COLUMNS])
    if not labels or len(set(labels)) != 2:
        raise ValueError(f"{partition} must contain both benign (0) and malicious (1) records")
    probabilities = model.predict_proba(np.asarray(vectors, dtype=float))[:, list(model.classes_).index(1)]
    return np.asarray(labels, dtype=int), probabilities


def metrics(labels: np.ndarray, probabilities: np.ndarray, threshold: float) -> dict[str, Any]:
    predicted = probabilities >= threshold
    tn, fp, fn, tp = confusion_matrix(labels, predicted, labels=[0, 1]).ravel()
    return {
        "n": int(len(labels)), "benign": int((labels == 0).sum()),
        "malicious": int((labels == 1).sum()), "threshold": round(float(threshold), 6),
        "accuracy": round(float(accuracy_score(labels, predicted)), 6),
        "balanced_accuracy": round(float(balanced_accuracy_score(labels, predicted)), 6),
        "malicious_precision": round(float(precision_score(labels, predicted, zero_division=0)), 6),
        "malicious_recall": round(float(recall_score(labels, predicted, zero_division=0)), 6),
        "malicious_f2": round(float(fbeta_score(labels, predicted, beta=2, zero_division=0)), 6),
        "roc_auc": round(float(roc_auc_score(labels, probabilities)), 6),
        "confusion_matrix_labels_0_benign_1_malicious": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }


def select_threshold(labels: np.ndarray, probabilities: np.ndarray, objective: str) -> float:
    candidates = np.unique(np.concatenate(([0.0, 0.5, 1.0], probabilities)))
    scored = []
    for candidate in candidates:
        predicted = probabilities >= candidate
        score = (balanced_accuracy_score(labels, predicted) if objective == "balanced_accuracy"
                 else fbeta_score(labels, predicted, beta=2, zero_division=0))
        scored.append((float(score), -abs(float(candidate) - 0.5), float(candidate)))
    return max(scored)[2]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--validation-records", type=Path, required=True)
    parser.add_argument("--test-records", type=Path, required=True)
    parser.add_argument("--train-records", type=Path,
                        help="Optional training records for train/validation/test SHA overlap checks")
    parser.add_argument("--objective", choices=("balanced_accuracy", "malicious_f2"),
                        default="balanced_accuracy")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        model = joblib.load(args.model)
        validation = read_records(args.validation_records)
        test = read_records(args.test_records)
        train = read_records(args.train_records) if args.train_records else None
        val_y, val_p = predict_records(model, validation, "validation")
        test_y, test_p = predict_records(model, test, "test")
        threshold = select_threshold(val_y, val_p, args.objective)

        partitions = {"validation": validation, "test": test}
        if train is not None:
            partitions["train"] = train
        digest_sets = {
            name: {digest for row in rows if (digest := record_sha256(row)) is not None}
            for name, rows in partitions.items()
        }
        overlaps: dict[str, int] = {}
        names = list(digest_sets)
        for i, first in enumerate(names):
            for second in names[i + 1:]:
                overlaps[f"{first}:{second}"] = len(digest_sets[first] & digest_sets[second])
        if any(overlaps.values()):
            raise ValueError(f"SHA-256 overlap between evaluation partitions: {overlaps}")
        sha_audit_complete = all(
            len(digest_sets[name]) == len(rows) for name, rows in partitions.items()
        )

        result = {
            "feature_schema_version": STATIC_PE_FEATURE_SCHEMA_VERSION,
            "model": str(args.model),
            "threshold_selection": {
                "partition": "validation", "objective": args.objective,
                "threshold": round(threshold, 6),
                "validation_metrics": metrics(val_y, val_p, threshold),
                "baseline_validation_metrics_at_0_5": metrics(val_y, val_p, 0.5),
            },
            "test_metrics_at_validation_threshold": metrics(test_y, test_p, threshold),
            "test_metrics_at_default_0_5": metrics(test_y, test_p, 0.5),
            "test_used_for_threshold_tuning": False,
            "sha256_overlap_by_partition_pair": overlaps,
            "sha256_overlap_audit_complete": sha_audit_complete,
            "sha256_split_overlap_free": True if sha_audit_complete else None,
            "sha256_records_available": {name: len(values) for name, values in digest_sets.items()},
            "family_grouping_available": False,
            "limitations": [
                "Metrics only describe the supplied labeled partitions and are not a malware probability calibration.",
                "Labels need independent review; SHA separation does not prevent related-family leakage.",
                "Use a newly collected, untouched test partition for fresh efficacy claims.",
            ],
        }
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(result, indent=2))
    except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
