"""Tune and evaluate static ML thresholds using disjoint data partitions."""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.metrics import (
    accuracy_score, balanced_accuracy_score, confusion_matrix, fbeta_score,
    precision_score, recall_score, roc_auc_score,
)

from config import STATIC_CONTENT_SCHEMA_COLUMNS
from static_features import extract_static_features


def read_records(path: Path) -> list[dict[str, Any]]:
    records = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(records, list) or any(not isinstance(row, dict) for row in records):
        raise ValueError(f"{path}: expected an array of record objects")
    return records


def predict_records(model: Any, records: list[dict[str, Any]]) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    schema = getattr(model, "sentinel_static_feature_schema_", None)
    version = schema.get("version") if isinstance(schema, dict) else None
    columns = STATIC_CONTENT_SCHEMA_COLUMNS.get(version)
    expected = {"modality": "content", "version": version, "columns": list(columns or [])}
    if getattr(model, "sentinel_static_feature_schema_", None) != expected:
        raise ValueError("model schema mismatch or unsupported content schema")
    labels, vectors, formats = [], [], []
    for index, row in enumerate(records):
        if row.get("modality") != "content" or type(row.get("label")) is not int or row["label"] not in (0, 1):
            raise ValueError(f"record {index}: expected content modality and integer label 0 or 1")
        file_type = row.get("file_type")
        features = extract_static_features(file_type, row.get("content_analysis"))
        labels.append(row["label"])
        vectors.append([features[column] for column in columns])
        formats.append(file_type.get("format", "unknown"))
    if not labels or len(set(labels)) != 2:
        raise ValueError("evaluation partition must contain both label classes")
    probabilities = model.predict_proba(np.asarray(vectors, dtype=float))[:, list(model.classes_).index(1)]
    return np.asarray(labels, dtype=int), probabilities, np.asarray(formats, dtype=str)


def metrics(labels: np.ndarray, probabilities: np.ndarray, threshold: float) -> dict[str, Any]:
    predicted = probabilities >= threshold
    tn, fp, fn, tp = confusion_matrix(labels, predicted, labels=[0, 1]).ravel()
    both = len(np.unique(labels)) == 2
    return {
        "n": int(len(labels)), "threshold": round(float(threshold), 6),
        "accuracy": round(float(accuracy_score(labels, predicted)), 6),
        "balanced_accuracy": round(float(balanced_accuracy_score(labels, predicted)), 6) if both else None,
        "malicious_precision": round(float(precision_score(labels, predicted, zero_division=0)), 6),
        "malicious_recall": round(float(recall_score(labels, predicted, zero_division=0)), 6),
        "malicious_f2": round(float(fbeta_score(labels, predicted, beta=2, zero_division=0)), 6),
        "roc_auc": round(float(roc_auc_score(labels, probabilities)), 6) if both else None,
        "confusion_matrix_labels_0_benign_1_malicious": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }


def select_threshold(labels: np.ndarray, probabilities: np.ndarray, objective: str) -> float:
    candidates = np.unique(np.concatenate(([0.0, 0.5, 1.0], probabilities)))
    scored = []
    for candidate in candidates:
        prediction = probabilities >= candidate
        score = (balanced_accuracy_score(labels, prediction) if objective == "balanced_accuracy"
                 else fbeta_score(labels, prediction, beta=2, zero_division=0))
        # Deterministic ties: closest to 0.5, then higher threshold.
        scored.append((float(score), -abs(float(candidate) - 0.5), float(candidate)))
    return max(scored)[2]


def per_format(labels: np.ndarray, probabilities: np.ndarray, formats: np.ndarray,
               threshold: float) -> dict[str, Any]:
    result = {}
    for format_name in sorted(set(formats)):
        selected = formats == format_name
        subset_labels = labels[selected]
        item = metrics(subset_labels, probabilities[selected], threshold)
        item["benign"] = int((subset_labels == 0).sum())
        item["malicious"] = int((subset_labels == 1).sum())
        result[format_name] = item
    return result


def audit_manifest(path: Path) -> dict[str, Any]:
    with path.open(newline="", encoding="utf-8") as source:
        rows = list(csv.DictReader(source))
    by_split: dict[str, set[str]] = {}
    for row in rows:
        by_split.setdefault(row["split"], set()).add(row["sha256"])
    overlaps = {}
    split_names = sorted(by_split)
    for i, first in enumerate(split_names):
        for second in split_names[i + 1:]:
            overlaps[f"{first}:{second}"] = len(by_split[first] & by_split[second])
    return {"records": len(rows), "sha256_overlap_by_split_pair": overlaps,
            "sha256_split_overlap_free": all(value == 0 for value in overlaps.values()),
            "family_grouping_available": False}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--validation-records", type=Path, required=True)
    parser.add_argument("--test-records", type=Path, required=True)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--objective", choices=("balanced_accuracy", "malicious_f2"), default="balanced_accuracy")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        model = joblib.load(args.model)
        model_schema = getattr(model, "sentinel_static_feature_schema_", {})
        val_y, val_p, _ = predict_records(model, read_records(args.validation_records))
        test_y, test_p, test_formats = predict_records(model, read_records(args.test_records))
        threshold = select_threshold(val_y, val_p, args.objective)
        result = {
            "feature_schema_version": model_schema["version"],
            "model": str(args.model),
            "threshold_selection": {"partition": "validation", "objective": args.objective,
                                    "threshold": round(threshold, 6),
                                    "validation_metrics": metrics(val_y, val_p, threshold),
                                    "baseline_validation_metrics_at_0_5": metrics(val_y, val_p, 0.5)},
            "test_metrics_at_validation_threshold": metrics(test_y, test_p, threshold),
            "test_metrics_at_default_0_5": metrics(test_y, test_p, 0.5),
            "test_per_format_at_validation_threshold": per_format(test_y, test_p, test_formats, threshold),
            "test_per_format_at_default_0_5": per_format(test_y, test_p, test_formats, 0.5),
            "test_used_for_threshold_tuning": False,
            "limitations": [
                "Labels come from dataset folder names and were not independently adjudicated.",
                "The archive contains no malware-family labels; splits are SHA-256 deduplicated but not family grouped.",
                "The historical Office corpus does not establish performance on other non-PE formats or current threats.",
                "Per-format metrics on small groups are unstable; use sample counts alongside rates.",
            ],
        }
        if args.manifest:
            result["split_audit"] = audit_manifest(args.manifest)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(result, indent=2))
    except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
