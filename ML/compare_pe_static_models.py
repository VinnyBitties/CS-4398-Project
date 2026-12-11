"""Compare two PE static models on one fixed-threshold, labeled cohort."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.metrics import (
    accuracy_score, balanced_accuracy_score, confusion_matrix,
    precision_score, recall_score, roc_auc_score,
)

from config import STATIC_PE_FEATURE_COLUMNS, STATIC_PE_FEATURE_SCHEMA_VERSION
from static_features import extract_pe_features


def records(path: Path) -> list[dict[str, Any]]:
    rows = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError(f"{path} must contain a JSON array of records")
    return rows


def hashes(rows: list[dict[str, Any]]) -> set[str]:
    return {str(row.get("sha256", "")).lower() for row in rows if row.get("sha256")}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-model", type=Path, required=True)
    parser.add_argument("--candidate-model", type=Path, required=True)
    parser.add_argument("--evaluation-records", type=Path, required=True)
    parser.add_argument("--baseline-train-records", type=Path, required=True)
    parser.add_argument("--candidate-train-records", type=Path, required=True)
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if not 0 <= args.threshold <= 1:
        parser.error("--threshold must be in [0, 1]")

    evaluation = records(args.evaluation_records)
    baseline_train, candidate_train = records(args.baseline_train_records), records(args.candidate_train_records)
    if not evaluation or {row.get("label") for row in evaluation} != {0, 1}:
        raise SystemExit("evaluation records must include benign label 0 and malicious label 1")
    for index, row in enumerate(evaluation):
        if row.get("modality") != "pe" or type(row.get("label")) is not int:
            raise SystemExit(f"evaluation record {index} must have PE modality and integer label")
    eval_hashes = hashes(evaluation)
    if len(eval_hashes) != len(evaluation):
        raise SystemExit("evaluation records require unique SHA-256 values")
    overlap = {
        "baseline_train": len(eval_hashes & hashes(baseline_train)),
        "candidate_train": len(eval_hashes & hashes(candidate_train)),
    }
    if any(overlap.values()):
        raise SystemExit(f"SHA-256 overlap between evaluation and training: {overlap}")

    labels = np.asarray([row["label"] for row in evaluation], dtype=int)
    columns = list(STATIC_PE_FEATURE_COLUMNS)
    result: dict[str, Any] = {
        "feature_schema_version": STATIC_PE_FEATURE_SCHEMA_VERSION,
        "threshold": args.threshold,
        "evaluation_records": len(evaluation),
        "benign": int((labels == 0).sum()), "malicious": int((labels == 1).sum()),
        "sha256_overlap_with_training": overlap,
        "results": {}, "per_sample": [],
        "limitations": [
            "This comparison evaluates only the supplied cohort and does not calibrate malware probability.",
            "Source-derived labels and absent family grouping limit generalization claims.",
        ],
    }
    probabilities_by_model = {}
    for name, model_path in (("baseline", args.baseline_model), ("candidate", args.candidate_model)):
        model = joblib.load(model_path)
        schema = getattr(model, "sentinel_static_feature_schema_", None)
        expected = {"modality": "pe", "version": STATIC_PE_FEATURE_SCHEMA_VERSION,
                    "columns": columns}
        if schema != expected or getattr(model, "n_features_in_", None) != len(columns):
            raise ValueError(f"{name} model schema mismatch; expected {STATIC_PE_FEATURE_SCHEMA_VERSION}")
        known = set(getattr(model, "sentinel_known_benign_publishers_", []))
        vectors = np.asarray([
            [extract_pe_features(row.get("report"), known)[column] for column in columns]
            for row in evaluation
        ], dtype=float)
        classes = list(model.classes_)
        if 1 not in classes:
            raise ValueError(f"{name} model does not contain malicious class 1")
        probabilities = model.predict_proba(vectors)[:, classes.index(1)]
        predictions = probabilities >= args.threshold
        tn, fp, fn, tp = confusion_matrix(labels, predictions, labels=[0, 1]).ravel()
        result["results"][name] = {
            "model": model_path.name,
            "training_records": len(baseline_train if name == "baseline" else candidate_train),
            "known_benign_publishers": len(known),
            "accuracy": round(float(accuracy_score(labels, predictions)), 4),
            "balanced_accuracy": round(float(balanced_accuracy_score(labels, predictions)), 4),
            "malicious_precision": round(float(precision_score(labels, predictions, zero_division=0)), 4),
            "malicious_recall": round(float(recall_score(labels, predictions, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(labels, probabilities)), 4),
            "confusion_matrix_tn_fp_fn_tp": [int(tn), int(fp), int(fn), int(tp)],
        }
        probabilities_by_model[name] = probabilities
    for index, row in enumerate(evaluation):
        result["per_sample"].append({
            "sha256": row["sha256"], "label": row["label"],
            "source": row.get("source_name", row.get("label_basis")),
            "baseline_score": round(float(probabilities_by_model["baseline"][index]), 4),
            "candidate_score": round(float(probabilities_by_model["candidate"][index]), 4),
        })
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in result.items() if key != "per_sample"}, indent=2))


if __name__ == "__main__":
    main()
