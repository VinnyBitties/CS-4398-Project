"""Train and evaluate a static PDF model from the published EMBER2024 feature ZIPs."""

import argparse
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, confusion_matrix, roc_auc_score, roc_curve
from threadpoolctl import threadpool_limits

from config import PDF_FEATURE_SCHEMA_VERSION, PDF_MAX_BYTES
from pdf_features import PDF_FEATURE_COLUMNS, vectorize_pdf_record


REVISION = "3d23efef7c0f0b702c5024400cfff4c3744a3832"
ARCHIVES = {
    "PDF_train.zip": "83a52378e9e5ea2478832443ff449ecba85050bbda111df074b633f822c8a2de",
    "PDF_test.zip": "953742edb8bbe1f729f32b546c142f8600811a16652822473222e48fc9e826dc",
}
VALIDATION_FIRST_WEEK = 42
TEST_FIRST_WEEK = 52


def load_split(path, seen):
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != ARCHIVES[path.name]:
            raise ValueError(f"Unexpected dataset hash for {path.name}.")
    first, last = (0, TEST_FIRST_WEEK) if path.name == "PDF_train.zip" else (TEST_FIRST_WEEK, 64)
    vectors, labels, weeks = [], [], []
    excluded = {"duplicate_sha256": 0, "unlabeled": 0, "size_out_of_scope": 0}
    with ZipFile(path) as archive:
        for member in sorted(archive.namelist()):
            if not member.endswith(".jsonl"):
                raise ValueError(f"Unexpected archive member: {member}")
            with archive.open(member) as stream:
                for line in stream:
                    row = json.loads(line)
                    digest, week, label = row["sha256"], row["week_id"], row["label"]
                    if row["file_type"] != "PDF" or not first <= week < last:
                        raise ValueError("Unexpected PDF format or date partition in EMBER2024.")
                    if digest in seen:
                        if seen[digest] != label:
                            raise ValueError(f"Conflicting labels for repeated SHA-256 {digest}.")
                        excluded["duplicate_sha256"] += 1
                        continue
                    seen[digest] = label
                    if label not in (0, 1):
                        excluded["unlabeled"] += 1
                        continue
                    if not 0 < row["general"]["size"] <= PDF_MAX_BYTES:
                        excluded["size_out_of_scope"] += 1
                        continue
                    vectors.append(vectorize_pdf_record(row))
                    labels.append(label)
                    weeks.append(week)
    return np.vstack(vectors), np.asarray(labels), np.asarray(weeks), excluded


def select_threshold(labels, scores, target_fpr):
    fpr, recall, thresholds = roc_curve(labels, scores, drop_intermediate=False)
    eligible = [(detection, -false_alarms, threshold) for detection, false_alarms, threshold
                in zip(recall, fpr, thresholds, strict=True) if false_alarms <= target_fpr and np.isfinite(threshold)]
    return float(max(eligible, default=(0, 0, 1))[2])


def metrics(labels, scores, threshold):
    tn, fp, fn, tp = (int(value) for value in confusion_matrix(labels, scores >= threshold, labels=(0, 1)).ravel())
    return {
        "records": len(labels), "true_negative": tn, "false_positive": fp, "false_negative": fn, "true_positive": tp,
        "false_positive_rate": fp / (fp + tn), "recall": tp / (tp + fn),
        "roc_auc": float(roc_auc_score(labels, scores)), "average_precision": float(average_precision_score(labels, scores)),
    }


def train(args):
    seen = {}
    features, labels, weeks, excluded_train = load_split(args.dataset_dir / "PDF_train.zip", seen)
    validation = weeks >= VALIDATION_FIRST_WEEK
    print(f"Read {len(labels):,} labeled PDF feature rows. Fitting on {int((~validation).sum()):,}.", flush=True)
    model = HistGradientBoostingClassifier(
        max_iter=160, max_bins=80, max_features=.55, max_leaf_nodes=31, min_samples_leaf=25,
        l2_regularization=.5, early_stopping=False, random_state=42,
    )
    with threadpool_limits(limits=4):
        model.fit(features[~validation], labels[~validation])
        validation_scores = model.predict_proba(features[validation])[:, 1]
    threshold = select_threshold(labels[validation], validation_scores, args.target_fpr)
    print(f"Froze validation threshold {threshold:.6f}. Evaluating the later official test weeks.", flush=True)
    test_features, test_labels, _, excluded_test = load_split(args.dataset_dir / "PDF_test.zip", seen)
    with threadpool_limits(limits=4):
        test_scores = model.predict_proba(test_features)[:, 1]
    model.sentinel_static_feature_schema_ = {
        "version": PDF_FEATURE_SCHEMA_VERSION, "columns": list(PDF_FEATURE_COLUMNS), "modality": "pdf",
    }
    model.sentinel_threshold_ = threshold
    model.sentinel_training_source_ = {"dataset": "joyce8/EMBER2024", "revision": REVISION}
    report = {
        "dataset": model.sentinel_training_source_, "archives": ARCHIVES,
        "schema": PDF_FEATURE_SCHEMA_VERSION, "estimator": type(model).__name__,
        "training_records": int((~validation).sum()), "training_weeks": [0, VALIDATION_FIRST_WEEK - 1],
        "validation_weeks": [VALIDATION_FIRST_WEEK, TEST_FIRST_WEEK - 1], "test_weeks": [TEST_FIRST_WEEK, 63],
        "threshold": threshold, "target_validation_false_positive_rate": args.target_fpr,
        "validation": metrics(labels[validation], validation_scores, threshold),
        "test": metrics(test_labels, test_scores, threshold),
        "excluded_training_archive": excluded_train, "excluded_test_archive": excluded_test,
    }
    args.artifact.parent.mkdir(parents=True, exist_ok=True)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.artifact.open("xb") as stream:
        joblib.dump(model, stream, compress=3)
    with args.artifact.open("rb") as stream:
        report["model_sha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
    with args.report.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, allow_nan=False)
        stream.write("\n")
    print(json.dumps(report, indent=2, allow_nan=False))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-dir", type=Path, required=True)
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--target-fpr", type=float, default=.01)
    args = parser.parse_args()
    if not 0 < args.target_fpr < 1:
        parser.error("--target-fpr must be between 0 and 1.")
    if args.artifact.resolve() == args.report.resolve() or args.artifact.exists() or args.report.exists():
        parser.error("Choose distinct output paths for a new artifact and report.")
    train(args)


if __name__ == "__main__":
    main()
