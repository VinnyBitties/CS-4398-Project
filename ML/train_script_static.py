"""Train one script classifier from labeled Sentinel static reports."""

import argparse
import json
from pathlib import Path
import re

import joblib
import numpy as np
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_curve
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from config import SCRIPT_STATIC_FORMATS, SCRIPT_STATIC_SCHEMA_VERSION
from evaluate_static import metrics
from static_features import extract_script_features


def load_partitions(path, script_format):
    return partition_reports(json.loads(path.read_text(encoding="utf-8-sig")), script_format)


def partition_reports(records, script_format):
    if not isinstance(records, list):
        raise ValueError("The manifest must be an array of labeled static reports.")
    partitions = {name: [] for name in ("train", "validation", "test")}
    digests, group_splits = set(), {}
    for index, row in enumerate(records, 1):
        if not isinstance(row, dict):
            raise ValueError(f"Record {index} must be an object.")
        digest, group, split, label = (row.get(key) for key in ("sha256", "software_group", "split", "label"))
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest) or digest in digests:
            raise ValueError(f"Record {index} needs a unique lowercase SHA-256.")
        if not isinstance(group, str) or not group.strip() or not isinstance(split, str) or split not in partitions:
            raise ValueError(f"Record {index} needs a software group and a recognized split.")
        group = group.strip()
        if group_splits.setdefault(group, split) != split:
            raise ValueError(f"Record {index} shares a software group with another split.")
        if type(label) is not int or label not in (0, 1):
            raise ValueError(f"Record {index} needs an independently assigned label of 0 or 1.")
        file_type, analysis = row.get("file_type"), row.get("content_analysis")
        if not isinstance(file_type, dict) or file_type.get("format") != script_format:
            raise ValueError(f"Record {index} must contain a {script_format} report.")
        digests.add(digest)
        partitions[split].append((extract_script_features(file_type, analysis), label))
    for split, rows in partitions.items():
        if {label for _, label in rows} != {0, 1}:
            raise ValueError(f"The {split} split needs both benign and malicious scripts.")
    return partitions


def select_threshold(labels, scores, target_fpr):
    false_alarm, recall, thresholds = roc_curve(labels, scores, drop_intermediate=False)
    eligible = [(detection, -rate, threshold) for rate, detection, threshold
                in zip(false_alarm, recall, thresholds, strict=True) if rate <= target_fpr and np.isfinite(threshold)]
    return float(max(eligible, default=(0, 0, 1))[2])


def train(args):
    partitions = load_partitions(args.manifest, args.format)
    features, labels = zip(*partitions["train"])
    model = make_pipeline(DictVectorizer(), StandardScaler(with_mean=False),
                          LogisticRegression(class_weight="balanced", max_iter=1000, random_state=42))
    model.fit(list(features), labels)
    x_validation, y_validation = zip(*partitions["validation"])
    validation_scores = model.predict_proba(list(x_validation))[:, 1]
    threshold = select_threshold(y_validation, validation_scores, args.target_fpr)
    x_test, y_test = zip(*partitions["test"])
    test_scores = model.predict_proba(list(x_test))[:, 1]
    rule_scores = np.asarray([bool(row["finding_severity_medium"] or row["finding_severity_high"]) for row in x_test])
    model.sentinel_static_feature_schema_ = {
        "version": SCRIPT_STATIC_SCHEMA_VERSION, "modality": "script", "format": args.format,
    }
    model.sentinel_threshold_ = threshold
    report = {
        "status": "evaluation_only", "format": args.format, "threshold": threshold,
        "training_records": len(labels), "target_validation_false_positive_rate": args.target_fpr,
        "validation": metrics(np.asarray(y_validation), validation_scores, threshold),
        "test": metrics(np.asarray(y_test), test_scores, threshold),
        "same_test_rule_baseline": metrics(np.asarray(y_test), rule_scores, .5),
    }
    args.artifact.parent.mkdir(parents=True, exist_ok=True)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.artifact.open("xb") as stream:
        joblib.dump(model, stream)
    with args.report.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, allow_nan=False)
        stream.write("\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=SCRIPT_STATIC_FORMATS, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--target-fpr", type=float, default=.01)
    args = parser.parse_args()
    if not 0 < args.target_fpr < 1:
        parser.error("--target-fpr must be between 0 and 1.")
    if args.artifact.resolve() == args.report.resolve() or args.artifact.exists() or args.report.exists():
        parser.error("Choose distinct, unused artifact and report paths.")
    try:
        print(json.dumps(train(args), indent=2, allow_nan=False))
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
