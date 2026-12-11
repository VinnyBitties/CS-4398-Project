"""Fit and evaluate an experimental native Sysmon model using saved reports."""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import re
import sys

import joblib
import numpy as np
from scipy.stats import beta
import sklearn
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.metrics import brier_score_loss, log_loss, roc_auc_score, roc_curve
from sklearn.model_selection import StratifiedGroupKFold


HANDOFF = Path(__file__).resolve().parents[1] / "ML training data"
# Use the retained extractor verbatim for both fitting and evaluation.
sys.path.insert(0, str(HANDOFF / "code"))
import native_release_features as native

VIEW = "targets"
FEATURE_VIEWS = {VIEW: native.columns(VIEW), "behavioral": list(native.CONTRACTS[VIEW][1])}
EXTRACTOR = {
    name: hashlib.sha256((HANDOFF / "code" / name).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    for name in (*native.DEPENDENCIES, "native_release_features.py")
}
REGRESSION_SHA = "feb6c09606cdfea0fa77c37c42b778f51219f5ec165feb59a093292d6e7635a5"


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_report(path, report):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, allow_nan=False)
        stream.write("\n")


def load_cohort(manifest, kind):
    data = read_json(manifest)
    records = data.get("records") if isinstance(data, dict) else None
    if not isinstance(records, list) or not records:
        raise ValueError("The manifest must have a nonempty records array.")
    root = manifest.parent.resolve() if kind == "fresh" else HANDOFF.resolve()
    label_key = "label" if kind == "fresh" else "publisher_label"
    seen = set()
    rows = []
    for record in records:
        if not isinstance(record, dict):
            raise ValueError("Each manifest record must be an object.")
        digest = record.get("sample_sha256")
        group = record.get("software_group")
        label = record.get(label_key)
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest) or digest in seen:
            raise ValueError("Each record must have a unique, lowercase SHA-256.")
        if not isinstance(group, str) or not group.strip() or group != group.strip():
            raise ValueError(f"{digest}: a canonical software_group is required.")
        if type(label) is not int or label not in (0, 1):
            raise ValueError(f"{digest}: {label_key} must be integer 0 (benign) or 1 (malicious).")
        subgroup = record.get("subgroup", "unspecified")
        if kind == "fresh":
            if not all(isinstance(record.get(key), str) and record[key].strip()
                       for key in ("label_evidence", "label_reviewer", "subgroup")):
                raise ValueError(f"{digest}: supply label evidence, reviewer, and subgroup.")
        elif record.get("current_partition") != kind:
            raise ValueError(f"{digest}: expected the {kind} partition.")
        relative = record.get("native_input_path")
        path = (root / relative).resolve() if relative else None
        if path is not None and not path.is_relative_to(root):
            raise ValueError(f"{digest}: native input must be inside the cohort directory.")
        seen.add(digest)
        rows.append({"sha": digest, "group": group, "label": label, "subgroup": subgroup,
                     "run_id": record.get("run_id"), "path": path})
    return rows


def check_disjoint(rows, excluded_sha, excluded_groups):
    hashes = {row["sha"] for row in rows} & set(excluded_sha)
    groups = {row["group"] for row in rows} & set(excluded_groups)
    if hashes or groups:
        raise ValueError(f"Cohort overlaps excluded data: {len(hashes)} SHA-256s, {len(groups)} software groups.")


def replay(rows, feature_view=VIEW):
    columns = FEATURE_VIEWS[feature_view]
    valid, vectors, unavailable = [], [], []
    for row in rows:
        if row["path"] is None:
            unavailable.append((row, "MISSING_NATIVE_REPORT"))
            continue
        payload = read_json(row["path"])
        if payload.get("sha256") != row["sha"] or (
            row["run_id"] is not None and payload.get("run_id") != row["run_id"]
        ):
            raise ValueError(f'{row["sha"]}: the native report identity disagrees with the manifest.')
        try:
            values = native.extract(payload, VIEW)
        except native.InputError as error:
            if error.code == "IDENTITY_MISMATCH":
                raise
            unavailable.append((row, error.code))
            continue
        valid.append(row)
        vectors.append([values[column] for column in columns])
    return valid, np.asarray(vectors, dtype=float).reshape(-1, len(columns)), unavailable


def forest(estimator="random-forest"):
    if estimator == "extra-trees":
        return ExtraTreesClassifier(n_estimators=250, min_samples_leaf=3, random_state=172, n_jobs=2)
    return RandomForestClassifier(n_estimators=250, min_samples_leaf=4, random_state=172, n_jobs=2)


def group_folds(x, y, groups, *, folds, seed):
    splitter = StratifiedGroupKFold(n_splits=folds, shuffle=True, random_state=seed)
    splits = list(splitter.split(x, y, groups))
    for train, validation in splits:
        if len(set(y[train])) != 2 or len(set(y[validation])) != 2:
            raise ValueError("Both classes must occur in every grouped training and validation fold.")
        if set(groups[train]) & set(groups[validation]):
            raise ValueError("A software group appears on both sides of a fold.")
    if sorted(index for _, fold in splits for index in fold) != list(range(len(y))):
        raise ValueError("Each sample must receive exactly one out-of-fold prediction.")
    return splits


def calibrated_forest(x, y, groups, estimator="random-forest"):
    cv = group_folds(x, y, groups, folds=4, seed=41)
    return CalibratedClassifierCV(forest(estimator), cv=cv, method="sigmoid", ensemble=False).fit(x, y)


def choose_threshold(rows, scores, target_fpr):
    group_scores = {}
    for row, score in zip(rows, scores, strict=True):
        group_scores.setdefault((row["label"], row["group"]), []).append(score)
    labels = [label for label, _ in group_scores]
    summaries = [min(values) if label else max(values)
                 for (label, _), values in group_scores.items()]
    fpr, recall, thresholds = roc_curve(labels, summaries, drop_intermediate=False)
    candidates = [(tpr, -rate, threshold) for rate, tpr, threshold in zip(fpr, recall, thresholds)
                  if rate <= target_fpr and math.isfinite(threshold)]
    # With a sigmoid calibrator, 1.0 is the fallback when the FPR budget permits no alerts.
    return float(max(candidates, default=(0, 0, 1.0))[2])


def rate(numerator, denominator):
    return numerator / denominator if denominator else None


def probability_metrics(y, scores):
    if len(set(y)) != 2:
        return None
    bins = np.minimum(4, (scores * 5).astype(int))
    return {
        "brier": brier_score_loss(y, scores),
        "log_loss": log_loss(y, scores),
        "roc_auc": roc_auc_score(y, scores),
        "calibration": [
            {"range": [i / 5, (i + 1) / 5], "count": int(mask.sum()),
             "mean_score": float(scores[mask].mean()), "malicious_fraction": float(y[mask].mean())}
            for i in range(5) if (mask := bins == i).any()
        ],
    }


def outcomes(rows, scored, predictions):
    labels = {row["sha"]: row["label"] for row in rows}
    score_by_sha = {row["sha"]: bool(alert) for row, alert in zip(scored, predictions, strict=True)}
    benign = {sha for sha, label in labels.items() if label == 0}
    malicious = set(labels) - benign
    scored_benign = benign & score_by_sha.keys()
    scored_malicious = malicious & score_by_sha.keys()
    fp = sum(score_by_sha[sha] for sha in scored_benign)
    tp = sum(score_by_sha[sha] for sha in scored_malicious)
    return {
        "records": len(rows), "scored": len(scored), "coverage": rate(len(scored), len(rows)),
        "benign": len(benign), "malicious": len(malicious),
        "benign_unscored": len(benign) - len(scored_benign), "malicious_unscored": len(malicious) - len(scored_malicious),
        "false_positives": fp, "false_negatives_among_scored": len(scored_malicious) - tp,
        "false_positive_rate_among_scored": rate(fp, len(scored_benign)),
        "recall_among_scored": rate(tp, len(scored_malicious)),
        "recall_including_unscored": rate(tp, len(malicious)),
    }


def group_bounds(rows, scored, predictions):
    score_by_sha = {row["sha"]: bool(alert) for row, alert in zip(scored, predictions, strict=True)}
    benign, malicious = {}, {}
    for row in rows:
        groups = malicious if row["label"] else benign
        groups.setdefault(row["group"], []).append(score_by_sha.get(row["sha"]))
    # Count benign groups with a valid score. An unscored malicious file counts as undetected.
    benign = {key: alerts for key, alerts in benign.items() if any(a is not None for a in alerts)}
    false_alarm = sum(any(alerts) for alerts in benign.values())
    detected = sum(all(alerts) for alerts in malicious.values())
    upper = (None if not benign else 1.0 if false_alarm == len(benign)
             else float(beta.ppf(.95, false_alarm + 1, len(benign) - false_alarm)))
    lower = (None if not malicious else 0.0 if detected == 0
             else float(beta.ppf(.05, detected, len(malicious) - detected + 1)))
    return {"benign_groups_scored": len(benign), "benign_groups_with_any_false_alarm": false_alarm,
            "false_alarm_upper_95": upper, "malicious_groups": len(malicious),
            "malicious_groups_with_all_files_detected": detected, "detection_lower_95": lower}


def fit(args):
    manifest = HANDOFF / "development" / "manifest.json"
    rows = load_cohort(manifest, "development")
    if any(row["sha"] == REGRESSION_SHA for row in rows):
        raise ValueError("The ChatGPT installer regression sample cannot enter development.")
    feature_view = args.feature_view
    scored, x, unavailable = replay(rows, feature_view)
    if unavailable:
        raise ValueError("The retained development targets view must replay for all records.")
    y = np.asarray([row["label"] for row in scored])
    groups = np.asarray([row["group"] for row in scored])
    raw, calibrated = np.empty(len(y)), np.empty(len(y))
    for train, val in group_folds(x, y, groups, folds=5, seed=172):
        model = calibrated_forest(x[train], y[train], groups[train], args.estimator)
        calibrated[val] = model.predict_proba(x[val])[:, 1]
        raw[val] = model.calibrated_classifiers_[0].estimator.predict_proba(x[val])[:, 1]
    threshold = choose_threshold(scored, calibrated, args.target_fpr)
    # The calibrator sees grouped out-of-fold scores. The final test cohort is still unopened.
    model = calibrated_forest(x, y, groups, args.estimator)
    artifact = {
        "kind": f"experimental-native-{feature_view}", "feature_view": feature_view,
        "estimator": args.estimator, "sklearn_version": sklearn.__version__,
        "extractor": EXTRACTOR, "columns": FEATURE_VIEWS[feature_view], "model": model, "threshold": threshold,
        "target_fpr": args.target_fpr, "target_recall": args.target_recall,
        "base_rate": float(y.mean()), "development_manifest_sha256": sha256(manifest),
        "development_sha": [row["sha"] for row in rows], "development_groups": sorted(set(groups.tolist())),
    }
    args.artifact.parent.mkdir(parents=True, exist_ok=True)
    with args.artifact.open("xb") as stream:
        joblib.dump(artifact, stream)
    report = {
        "status": "development_only", "label_basis": "unverified_publisher_labels", "estimator": args.estimator,
        "feature_view": feature_view,
        "records": len(rows), "software_groups": len(set(groups)), "threshold": threshold,
        "target_false_alarm_rate": args.target_fpr, "target_detection_rate": args.target_recall,
        "artifact_sha256": sha256(args.artifact),
        "development_manifest_sha256": artifact["development_manifest_sha256"], "extractor": EXTRACTOR,
        "raw": probability_metrics(y, raw), "sigmoid": probability_metrics(y, calibrated),
        "threshold_selection": outcomes(rows, scored, calibrated >= threshold),
        "grouped_threshold_selection": group_bounds(rows, scored, calibrated >= threshold),
    }
    write_report(args.out, report)


def evaluate(args):
    manifest = args.fresh_manifest or (HANDOFF / "historical-test" / "manifest.json")
    kind = "fresh" if args.fresh_manifest else "historical-test"
    artifact = joblib.load(args.artifact)  # Only load artifacts produced by the trusted local fit command.
    feature_view = artifact.get("feature_view", VIEW)
    if feature_view not in FEATURE_VIEWS:
        raise ValueError("The frozen model uses an unknown native feature view.")
    if (artifact["kind"], artifact["sklearn_version"], artifact["extractor"], artifact["columns"]) != (
        f"experimental-native-{feature_view}", sklearn.__version__, EXTRACTOR, FEATURE_VIEWS[feature_view]
    ):
        raise ValueError("The frozen model and current extractor or scikit-learn version disagree.")
    rows = load_cohort(manifest, kind)
    check_disjoint(rows, [*artifact["development_sha"], REGRESSION_SHA], artifact["development_groups"])
    if kind == "fresh":
        historical = load_cohort(HANDOFF / "historical-test" / "manifest.json", "historical-test")
        check_disjoint(rows, [row["sha"] for row in historical], [row["group"] for row in historical])
    if len({row["label"] for row in rows}) != 2:
        raise ValueError("Evaluation requires both benign and malicious records.")
    scored, x, unavailable = replay(rows, feature_view)
    y = np.asarray([row["label"] for row in scored], dtype=int)
    model = artifact["model"]
    probabilities = model.predict_proba(x)[:, 1] if scored else np.empty(0)
    raw = model.calibrated_classifiers_[0].estimator.predict_proba(x)[:, 1] if scored else np.empty(0)
    alerts = probabilities >= artifact["threshold"]
    bounds = group_bounds(rows, scored, alerts)
    raw_metrics = probability_metrics(y, raw)
    calibrated_metrics = probability_metrics(y, probabilities)
    baseline = probability_metrics(y, np.full(len(y), artifact["base_rate"]))
    upper, lower = bounds["false_alarm_upper_95"], bounds["detection_lower_95"]
    checks = {
        "false_alarm_upper_within_target": upper is not None and upper <= artifact["target_fpr"],
        "detection_lower_meets_target": lower is not None and lower >= artifact["target_recall"],
        "calibration_improves_brier_and_log_loss": bool(calibrated_metrics and all(
            calibrated_metrics[key] < min(raw_metrics[key], baseline[key]) for key in ("brier", "log_loss")
        )),
    }
    paired = list(zip(scored, alerts, strict=True))
    subgroups = {}
    for subgroup in sorted({row["subgroup"] for row in rows}):
        selected = [(row, alert) for row, alert in paired if row["subgroup"] == subgroup]
        subgroups[subgroup] = outcomes([row for row in rows if row["subgroup"] == subgroup],
                                      [row for row, _ in selected], [alert for _, alert in selected])
    write_report(args.out, {
        "cohort": kind,
        "estimator": artifact.get("estimator", "random-forest"),
        "feature_view": feature_view,
        "label_basis": "reviewer_attestations_to_audit" if kind == "fresh" else "unverified_publisher_labels",
        "status": "requires_external_review" if kind == "fresh" and all(checks.values()) else "experimental",
        "artifact_sha256": sha256(args.artifact), "evaluation_manifest_sha256": sha256(manifest),
        "threshold": artifact["threshold"], "target_false_alarm_rate": artifact["target_fpr"],
        "target_detection_rate": artifact["target_recall"], "checks": checks,
        "overall": outcomes(rows, scored, alerts), "subgroups": subgroups,
        "unavailable_reasons": dict(Counter(reason for _, reason in unavailable)),
        "grouped_one_sided_bounds": bounds,
        "raw": raw_metrics, "sigmoid": calibrated_metrics, "development_prevalence_baseline": baseline,
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    train = commands.add_parser("fit", help="Fit and freeze using the retained development records.")
    train.add_argument("--estimator", choices=("random-forest", "extra-trees"), default="random-forest")
    train.add_argument("--feature-view", choices=FEATURE_VIEWS, default=VIEW,
                       help="Use PE and behavioral evidence together, or keep only attributed behavioral features.")
    train.add_argument("--target-fpr", type=float, default=.01)
    train.add_argument("--target-recall", type=float, default=.90)
    test = commands.add_parser("evaluate", help="Evaluate a frozen candidate on saved native inputs.")
    cohort = test.add_mutually_exclusive_group(required=True)
    cohort.add_argument("--historical", action="store_true")
    cohort.add_argument("--fresh-manifest", type=Path)
    for command in (train, test):
        command.add_argument("--artifact", type=Path, required=True)
        command.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "fit":
            if not (0 < args.target_fpr < 1 and 0 < args.target_recall < 1):
                raise ValueError("Select a false-positive and detection target between 0 and 1.")
            fit(args)
        else:
            evaluate(args)
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.error(str(error))
    print(args.out)


if __name__ == "__main__":
    main()
