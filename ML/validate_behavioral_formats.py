"""Fit or evaluate per-format classifiers using saved, attributed sandbox reports."""

import argparse
from collections import Counter
from datetime import datetime, timedelta
import math
from pathlib import Path
import re
import uuid

import joblib
import numpy as np
import sklearn

from validate_native import (
    check_disjoint, choose_threshold, forest, group_bounds, group_folds, load_cohort,
    outcomes, read_json, sha256, write_report,
)
# validate_native adds the retained measurement code to the import path.
from unified_features import LISTS, InputError, attributed_counts, require


FORMATS = ("pdf", "pe", "pptx", "shell", "python", "text")
SCHEMA = "attributed-behavioral-30s-v1"
WINDOW = timedelta(seconds=30)


def timestamp(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        raise InputError("CAPTURE_WINDOW_INVALID", "Event or collection timestamp is missing or invalid.") from None
    require(parsed.utcoffset() is not None, "CAPTURE_WINDOW_INVALID", "A timestamp needs a UTC offset.")
    return parsed


def extract(payload, row, file_format, profile):
    sha, run = row["sha"], row["run_id"]
    evidence = payload.get("dynamic") or {}
    report = evidence.get("report") or {}
    collection = report.get("collection") or {}
    try:
        canonical_run = isinstance(run, str) and str(uuid.UUID(run)) == run
    except ValueError:
        canonical_run = False
    require(canonical_run and payload.get("schema_version") == "cfd-unified-input-v1"
            and all(item.get("sha256") == sha and item.get("run_id") == run for item in (payload, evidence))
            and report.get("job_id") == collection.get("job_id") == run and collection.get("sha256") == sha,
            "IDENTITY_MISMATCH", "Capture and cohort record must identify the same file and run.")
    require(collection.get("file_type") == file_format and collection.get("capture_profile") == profile,
            "CAPTURE_PROFILE_MISMATCH", "File type and capture profile must match the cohort.")
    require(collection.get("status") == "complete" and (report.get("cleanup") or {}).get("status") == "complete"
            and collection.get("collector_version") == "cfd-sysmon-v1" and not report.get("parse_error"),
            "CAPTURE_UNAVAILABLE", "A completed capture with verified cleanup is required.")
    coverage = collection.get("sysmon_event_ids")
    raw_hash = collection.get("raw_sha256")
    require(isinstance(coverage, list) and all(type(value) is int for value in coverage)
            and {1, 3, 8, 11, 12, 13, 22}.issubset(coverage)
            and isinstance(raw_hash, str) and re.fullmatch(r"[0-9a-f]{64}", raw_hash),
            "CAPTURE_UNAVAILABLE", "The required event coverage and capture checksum are missing.")
    telemetry = report.get("telemetry") or {}
    require(not telemetry.get("parse_error") and all(isinstance(telemetry.get(kind), list)
            and all(isinstance(event, dict) for event in telemetry[kind]) for kind in LISTS),
            "CAPTURE_UNAVAILABLE", "Capture must include all required event lists.")

    anchor = "verified_sample_open" if file_format in {"pdf", "pptx", "text"} else "verified_sample_launch"
    root_guid = collection.get("sample_process_guid")
    roots = [event for event in telemetry["processes"] if event.get("process_guid") == root_guid
             and event.get("attribution") == anchor]
    require(root_guid and len(roots) == 1, "ATTRIBUTION_UNAVAILABLE", "No verified sample process was recorded.")
    start = timestamp(collection.get("started_at"))
    end = timestamp(collection.get("finished_at"))
    window_end = timestamp(roots[0].get("timestamp")) + WINDOW
    require(start <= window_end - WINDOW and window_end <= end,
            "CAPTURE_WINDOW_INVALID", "The capture must cover the first 30 seconds of the verified process.")
    window = {}
    for kind in LISTS:
        window[kind] = []
        for event in telemetry[kind]:
            moment = timestamp(event.get("timestamp"))
            require(start <= moment <= end, "CAPTURE_WINDOW_INVALID", "An event is outside the collection window.")
            if moment <= window_end:
                window[kind].append(event)
    counts = attributed_counts(window, collection, start, window_end)
    # The root is present by definition. The model uses activity from its tree.
    return [math.log1p(value) for value in [counts[0] - 1, *counts[1:-1]]]


def cohort(path):
    manifest = read_json(path)
    fmt, profile = manifest.get("file_type"), manifest.get("capture_profile")
    if fmt not in FORMATS or not isinstance(profile, str) or not profile.strip():
        raise ValueError("A supported file_type and capture_profile are required.")
    rows = load_cohort(path, "fresh")
    if {row["label"] for row in rows} != {0, 1}:
        raise ValueError("The cohort needs both independently labeled classes.")
    return fmt, profile, rows


def replay(rows, fmt, profile):
    scored, features, missing = [], [], Counter()
    for row in rows:
        if row["path"] is None:
            missing["MISSING_CAPTURE"] += 1
            continue
        try:
            vector = extract(read_json(row["path"]), row, fmt, profile)
        except InputError as error:
            if error.code in {"IDENTITY_MISMATCH", "CAPTURE_PROFILE_MISMATCH"}:
                raise
            missing[error.code] += 1
            continue
        scored.append(row)
        features.append(vector)
    return scored, np.asarray(features, dtype=float).reshape(-1, len(LISTS)), dict(missing)


def fit(args):
    fmt, profile, rows = cohort(args.manifest)
    scored, x, missing = replay(rows, fmt, profile)
    if {row["label"] for row in scored} != {0, 1}:
        raise ValueError(f"Both classes need attributed captures before fitting. Unavailable captures: {missing}")
    y = np.asarray([row["label"] for row in scored])
    groups = np.asarray([row["group"] for row in scored])
    scores = np.empty(len(scored))
    for train, val in group_folds(x, y, groups, folds=5, seed=172):
        scores[val] = forest().fit(x[train], y[train]).predict_proba(x[val])[:, 1]
    threshold = choose_threshold(scored, scores, args.target_fpr)
    args.artifact.parent.mkdir(parents=True, exist_ok=True)
    with args.artifact.open("xb") as handle:
        joblib.dump({
            "schema": SCHEMA, "file_type": fmt, "capture_profile": profile, "sklearn": sklearn.__version__,
            "model": forest().fit(x, y), "threshold": threshold, "target_fpr": args.target_fpr,
            "target_recall": args.target_recall, "development_sha": [row["sha"] for row in rows],
            "development_groups": sorted({row["group"] for row in rows}),
        }, handle)
    return {
        "status": "development_only", "threshold": threshold, "file_type": fmt, "capture_profile": profile,
        "artifact_sha256": sha256(args.artifact), "manifest_sha256": sha256(args.manifest),
        "development": outcomes(rows, scored, scores >= threshold), "unavailable_reasons": missing,
    }


def evaluate(args):
    fmt, profile, rows = cohort(args.manifest)
    artifact = joblib.load(args.artifact)  # The candidate must be produced by the trusted local fit command.
    if (artifact["schema"], artifact["file_type"], artifact["capture_profile"], artifact["sklearn"]) != (
        SCHEMA, fmt, profile, sklearn.__version__
    ):
        raise ValueError("The candidate and holdout file type, capture profile or feature schema differ.")
    check_disjoint(rows, artifact["development_sha"], artifact["development_groups"])
    scored, x, missing = replay(rows, fmt, profile)
    threshold = artifact["threshold"]
    alerts = artifact["model"].predict_proba(x)[:, 1] >= threshold if scored else []
    bounds = group_bounds(rows, scored, alerts)
    upper, lower = bounds["false_alarm_upper_95"], bounds["detection_lower_95"]
    checks = {
        "false_alarm_upper_within_target": upper is not None and upper <= artifact["target_fpr"],
        "detection_lower_meets_target": lower is not None and lower >= artifact["target_recall"],
    }
    return {
        "status": "meets_holdout_targets" if all(checks.values()) else "below_holdout_targets",
        "file_type": fmt, "capture_profile": profile, "threshold": threshold,
        "artifact_sha256": sha256(args.artifact), "manifest_sha256": sha256(args.manifest),
        "target_false_positive_rate": artifact["target_fpr"], "target_detection_rate": artifact["target_recall"],
        "checks": checks, "holdout": outcomes(rows, scored, alerts),
        "grouped_one_sided_bounds": bounds, "unavailable_reasons": missing,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    train = commands.add_parser("fit")
    train.add_argument("--target-fpr", type=float, default=.01)
    train.add_argument("--target-recall", type=float, default=.90)
    for command in (train, commands.add_parser("evaluate")):
        command.add_argument("--manifest", type=Path, required=True)
        command.add_argument("--artifact", type=Path, required=True)
        command.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.out.exists() or args.out.resolve() == args.artifact.resolve():
            raise ValueError("Choose a separate, unused report path.")
        if args.command == "fit":
            if args.artifact.exists() or not (0 < args.target_fpr < 1 and 0 < args.target_recall < 1):
                raise ValueError("Use a new artifact path and targets between zero and one.")
            report = fit(args)
        else:
            report = evaluate(args)
        write_report(args.out, report)
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.error(str(error))
    print(args.out)


if __name__ == "__main__":
    main()
