"""Train separate static PE and non-PE classifiers from labeled JSON records."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier

from config import (
    STATIC_FEATURE_COLUMNS, STATIC_FEATURE_SCHEMA_VERSION,
    STATIC_PE_FEATURE_COLUMNS, STATIC_PE_FEATURE_SCHEMA_VERSION,
)
from static_features import extract_pe_features, extract_static_features


def train(records: list[dict[str, Any]], output_dir: Path, threshold: float = 0.5) -> dict[str, int]:
    if not 0 <= threshold <= 1:
        raise ValueError("threshold must be between 0 and 1")
    output_dir.mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {}
    for modality in ("pe", "content"):
        rows = [record for record in records if record.get("modality") == modality]
        if not rows:
            continue
        if any(type(row.get("label")) is not int or row["label"] not in (0, 1) for row in rows):
            raise ValueError(f"{modality}: every label must be integer 0 or 1")
        labels = np.asarray([row["label"] for row in rows], dtype=int)
        if len(set(labels.tolist())) != 2:
            raise ValueError(f"{modality}: training requires both benign (0) and malicious (1) labels")
        columns = STATIC_PE_FEATURE_COLUMNS if modality == "pe" else STATIC_FEATURE_COLUMNS
        known_publishers = set()
        if modality == "pe":
            for row in rows:
                report = row.get("report")
                signature = report.get("authenticode") if isinstance(report, dict) else None
                if row["label"] == 0 and isinstance(signature, dict) and signature.get("status") == "verified":
                    key = signature.get("publisher_key")
                    if isinstance(key, str) and key:
                        known_publishers.add(key)
        vectors = []
        for index, row in enumerate(rows):
            try:
                features = (extract_pe_features(row.get("report"), known_publishers) if modality == "pe" else
                            extract_static_features(row.get("file_type"), row.get("content_analysis")))
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{modality} record {index}: {exc}") from exc
            vectors.append([features[name] for name in columns])
        model = RandomForestClassifier(
            n_estimators=300, class_weight="balanced", random_state=42,
            min_samples_leaf=2, n_jobs=-1,
        )
        model.fit(np.asarray(vectors, dtype=float), labels)
        model.sentinel_static_feature_schema_ = {
            "modality": modality,
            "version": STATIC_PE_FEATURE_SCHEMA_VERSION if modality == "pe" else STATIC_FEATURE_SCHEMA_VERSION,
            "columns": list(columns),
        }
        model.sentinel_threshold_ = threshold
        if modality == "pe":
            model.sentinel_known_benign_publishers_ = sorted(known_publishers)
        path = output_dir / f"static_{modality}.joblib"
        joblib.dump(model, path)
        counts[modality] = len(rows)
        print(f"Trained {modality} model from {len(rows)} records -> {path}")
    if not counts:
        raise ValueError("Records must include modality 'pe' and/or 'content'")
    return counts


def load_handoff(handoff_dir: Path) -> list[dict[str, Any]]:
    """Load only the documented development partition, never historical-test."""
    manifest_path = handoff_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or manifest.get("role") != "development":
        raise ValueError("Handoff directory must contain a manifest with role 'development'")
    entries = manifest.get("records")
    if not isinstance(entries, list):
        raise ValueError("Development manifest records must be an array")
    data_root = handoff_dir.parent.resolve()
    records = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or type(entry.get("publisher_label")) is not int:
            raise ValueError(f"Development manifest record {index} has no integer publisher_label")
        relative = entry.get("static_report_path")
        if not isinstance(relative, str):
            raise ValueError(f"Development manifest record {index} has no static_report_path")
        report_path = (data_root / relative).resolve()
        if not report_path.is_relative_to(data_root):
            raise ValueError(f"Development manifest record {index} escapes the handoff directory")
        report = json.loads(report_path.read_text(encoding="utf-8"))
        records.append({"modality": "pe", "label": entry["publisher_label"], "report": report})
    return records


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--records", type=Path, help="Labeled JSON array")
    source.add_argument("--handoff-dir", type=Path, help="Labeled PE development handoff directory")
    parser.add_argument("--out-dir", type=Path, default=Path("models"))
    parser.add_argument("--threshold", type=float, default=0.5)
    args = parser.parse_args()
    try:
        records = (load_handoff(args.handoff_dir) if args.handoff_dir else
                   json.loads(args.records.read_text(encoding="utf-8")))
        if not isinstance(records, list) or any(not isinstance(item, dict) for item in records):
            raise ValueError("Training file must be a JSON array of record objects")
        train(records, args.out_dir, args.threshold)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
