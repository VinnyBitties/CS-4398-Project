"""Score PE analyzer evidence or non-PE content-analysis evidence."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from config import (
    STATIC_FEATURE_COLUMNS, STATIC_FEATURE_SCHEMA_VERSION,
    STATIC_PE_FEATURE_COLUMNS, STATIC_PE_FEATURE_SCHEMA_VERSION,
)
from static_features import extract_pe_features, extract_static_features
from authenticode import verify_authenticode


def predict(payload: dict[str, Any], pe_model_path: str | None = None,
            content_model_path: str | None = None) -> dict[str, Any]:
    file_type = payload.get("file_type")
    static_report = payload.get("static_analysis")
    content_report = payload.get("content_analysis")
    is_pe = isinstance(static_report, dict) and isinstance(static_report.get("pe"), dict)
    if is_pe:
        modality, schema_version = "pe", STATIC_PE_FEATURE_SCHEMA_VERSION
        static_report = dict(static_report)
        authenticode = verify_authenticode(payload.get("sample_path"))
        static_report["authenticode"] = authenticode
        columns = STATIC_PE_FEATURE_COLUMNS
        model_path = pe_model_path or os.environ.get("STATIC_PE_MODEL")
        source_report = static_report
    elif isinstance(content_report, dict) and isinstance(file_type, dict):
        modality, schema_version = "content", STATIC_FEATURE_SCHEMA_VERSION
        columns = STATIC_FEATURE_COLUMNS
        features = extract_static_features(file_type, content_report)
        model_path = content_model_path or os.environ.get("STATIC_CONTENT_MODEL")
        source_report = content_report
    else:
        return {"status": "unavailable", "modality": None, "reason": "static_evidence_missing",
                "risk_score": None, "malicious": None}
    if not model_path or not Path(model_path).is_file():
        return {"status": "unavailable", "modality": modality, "reason": "model_not_configured",
                "risk_score": None, "malicious": None, "feature_schema_version": schema_version}

    import joblib
    import numpy as np
    model = joblib.load(model_path)
    if is_pe:
        features = extract_pe_features(
            static_report, set(getattr(model, "sentinel_known_benign_publishers_", []))
        )
    else:
        features = extract_static_features(file_type, content_report)
    schema = getattr(model, "sentinel_static_feature_schema_", None)
    expected = {"version": schema_version, "columns": list(columns), "modality": modality}
    if schema != expected or getattr(model, "n_features_in_", None) != len(columns):
        raise ValueError(f"Configured {modality} model has an incompatible feature schema; retrain it.")
    vector = np.asarray([[features[column] for column in columns]], dtype=float)
    if not hasattr(model, "predict_proba") or 1 not in list(model.classes_):
        raise ValueError("Static classifier must expose predict_proba and a malicious class 1.")
    classes = list(model.classes_)
    probability = float(model.predict_proba(vector)[0][classes.index(1)])
    threshold = float(getattr(model, "sentinel_threshold_", 0.5))
    return {
        "status": "scored", "modality": modality, "risk_score": probability,
        "threshold": threshold, "malicious": probability >= threshold,
        "risk_level": _risk_level(probability), "prediction_source": "trained_model",
        "feature_schema_version": schema_version, "model": Path(model_path).name,
        "evidence_source": "content_analysis" if modality == "content" else "static_analysis",
        "findings_used": len(source_report.get("findings", [])) if modality == "content" else None,
        "authenticode": authenticode if modality == "pe" else None,
    }


def _risk_level(score: float) -> str:
    if score >= 0.8:
        return "critical"
    if score >= 0.6:
        return "high"
    if score >= 0.4:
        return "medium"
    return "low"


def main() -> None:
    try:
        payload = json.load(sys.stdin)
        if not isinstance(payload, dict):
            raise ValueError("Input must be a JSON object")
        result = predict(payload, payload.get("pe_model_path"), payload.get("content_model_path"))
    except Exception as exc:
        print(json.dumps({"error": "static_ml_failed", "message": str(exc)}), file=sys.stderr)
        raise SystemExit(1)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
