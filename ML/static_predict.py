"""Score PDF bytes, PE analyzer evidence, or non-PE content-analysis evidence."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from config import (
    STATIC_FEATURE_SCHEMA_VERSION, STATIC_CONTENT_SCHEMA_COLUMNS,
    STATIC_PE_FEATURE_COLUMNS, STATIC_PE_FEATURE_SCHEMA_VERSION,
    PDF_FEATURE_SCHEMA_VERSION, PDF_MAX_BYTES,
    SCRIPT_STATIC_FORMATS, SCRIPT_STATIC_SCHEMA_VERSION,
)
from static_features import extract_pe_features, extract_script_features, extract_static_features
from authenticode import verify_authenticode


def unavailable(modality, schema_version, reason):
    return {"status": "unavailable", "modality": modality, "reason": reason,
            "risk_score": None, "malicious": None, "feature_schema_version": schema_version}


def predict(payload: dict[str, Any], pe_model_path: str | None = None,
            content_model_path: str | None = None, pdf_model_path: str | None = None,
            script_model_path: str | None = None) -> dict[str, Any]:
    file_type = payload.get("file_type")
    static_report = payload.get("static_analysis")
    content_report = payload.get("content_analysis")
    file_format = file_type.get("format") if isinstance(file_type, dict) else None
    if file_format == "pdf":
        modality, schema_version = "pdf", PDF_FEATURE_SCHEMA_VERSION
        model_path = pdf_model_path or os.environ.get("STATIC_PDF_MODEL")
    elif file_format in SCRIPT_STATIC_FORMATS:
        modality, schema_version = "script", SCRIPT_STATIC_SCHEMA_VERSION
        model_path = script_model_path or os.environ.get(f"STATIC_{file_format.upper()}_MODEL")
        if not model_path or not Path(model_path).is_file():
            return unavailable(modality, schema_version, "script_model_not_configured")
        if not isinstance(content_report, dict):
            return unavailable(modality, schema_version, "static_evidence_missing")
    elif file_format == "text":
        return unavailable(None, None, "plain_text_rules_only")
    elif isinstance(static_report, dict) and isinstance(static_report.get("pe"), dict):
        modality, schema_version = "pe", STATIC_PE_FEATURE_SCHEMA_VERSION
        static_report = dict(static_report)
        authenticode = verify_authenticode(payload.get("sample_path"))
        static_report["authenticode"] = authenticode
        columns = STATIC_PE_FEATURE_COLUMNS
        model_path = pe_model_path or os.environ.get("STATIC_PE_MODEL")
    elif isinstance(content_report, dict) and isinstance(file_type, dict):
        modality, schema_version = "content", STATIC_FEATURE_SCHEMA_VERSION
        features = extract_static_features(file_type, content_report)
        model_path = content_model_path or os.environ.get("STATIC_CONTENT_MODEL")
    else:
        return unavailable(None, None, "static_evidence_missing")
    if not model_path or not Path(model_path).is_file():
        return unavailable(modality, schema_version, "model_not_configured")

    pdf_bytes = None
    if modality == "pdf":
        sample_path = payload.get("sample_path")
        if not sample_path:
            return unavailable(modality, schema_version, "pdf_bytes_missing")
        try:
            with Path(sample_path).open("rb") as stream:
                pdf_bytes = stream.read(PDF_MAX_BYTES + 1)
        except FileNotFoundError:
            return unavailable(modality, schema_version, "pdf_bytes_missing")
        if len(pdf_bytes) > PDF_MAX_BYTES:
            return unavailable(modality, schema_version, "pdf_size_out_of_scope")
        if not pdf_bytes:
            return unavailable(modality, schema_version, "pdf_bytes_missing")

    import joblib
    import numpy as np
    model = joblib.load(model_path)
    schema = getattr(model, "sentinel_static_feature_schema_", None)
    expected = {"version": schema_version, "modality": modality}
    if modality == "script":
        expected["format"] = file_format
    elif modality == "pdf":
        from pdf_features import PDF_FEATURE_COLUMNS, extract_pdf_features

        columns = PDF_FEATURE_COLUMNS
        expected["columns"] = list(columns)
    elif modality == "pe":
        columns = STATIC_PE_FEATURE_COLUMNS
        expected["columns"] = list(columns)
    else:
        model_version = schema.get("version") if isinstance(schema, dict) else None
        columns = STATIC_CONTENT_SCHEMA_COLUMNS.get(model_version)
        if columns is None:
            raise ValueError("Configured content model has an unsupported feature schema; retrain it.")
        schema_version = model_version
        expected = {"version": schema_version, "columns": list(columns), "modality": modality}
    if schema != expected or (modality != "script" and getattr(model, "n_features_in_", None) != len(columns)):
        raise ValueError(f"Configured {modality} model has an incompatible feature schema; retrain it.")
    if modality == "pdf":
        vector = extract_pdf_features(pdf_bytes).reshape(1, -1)
    elif modality == "script":
        vector = [extract_script_features(file_type, content_report)]
    elif modality == "pe":
        features = extract_pe_features(
            static_report, set(getattr(model, "sentinel_known_benign_publishers_", []))
        )
        vector = np.asarray([[features[column] for column in columns]], dtype=float)
    else:
        features = extract_static_features(file_type, content_report)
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
        "evidence_source": {"content": "content_analysis", "script": "content_analysis", "pe": "static_analysis", "pdf": "pdf_bytes"}[modality],
        "findings_used": len(content_report.get("findings", [])) if modality in ("content", "script") else None,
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
        result = predict(payload, payload.get("pe_model_path"), payload.get("content_model_path"),
                         payload.get("pdf_model_path"), payload.get("script_model_path"))
    except Exception as exc:
        print(json.dumps({"error": "static_ml_failed", "message": str(exc)}), file=sys.stderr)
        raise SystemExit(1)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
