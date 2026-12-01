"""Score paired saved evidence against the frozen native v3 combined model."""
import hashlib
import io
import json
import math
from pathlib import Path
import sys

# Share the exact CLI measurement module with the isolated static parser.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "malware_detection"))
import native_release_features as features
from unified_model import unavailable

MODEL_SHA256 = "68b133b0090d43c676c6f1d1a7320fc1d88ec6b65ffdc8e9ed2c872f8cfb24e0"
SCHEMA_SHA256 = "cde3209ecae08a0a42e0a9d2596630fd97c13085462e79a451270e76821b6c51"
VERSION = "thcrull-native-v3-supplement02-rf-fixed"


def absent(code, reason, missing=None):
    return {**unavailable(code, reason, missing=missing), "mode": "experimental",
            "model_version": VERSION, "inference_status": "unavailable", "security_verdict_eligible": False}


def predict_native_v3(payload, path, expected):
    binding = {k: payload.get(k) for k in ("sha256", "run_id")}
    try:
        for name in ("static", "dynamic"):
            report = payload.get(name, {}).get("report", {})
            if report.get("evidence_binding") != binding:
                return absent("IDENTITY_MISMATCH", f"{name.capitalize()} evidence does not match the file and run.")
        values = features.extract(payload, "managed")
    except features.InputError as exc:
        return absent(exc.code, str(exc))
    except (KeyError, TypeError, ValueError, AttributeError):
        return absent("INPUTS_INCOMPLETE", "Required static or behavioral measurements are missing or malformed.")
    missing = [key for key, value in values.items() if value is None or not math.isfinite(value)]
    if missing:
        reason = payload["static"]["report"].get("managed_metadata", {}).get("reason")
        detail = f" ({reason})" if reason else ""
        return absent("MISSING_MEASUREMENTS", f"Missing measurements: {', '.join(missing)}{detail}.", missing)

    if not path or not Path(path).is_file():
        return absent("MODEL_MISSING", "The frozen native v3 artifact is unavailable.")
    if expected != MODEL_SHA256 or Path(path).stat().st_size > 128 * 1024**2:
        return absent("MODEL_INVALID", "Native v3 model identity or size is invalid.")
    raw = Path(path).read_bytes()
    if hashlib.sha256(raw).hexdigest() != MODEL_SHA256:
        return absent("MODEL_HASH_MISMATCH", "Native v3 model digest does not match the freeze.")
    schema_raw = Path(__file__).with_name("native_v3_schema.json").read_bytes()
    if hashlib.sha256(schema_raw).hexdigest() != SCHEMA_SHA256:
        return absent("MODEL_SCHEMA_MISMATCH", "The native v3 feature schema has changed.")
    schema = json.loads(schema_raw)
    order = schema["feature_order"]
    if (schema["extractor_sha256"] != features.EXTRACTOR_SHA256 or schema["dependencies"] != features.DEPENDENCIES
            or list(values) != order or schema["threshold"] != 0.62 or schema["model_version"] != VERSION):
        return absent("MODEL_SCHEMA_MISMATCH", "Native v3 feature order, extractor, or threshold differs from the freeze.")
    try:
        import joblib
        import numpy as np
        import sklearn
        versions = schema["versions"]
        if (np.__version__, sklearn.__version__, joblib.__version__) != (versions["numpy"], versions["sklearn"], versions["joblib"]):
            return absent("MODEL_RUNTIME_MISMATCH", "The native v3 inference libraries differ from the frozen versions.")
        artifact = joblib.load(io.BytesIO(raw))
        model = artifact["model"]
        if artifact["metadata"] != schema or model.n_features_in_ != len(order) or list(model.classes_) != [0, 1]:
            return absent("MODEL_SCHEMA_MISMATCH", "The estimator does not match its frozen contract.")
        vector = [values[key] for key in order]
        score = float(model.predict_proba(np.asarray([vector], dtype=float))[0, 1])
        if not math.isfinite(score) or not 0 <= score <= 1:
            raise ValueError("invalid class score")
    except (ImportError, ValueError, KeyError, TypeError, AttributeError):
        return absent("MODEL_INVALID", "The frozen native v3 estimator could not produce a score.")
    return {
        **binding, "status": "partial", "mode": "experimental", "inference_status": "complete",
        "model_quality": "experimental", "validated_ml_status": "unavailable", "security_verdict_eligible": False,
        "verdict": None, "score": None, "schema_version": features.semantic.previous.legacy.SCHEMA_VERSION,
        "model_version": VERSION, "artifact_sha256": MODEL_SHA256, "feature_schema": schema["feature_schema"],
        "input_completeness": {"complete": True, "missing": []}, "feature_order": order, "feature_vector": vector,
        "experimental_result": {"score": score, "threshold": schema["threshold"], "prediction": int(score >= schema["threshold"])},
        "reason": "Experimental native v3 inference completed. The overall verdict is calculated separately.",
        "limitations": ["Uncalibrated class-1 score from publisher labels. Native v3 did not pass its independent release gates."],
    }
