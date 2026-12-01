"""A single RandomForestClassifier; no heuristic or anomaly fallback."""
import hashlib
import io
import json
import math
from pathlib import Path
from unified_features import FEATURE_COLUMNS, STATIC_COLUMNS, DYNAMIC_COLUMNS, SCHEMA_VERSION, EXTRACTOR_SHA256, InputError, extract

LIMITATIONS = ["A model score is an uncalibrated Random Forest score, not a proven probability of malware.",
    "Dynamic features count the verified sample process tree; injection into unrelated processes and unobserved activity may be missed.",
    "Sandbox simulation and a bounded observation window can miss behavior."]


def unavailable(code, reason, *, completeness=False, missing=None):
    return {"status": "unavailable", "reason_code": code, "reason": reason, "verdict": None, "score": None,
        "score_meaning": "Uncalibrated Random Forest score for label 1 within the recorded model scope, when a validated model is available.",
        "schema_version": SCHEMA_VERSION, "model_version": None, "threshold": None,
        "input_completeness": {"complete": completeness, "missing": missing or []}, "limitations": LIMITATIONS}


def load_model(path, expected_sha256):
    if not path or not Path(path).is_file(): return None, unavailable("MODEL_MISSING", "No approved model trained on paired labeled static and dynamic evidence is installed.", completeness=True)
    if not expected_sha256 or len(expected_sha256) != 64:
        return None, unavailable("MODEL_NOT_PINNED", "The model artifact must be pinned to an approved SHA-256.", completeness=True)
    if Path(path).stat().st_size > 128 * 1024 ** 2:
        return None, unavailable("MODEL_INVALID", "Model artifact exceeds the size limit.", completeness=True)
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() != expected_sha256:
        return None, unavailable("MODEL_HASH_MISMATCH", "The installed model does not match its approved artifact hash.", completeness=True)
    # Only operator-installed, hash-pinned artifacts are deserialized. Reports
    # and uploads never choose this path and are never interpreted as pickle.
    import joblib
    import sklearn
    from sklearn.ensemble import RandomForestClassifier
    artifact = joblib.load(io.BytesIO(data))
    if not isinstance(artifact, dict): raise ValueError("Invalid model artifact")
    meta, model = artifact.get("metadata", {}), artifact.get("model")
    if (meta.get("feature_schema_version") != SCHEMA_VERSION or meta.get("feature_columns") != FEATURE_COLUMNS or meta.get("extractor_sha256") != EXTRACTOR_SHA256
            or type(model) is not RandomForestClassifier or getattr(model, "n_features_in_", None) != len(FEATURE_COLUMNS)
            or list(getattr(model, "classes_", [])) != [0, 1]):
        return None, unavailable("MODEL_SCHEMA_MISMATCH", "The saved estimator is not the combined static/dynamic Random Forest schema.", completeness=True)
    if meta.get("production_ready") is not True or meta.get("data_origin") != "real" or meta.get("evaluation", {}).get("synthetic_test_only") is not False:
        return None, unavailable("MODEL_NOT_APPROVED", "Synthetic or unapproved experimental models cannot produce production verdicts.", completeness=True)
    if (not isinstance(meta.get("provenance"), dict) or not meta["provenance"].get("source") or not meta["provenance"].get("label_policy")
            or meta["provenance"].get("approved_for_training") is not True or not meta.get("evaluation") or not meta.get("sample_group_split")
            or not isinstance(meta.get("model_version"), str) or type(meta.get("threshold")) not in (int, float) or not 0 < meta["threshold"] < 1):
        return None, unavailable("MODEL_METADATA_MISSING", "Model provenance, held-out evaluation or threshold is missing.", completeness=True)
    split = meta["sample_group_split"]
    groups = [set(split.get(name, [])) for name in ("train_sha256", "validation_sha256", "test_sha256")]
    threshold_policy = meta.get("threshold_policy", {})
    if (any(not group for group in groups) or any(groups[a] & groups[b] for a, b in ((0, 1), (0, 2), (1, 2)))
            or not isinstance(threshold_policy, dict) or threshold_policy.get("selection_partition") != "validation"
            or threshold_policy.get("test_data_used") is not False
            or meta.get("model_scope") not in {"general_malware", "ransomware_focused"}
            or meta.get("sklearn_version") != sklearn.__version__):
        return None, unavailable("MODEL_SCHEMA_MISMATCH", "Model runtime or sample-group evaluation metadata is incompatible.", completeness=True)
    return artifact, None


def predict(payload, model_path=None, expected_sha256=None):
    try: features = extract(payload)
    except InputError as error: return unavailable(error.code, str(error), missing=[error.code])
    try: artifact, failure = load_model(model_path, expected_sha256)
    except ImportError: return unavailable("ML_DEPENDENCY_UNAVAILABLE", "The approved model runtime dependency is unavailable.", completeness=True)
    except Exception: return unavailable("MODEL_INVALID", "The installed model failed validation; no verdict was produced.", completeness=True)
    if failure: return failure
    meta, model = artifact["metadata"], artifact["model"]
    score = float(model.predict_proba([[features[name] for name in FEATURE_COLUMNS]])[0][1])
    if not math.isfinite(score) or not 0 <= score <= 1:
        return unavailable("MODEL_INVALID", "The estimator returned an invalid class score.", completeness=True)
    return {"status": "complete", "verdict": "malicious" if score >= meta["threshold"] else "benign", "score": score,
        "score_meaning": "Uncalibrated Random Forest score for label 1 within the recorded model scope.", "threshold": meta["threshold"],
        "model_scope": meta["model_scope"], "label_convention": meta["label_convention"],
        "schema_version": SCHEMA_VERSION, "model_version": meta["model_version"], "artifact_sha256": expected_sha256,
        "sha256": payload["sha256"], "run_id": payload["run_id"], "input_completeness": {"complete": True, "missing": []},
        "feature_groups": {"static": STATIC_COLUMNS, "dynamic": DYNAMIC_COLUMNS}, "features": features,
        "evaluation": meta["evaluation"], "provenance": meta["provenance"], "limitations": meta.get("limitations", []) + LIMITATIONS}
