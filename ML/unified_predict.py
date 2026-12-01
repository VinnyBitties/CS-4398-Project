"""Bounded JSON entrypoint for the canonical unified_ml backend stage."""
import argparse
import json
import sys
from unified_model import predict, unavailable, load_model

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="")
    parser.add_argument("--sha256", default="")
    parser.add_argument("--health", action="store_true")
    parser.add_argument("--mode", choices=("validated", "experimental", "native-v3"), default="validated")
    args = parser.parse_args()
    try:
        if args.health and args.mode in ("experimental", "native-v3"):
            result = unavailable("EXPERIMENTAL_ONLY", "Experimental mode is not validated model readiness.")
        elif args.health:
            artifact, failure = load_model(args.model, args.sha256)
            result = failure or {"status": "ready", "model_version": artifact["metadata"]["model_version"]}
        else:
            raw = sys.stdin.buffer.read(16 * 1024 ** 2 + 1)
            if len(raw) > 16 * 1024 ** 2: raise ValueError()
            if args.mode == "native-v3":
                from native_v3_model import predict_native_v3
                result = predict_native_v3(json.loads(raw), args.model, args.sha256)
            elif args.mode == "experimental":
                from experimental_model import predict_experimental
                result = predict_experimental(json.loads(raw), args.model, args.sha256)
            else:
                result = predict(json.loads(raw), args.model, args.sha256)
    except Exception:
        result = unavailable("INVALID_ML_INPUT", "Unified model input was invalid; no verdict was produced.")
    json.dump(result, sys.stdout, allow_nan=False)
