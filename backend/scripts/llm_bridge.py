#!/usr/bin/env python3
"""Bridge between the backend's `llm` stage and llm-threat-intelligence/.

Usage: python3 llm_bridge.py <path to llm-threat-intelligence>

Reads one JSON object on stdin:
    {"report": {...}, "indicators": [{"indicator": "...", "type": "hash|ip|domain|url"}]}
where `report` is the shape llm_analyzer.build_security_prompt() reads
(filename, sha256, static_analysis, ml_analysis, dynamic_analysis).

Writes one JSON object on stdout:
    {"threat_intel": [...], "prompt": "...", "explanation": "..." | null,
     "explanation_status": "generated" | "skipped" | "error" | "not_generated",
     "explanation_error": "..."}   # only when status is "skipped" or "error"

The written explanation comes from llm_analyzer.generate_llm_explanation()
(Groq). It is optional, so a missing explanation never fails the stage:
  - "skipped":       GROQ_API_KEY is not set, so the LLM was not called.
  - "error":         the LLM call raised (network, bad key, rate limit...).
  - "not_generated": the component has no generate_llm_explanation().
Threat intel and the prompt are still returned in all three cases.

On failure (missing component, bad input, or threat intel / prompt building
raising): exit 1 with {"error": ..., "message": ...} on stderr, the same
contract malware_detection/analyze.py uses.
"""

import json
import os
import sys


def fail(error, message):
    sys.stderr.write(json.dumps({"error": error, "message": message}))
    sys.exit(1)


def main():
    if len(sys.argv) != 2:
        fail("UsageError", "usage: llm_bridge.py <llm-threat-intelligence directory>")

    llm_dir = os.path.abspath(sys.argv[1])
    if not os.path.isfile(os.path.join(llm_dir, "llm_analyzer.py")):
        fail("LlmComponentNotFound", f"llm_analyzer.py not found in {llm_dir}")

    # llm_analyzer.py imports threat_intel as a sibling module.
    sys.path.insert(0, llm_dir)
    try:
        import llm_analyzer
        from llm_analyzer import build_security_prompt
    except Exception as exc:  # noqa: BLE001 -- report any import problem as JSON
        fail("LlmImportError", f"{type(exc).__name__}: {exc}")

    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError as exc:
        fail("BadInput", f"stdin was not valid JSON: {exc}")

    report = payload.get("report") or {}
    indicators = payload.get("indicators") or []

    try:
        reputation = (report.get("signature") or {}).get("reputation") or {}
        threat_intel = [{"indicator": i["indicator"], "type": i["type"],
            "status": reputation.get("status", "unavailable") if i["type"] == "hash" and i["indicator"] == reputation.get("sha256") else "not_queried",
            "source": "virustotal" if i["type"] == "hash" and i["indicator"] == reputation.get("sha256") else None,
            "limitations": "Hash-only lookup; no URL/IP/domain lookup or file upload was performed."} for i in indicators]
        prompt = build_security_prompt(report)
    except Exception as exc:  # noqa: BLE001
        fail(type(exc).__name__, str(exc))

    out = {"threat_intel": threat_intel, "threat_intel_source": "persisted_hash_reputation", "prompt": prompt.strip()}
    out.update(explain(llm_analyzer, report))
    json.dump(out, sys.stdout)


def explain(llm_analyzer, report):
    """Ask the component for a written explanation. Never raises."""
    generate = getattr(llm_analyzer, "generate_llm_explanation", None)
    if generate is None:
        return {"explanation": None, "explanation_status": "not_generated"}
    if not os.environ.get("GROQ_API_KEY", "").strip():
        return {
            "explanation": None,
            "explanation_status": "skipped",
            "explanation_error": "GROQ_API_KEY is not set, so no written explanation was generated.",
        }
    try:
        explanation = generate(report)
    except Exception as exc:  # noqa: BLE001 -- never return SDK bodies, headers or secrets
        kind = type(exc).__name__
        code = {"AuthenticationError": "GROQ_AUTH", "PermissionDeniedError": "GROQ_AUTH",
            "RateLimitError": "GROQ_RATE_LIMIT", "APITimeoutError": "GROQ_TIMEOUT",
            "APIConnectionError": "GROQ_NETWORK", "BadRequestError": "GROQ_REQUEST",
            "ValueError": "GROQ_INVALID_OUTPUT", "JSONDecodeError": "GROQ_INVALID_OUTPUT"}.get(kind, "GROQ_ERROR")
        # Groq can reject its own generated JSON with HTTP 400. Only this
        # observed error code is an output failure; other bad requests stay
        # permanent. Never include provider messages or failed_generation.
        body = getattr(exc, "body", None)
        detail = body.get("error", body) if isinstance(body, dict) else None
        if kind == "BadRequestError" and isinstance(detail, dict) and detail.get("code") == "json_validate_failed":
            code = "GROQ_INVALID_OUTPUT"
        return {
            "explanation": None,
            "explanation_status": "error",
            "explanation_error": code,
            "retryable": code in {"GROQ_RATE_LIMIT", "GROQ_TIMEOUT", "GROQ_NETWORK", "GROQ_ERROR", "GROQ_INVALID_OUTPUT"},
        }
    return {"explanation": explanation, "explanation_status": "generated"}


if __name__ == "__main__":
    main()
