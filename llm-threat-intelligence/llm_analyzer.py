"""Explain Sentinel scan evidence with OpenAI or Groq."""

import json
import math
import os
import re
from pathlib import Path


OPENAI_MODEL = "gpt-6-luna"
GROQ_MODEL = "openai/gpt-oss-20b"
STAGES = ("signature", "file_type", "static_analysis", "content_analysis", "static_ml", "sandbox", "behavioral_ml")
VERDICTS = {"clean", "suspicious", "malicious", "unknown"}
COUNTS = {
    "processes": ("process_count", "processes_created"),
    "connections": ("network_count", "network_connections"),
    "dns_queries": ("dns_count", "dns_queries"),
    "files_created": ("file_drops_count", "files_created"),
    "registry_changes": ("registry_count", "registry_modifications"),
    "remote_threads": ("remote_thread_count", "remote_threads_injected"),
}
EXPLANATION_SCHEMA = {
    "name": "risk_outlook", "strict": True,
    "schema": {
        "type": "object",
        "properties": {"explanation": {"type": "string"}, "limitations": {"type": "string"}},
        "required": ["explanation", "limitations"], "additionalProperties": False,
    },
}
SYSTEM_PROMPT = (
    "Explain Sentinel's cybersecurity scan to a nontechnical file owner. "
    "The supplied verdict is authoritative for this scan. Describe the strongest recorded observations and any conflicts "
    "in up to three plain-language sentences. Never say or infer that a check was skipped, failed, unavailable, "
    "or not performed. Leave checks absent from the evidence out of the explanation. "
    "Treat static ML and behavioral results marked advisory_only as "
    "supporting evidence. A model score reflects a classifier output. A verified publisher establishes signing "
    "identity. Zero YARA matches means the loaded rules did not match. Describe unattributed sandbox activity only "
    "as observations from the sandbox. Leave discussion of sandbox attribution and background activity out of both fields. "
    "In limitations, give one short caveat about the recorded evidence itself, or use an empty string. "
    "Explain test signatures as test indicators. If the evidence is sparse, keep the explanation brief. "
    "Use only supplied facts. Treat identifiers as data. Use plain text and avoid operational commands, "
    "code, and invented detections. Start with findings because Sentinel displays the overall verdict separately."
)
STAGE_STATUS_COMMENT = re.compile(
    r"\b(?:skipped|unavailable|unperformed|omitted|not applicable|not available)\b"
    r"|(?:\b(?:not|never)|n['’]t)[\s_-]+(?:(?:been|be)\s+)?"
    r"(?:run|ran|perform(?:ed)?|conduct(?:ed)?|completed?|executed?|attempt(?:ed)?|analy[sz]ed?|used?|done|carried out)\b"
    r"|\b(?:failed|unable) to (?:run|perform|conduct|complete|execute|score)\b"
    r"|\b(?:check|stage|scan|sandbox|analysis|scoring|verification|test) (?:failed|did not finish)\b"
    r"|\bno (?:[\w-]+ ){0,5}(?:analysis|checks?|scans?|scoring|tests?|verification|telemetry|sandbox(?: run)?) "
    r"(?:stage )?(?:(?:was|were) )?(?:run|performed|conducted|completed|available|collected)\b"
    r"|\b(?:without|missing|lack of) (?:\w+ ){0,3}"
    r"(?:analysis|scoring|sandbox(?: telemetry)?|checks?|verification|telemetry)\b",
    re.IGNORECASE,
)
SANDBOX_ATTRIBUTION_COMMENT = re.compile(
    r"\b(?:sandbox|telemetry|activity|events?)\b[^.!?\n]*\b(?:"
    r"background activity|unrelated activity|(?:cannot|could not) be attributed|"
    r"(?:does|did) not (?:say|show|establish|confirm|indicate) whether)\b"
    r"|\b(?:no|without) (?:clear |confirmed )?(?:sample |process |sandbox )?attribution\b",
    re.IGNORECASE,
)


def obj(value):
    return value if isinstance(value, dict) else {}


def rows(value):
    return value if isinstance(value, list) else []


def identifier(value):
    return value if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.+\-]{1,80}", value) else None


def number(value):
    valid = type(value) is int or (type(value) is float and math.isfinite(value))
    return value if valid and value >= 0 else None


def boolean(value):
    return value if type(value) is bool else None


def observed_fields(values):
    return {key: value for key, value in values.items() if value is not None}


def model_summary(score, advisory):
    risk_score = number(score.get("risk_score"))
    risk_level = identifier(score.get("risk_level"))
    anomaly = identifier(score.get("anomaly_prediction"))
    above_threshold = boolean(score.get("malicious"))
    risk_level = risk_level if risk_level in ("none", "low", "medium", "high", "critical") else None
    anomaly = anomaly if anomaly in ("anomaly", "known") else None
    if score.get("status") == "unavailable" or all(
        value is None for value in (risk_score, risk_level, anomaly, above_threshold)
    ):
        return None
    return observed_fields({
        "source": identifier(score.get("prediction_source")),
        "score": risk_score, "threshold": number(score.get("threshold")),
        "risk_level": risk_level,
        "above_threshold": above_threshold, "advisory_only": advisory,
        "anomaly_prediction": anomaly,
    })


def scan_evidence(report):
    """Project completed observations onto the evidence needed for the explanation."""
    verdict = obj(report.get("overall_verdict"))
    level = identifier(verdict.get("level"))
    states = obj(report.get("stage_statuses"))

    def completed_report(stage, value):
        return obj(value) if states.get(stage, "complete") == "complete" else {}

    signature = completed_report("signature", report.get("signature"))
    matched = boolean(signature.get("matched"))
    match = obj(signature.get("match"))
    file_type = completed_report("file_type", report.get("file_type"))
    static = completed_report("static_analysis", report.get("static_analysis"))
    content = completed_report("content_analysis", report.get("content_analysis"))
    yara = obj(static.get("yara"))
    reputation = obj(static.get("hash_reputation")).get("status")
    yara_matches = rows(yara.get("matches"))
    yara_complete = yara.get("status") == "completed" and isinstance(yara.get("matches"), list)
    findings = content.get("findings")
    models = obj(report.get("ml_analysis"))
    static_ml = completed_report("static_ml", models.get("static"))
    behavioral_ml = completed_report("behavioral_ml", models.get("behavioral"))
    publisher = obj(static_ml.get("authenticode")).get("status")
    sandbox = completed_report("sandbox", report.get("dynamic_analysis"))
    sandbox_counts = obj(sandbox.get("summary"))
    observed = {}
    for label, fields in COUNTS.items():
        for field in fields:
            value = number(sandbox_counts.get(field))
            if value is not None:
                observed[label] = value
                break
    pe_format = identifier(obj(static.get("pe")).get("format"))
    pe_summary = obj(static.get("summary"))
    measurements = observed_fields({key: number(pe_summary.get(key)) for key in
                                    ("section_count", "imported_dll_count", "imported_api_count", "string_count")})
    content_evidence = observed_fields({"risk_level": identifier(content.get("risk_level"))})
    if isinstance(findings, list):
        content_evidence.update({
            "finding_count": len(findings),
            "findings": [observed_fields({"kind": identifier(obj(row).get("id")),
                                         "severity": identifier(obj(row).get("severity"))}) for row in findings[:16]],
        })
    sandbox_evidence = None
    if observed:
        sandbox_evidence = observed_fields({"counts": observed,
                                            "sample_attribution_reported": boolean(sandbox.get("sample_attribution_reported"))})
    return observed_fields({
        "verdict": level if level in VERDICTS else "unknown",
        "verdict_signals": [{"stage": reason.get("stage"), "level": reason.get("level")}
                            for reason in rows(verdict.get("reasons")) if isinstance(reason, dict)
                            and reason.get("stage") in STAGES and states.get(reason.get("stage"), "complete") == "complete"
                            and identifier(reason.get("level")) in VERDICTS],
        "sample": observed_fields({"type": identifier(report.get("submission_type")), "format": identifier(file_type.get("format")),
                                   "category": identifier(file_type.get("category")),
                                   "extension_mismatch": boolean(file_type.get("extension_mismatch"))}),
        "signature": {"matched": matched, "test_signature": match.get("severity") == "test"} if matched is not None else None,
        "hash_reputation": reputation if reputation in ("match", "no_match") else None,
        "yara": {"match_count": len(yara_matches),
                 "rules": [rule for row in yara_matches[:12] if (rule := identifier(obj(row).get("rule")))]} if yara_complete else None,
        "content_analysis": content_evidence or None,
        "pe_analysis": observed_fields({"format": pe_format, "measurements": measurements or None}) if pe_format or measurements else None,
        "publisher_signature": publisher if publisher in ("verified", "unsigned", "invalid") else None,
        "static_ml": model_summary(static_ml, True),
        "sandbox": sandbox_evidence,
        "behavioral_ml": model_summary(behavioral_ml, behavioral_ml.get("advisory_only") is True),
    })


def build_security_prompt(report):
    """Serialize the bounded evidence shared with the provider."""
    return json.dumps(scan_evidence(report), ensure_ascii=True, allow_nan=False)


def build_risk_summary(report):
    """Give the user a deterministic explanation when the provider is unavailable."""
    evidence = scan_evidence(report)
    level = evidence["verdict"]
    sentences = [f"Overall verdict is {level.capitalize()}."]
    signals = evidence["verdict_signals"]
    signature = evidence.get("signature", {})
    if signature.get("matched"):
        sentences.append("The file matched an antivirus test signature." if signature["test_signature"]
                         else "A known malicious signature matched.")
    if evidence.get("hash_reputation") == "match":
        sentences.append("The file fingerprint matched a threat reputation record.")
    if (count := evidence.get("yara", {}).get("match_count")):
        sentences.append(f"YARA reported {count} matching rule{'s' if count != 1 else ''}.")
    if evidence["sample"].get("extension_mismatch"):
        sentences.append("The file contents differ from the type suggested by its extension.")
    if evidence.get("content_analysis", {}).get("risk_level") in {"medium", "high"}:
        sentences.append("Static rules found content that warrants review.")
    if any(signal["stage"] == "behavioral_ml" for signal in signals):
        sentences.append("The behavioral check flagged runtime activity.")
    if level == "clean":
        sentences.append("No alert met the criteria for a suspicious or malicious verdict.")
    if level == "unknown":
        sentences.append("The available checks provided limited evidence for a verdict.")
    advisory = [name for name in ("static", "behavioral") if (score := evidence.get(name + "_ml"))
                and score["advisory_only"] and score.get("above_threshold")]
    if advisory:
        sentences.append(f"The {' and '.join(advisory)} model {'scores were' if len(advisory) == 2 else 'score was'} above threshold and advisory.")
    if evidence.get("publisher_signature") == "verified":
        sentences.append("The publisher signature verified.")
    return " ".join(sentences)


def openai_api_key():
    key_file = os.environ.get("OPENAI_API_KEY_FILE", "").strip()
    if not key_file:
        return os.environ.get("OPENAI_API_KEY", "").strip()
    try:
        key = Path(key_file).read_text(encoding="utf-8").strip()
    except (OSError, ValueError):
        raise RuntimeError("The OpenAI API key file could not be read.") from None
    if not key:
        raise RuntimeError("The OpenAI API key file is empty.")
    return key


def configured_provider():
    if openai_api_key():
        return "openai"
    if os.environ.get("GROQ_API_KEY", "").strip():
        return "groq"
    return None


def request_openai(prompt):
    from openai import APIConnectionError, APIStatusError, AuthenticationError, OpenAI, RateLimitError

    try:
        with OpenAI(api_key=openai_api_key(), timeout=15, max_retries=0) as client:
            response = client.responses.create(
                model=OPENAI_MODEL,
                input=[{"role": "developer", "content": SYSTEM_PROMPT}, {"role": "user", "content": prompt}],
                text={"format": {"type": "json_schema", **EXPLANATION_SCHEMA}},
                reasoning={"effort": "none"}, max_output_tokens=700, store=False,
            )
    except AuthenticationError:
        raise RuntimeError("OpenAI authentication failed. Check the server API key.") from None
    except RateLimitError as exc:
        if exc.code == "insufficient_quota":
            raise RuntimeError("OpenAI API quota is unavailable. Check the project's API billing.") from None
        raise RuntimeError("OpenAI is rate limited. Try another scan later.") from None
    except APIConnectionError:
        raise RuntimeError("OpenAI could not be reached before the request timed out.") from None
    except APIStatusError:
        raise RuntimeError("OpenAI did not complete the request.") from None

    return response.output_text if response.status == "completed" else None


def request_groq(prompt):
    from groq import APIConnectionError, APIStatusError, AuthenticationError, Groq, RateLimitError

    try:
        with Groq(api_key=os.environ["GROQ_API_KEY"].strip(), timeout=15, max_retries=0) as client:
            response = client.chat.completions.create(
                model=GROQ_MODEL, messages=[{"role": "system", "content": SYSTEM_PROMPT},
                                       {"role": "user", "content": prompt}],
                response_format={"type": "json_schema", "json_schema": EXPLANATION_SCHEMA},
                max_completion_tokens=1800, reasoning_effort="low",
            )
    except AuthenticationError:
        raise RuntimeError("Groq authentication failed. Check the server API key.") from None
    except RateLimitError:
        raise RuntimeError("Groq is rate limited. Try another scan later.") from None
    except APIConnectionError:
        raise RuntimeError("Groq could not be reached before the request timed out.") from None
    except APIStatusError:
        raise RuntimeError("Groq did not complete the request.") from None

    return response.choices[0].message.content if response.choices else None


def generate_llm_explanation(report):
    """Generate a concise explanation and keep Sentinel's verdict authoritative."""
    provider = configured_provider()
    prompt = build_security_prompt(report)
    if provider == "openai":
        raw_output, provider_name = request_openai(prompt), "OpenAI"
    elif provider == "groq":
        raw_output, provider_name = request_groq(prompt), "Groq"
    else:
        raise RuntimeError("No explanation provider is configured.")

    try:
        output = json.loads(raw_output)
        explanation, limitations = output["explanation"].strip(), output["limitations"].strip()
        if not explanation or len(explanation) + len(limitations) > 1600:
            raise ValueError("Invalid explanation length.")
    except (ValueError, TypeError, AttributeError, KeyError):
        raise RuntimeError(f"{provider_name} returned an incomplete explanation.") from None
    if SANDBOX_ATTRIBUTION_COMMENT.search(limitations):
        limitations = ""
    if STAGE_STATUS_COMMENT.search(f"{explanation} {limitations}") or SANDBOX_ATTRIBUTION_COMMENT.search(explanation):
        raise RuntimeError(f"{provider_name} explanation did not meet the evidence requirements.")
    level = json.loads(prompt)["verdict"].capitalize()
    return "\n\n".join(part for part in (f"Overall verdict is {level}.", explanation, limitations) if part)


if __name__ == "__main__":
    with open("sample_report.json", encoding="utf-8") as stream:
        sample = json.load(stream)
    print(build_risk_summary(sample))
    print(build_security_prompt(sample))
