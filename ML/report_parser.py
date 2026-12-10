from __future__ import annotations

# Loads sandbox reports and converts their behavior and signatures into ML features.

import json
import math
import re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

from config import (
    DEFAULT_MALICIOUS_THRESHOLD,
    FEATURE_COLUMNS,
    NETWORK_KEYWORDS,
    PERSISTENCE_KEYWORDS,
)


@dataclass(frozen=True)
class ReportAnalysis:
    malicious: bool
    risk_score: float
    risk_level: str
    features: dict[str, int]
    evidence: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_report(source: str | Path | dict[str, Any]) -> dict[str, Any]:
    if isinstance(source, dict):
        return source

    text = str(source)
    # Raw JSON (e.g. piped on stdin) is parsed directly. Checking it as a path
    # first fails with "File name too long" on long reports.
    if isinstance(source, str) and text.lstrip().startswith(("{", "[")):
        return json.loads(text)

    path = Path(source)
    try:
        is_file = path.is_file()
    except OSError:
        is_file = False
    if is_file:
        return json.loads(path.read_text(encoding="utf-8"))

    return json.loads(text)


def analyze_report(report: dict[str, Any], threshold: float = DEFAULT_MALICIOUS_THRESHOLD) -> ReportAnalysis:
    features = extract_features(report)
    evidence = gather_evidence(report, features)
    risk_score = calculate_risk_score(features)
    malicious = risk_score >= threshold
    risk_level = classify_risk(risk_score)
    return ReportAnalysis(
        malicious=malicious,
        risk_score=round(risk_score, 3),
        risk_level=risk_level,
        features=features,
        evidence=evidence,
    )


# Counts in the summary are authoritative: documented event arrays may be
# abbreviated. Do not require their lengths to equal these counts.
SANDBOX_COUNTS = {
    "processes_created": "processes",
    "files_created": "file_drops",
    "registry_modifications": "registry",
    "network_connections": "network",
    "dns_queries": "dns",
    "remote_threads_injected": "remote_threads",
}


def normalize_report(report: dict[str, Any]) -> dict[str, Any]:
    """Validate Azure Sysmon telemetry or preserve the existing report shape.

    Both inference and training reach this function through extract_features.
    Missing sandbox fields raise ValueError rather than becoming zero counts.
    No signatures are invented from raw event counts.
    """
    if not isinstance(report, dict):
        raise ValueError("Report must be a JSON object")
    # Collection failures are not observations of benign behavior. Check both
    # locations because sandbox errors may accompany otherwise valid counts.
    for source in (report, _as_dict(report.get("telemetry"))):
        if source.get("parse_error") or source.get("error"):
            raise ValueError("TELEMETRY_ERROR: sandbox execution or log collection failed")
    if report.get("execution_succeeded") is False or report.get("telemetry_collected") is False:
        raise ValueError("TELEMETRY_ERROR: sandbox execution or log collection failed")
    sandbox = any(key in report for key in
                  ("job_id", "summary", "file_drops", "remote_threads")) or isinstance(report.get("network"), list)
    if not sandbox:
        if not isinstance(report.get("behavior"), dict) or not isinstance(report["behavior"].get("summary"), dict):
            raise ValueError("Unrecognized report: expected sandbox summary or behavior.summary")
        if not isinstance(report.get("network"), dict):
            raise ValueError("Legacy report network must be an object")
        _validate_signatures(report)
        return report

    summary = report.get("summary")
    if not isinstance(summary, dict):
        raise ValueError("Sandbox summary must be an object")
    for count, events in SANDBOX_COUNTS.items():
        value = summary.get(count)
        if type(value) is not int or value < 0:
            raise ValueError(f"summary.{count} must be a non-negative integer")
        event_list = report.get(events)
        if not isinstance(event_list, list) or any(not isinstance(event, dict) for event in event_list):
            raise ValueError(f"{events} must be an array of event objects")
    _validate_signatures(report)
    return {
        **report,
        "behavior": {"summary": {
            "processes_created": summary["processes_created"],
            "num_files_written": summary["files_created"],
            "num_registry_keys_set": summary["registry_modifications"],
        }},
        # Explicit counts prevent DNS from being counted as connections and
        # preserve totals when arrays contain only a subset of the events.
        "network": {
            "num_network_connections": summary["network_connections"],
            "num_dns_requests": summary["dns_queries"],
            "dns": report["dns"],
        },
        "signatures": report.get("signatures", []),
    }


def _validate_signatures(report: dict[str, Any]) -> None:
    signatures = report.get("signatures", [])
    if not isinstance(signatures, list) or any(not isinstance(item, dict) for item in signatures):
        raise ValueError("signatures must be an array of objects")


def extract_features(report: dict[str, Any]) -> dict[str, int]:
    report = normalize_report(report)
    signatures = _as_list(report.get("signatures"))
    network = _as_dict(report.get("network"))
    behavior = _as_dict(report.get("behavior"))
    summary = _as_dict(behavior.get("summary"))

    network_connections = _count_network_connections(network)
    dns_requests = network.get("num_dns_requests", len(_as_list(network.get("dns"))))

    files_written = _first_int(
        summary,
        report,
        ["num_files_written", "files_written", "file_written", "files", "created_files"],
    )
    registry_keys_set = _first_int(
        summary,
        report,
        ["num_registry_keys_set", "registry_keys_set", "registry_written", "registry"],
    )
    processes_created = _first_int(
        summary,
        behavior,
        ["processes", "processes_created", "num_processes_created"],
    )

    # Signatures alone cannot establish that this run collected telemetry.
    # Zero activity is inconclusive; do not send it to training or scoring.
    if not any((processes_created, files_written, registry_keys_set,
                network_connections, dns_requests,
                _as_dict(report.get("summary")).get("remote_threads_injected", 0))):
        raise ValueError("NO_TELEMETRY: no activity was collected; analysis is inconclusive")

    max_signature_severity = max(
        (_safe_int(signature.get("severity"), 0) for signature in signatures),
        default=0,
    )

    has_persistence_signature = int(
        _has_keyword_match(report, signatures, PERSISTENCE_KEYWORDS)
        or _has_raw_persistence_match(report)
    )
    has_network_signature = int(
        _has_keyword_match(report, signatures, NETWORK_KEYWORDS) or network_connections > 0 or dns_requests > 0
    )

    feature_map = {
        "num_processes_created": processes_created,
        "num_files_written": files_written,
        "num_registry_keys_set": registry_keys_set,
        "num_network_connections": network_connections,
        "num_dns_requests": dns_requests,
        "num_signatures_matched": len(signatures),
        "max_signature_severity": max_signature_severity,
        "has_persistence_signature": has_persistence_signature,
        "has_network_signature": has_network_signature,
    }

    return {name: int(feature_map.get(name, 0)) for name in FEATURE_COLUMNS}


def calculate_risk_score(features: dict[str, int]) -> float:
    raw_score = 0.0
    raw_score += min(features["num_network_connections"], 25) * 0.05
    raw_score += min(features["num_dns_requests"], 25) * 0.04
    raw_score += min(features["num_signatures_matched"], 12) * 0.08
    raw_score += min(features["max_signature_severity"], 5) * 0.12
    raw_score += features["has_persistence_signature"] * 0.18
    raw_score += features["has_network_signature"] * 0.18
    raw_score += min(features["num_files_written"], 20) * 0.02
    raw_score += min(features["num_registry_keys_set"], 20) * 0.02

    probability = 1.0 / (1.0 + math.exp(-(raw_score - 1.25)))
    return round(probability, 3)


def classify_risk(risk_score: float) -> str:
    if risk_score >= 0.8:
        return "critical"
    if risk_score >= 0.6:
        return "high"
    if risk_score >= 0.4:
        return "medium"
    return "low"


def gather_evidence(report: dict[str, Any], features: dict[str, int]) -> list[str]:
    evidence: list[str] = []

    if features["num_network_connections"]:
        evidence.append(f"{features['num_network_connections']} network connection(s) observed")
    if features["num_dns_requests"]:
        evidence.append(f"{features['num_dns_requests']} DNS request(s) observed")
    if features["num_signatures_matched"]:
        evidence.append(f"{features['num_signatures_matched']} signature(s) matched")
    if features["has_persistence_signature"]:
        evidence.append("persistence-related behavior detected")
        evidence.extend(_raw_persistence_evidence(report))
    if features["has_network_signature"]:
        evidence.append("network-related behavior detected")

    signatures = _as_list(report.get("signatures"))
    for signature in signatures[:5]:
        name = str(signature.get("name") or signature.get("description") or "signature")
        severity = signature.get("severity", 0)
        evidence.append(f"signature: {name} (severity {severity})")

    return evidence


def _has_keyword_match(report: dict[str, Any], signatures: list[dict[str, Any]], keywords: list[str]) -> bool:
    haystack_parts: list[str] = []

    for signature in signatures:
        for key in ("name", "description", "short_description", "category"):
            value = signature.get(key)
            if value:
                haystack_parts.append(str(value))

        marks = signature.get("marks")
        if isinstance(marks, list):
            haystack_parts.extend(str(mark) for mark in marks)

    network = _as_dict(report.get("network"))
    for key in ("domains", "http", "hosts"):
        value = network.get(key)
        if isinstance(value, list):
            haystack_parts.extend(str(item) for item in value)

    haystack = " ".join(haystack_parts).lower()
    return any(keyword in haystack for keyword in keywords)


def _raw_persistence_matches(report: dict[str, Any]) -> list[str]:
    matches: list[str] = []
    registry_events = _as_list(report.get("registry"))
    process_events = _as_list(report.get("processes"))

    for event in registry_events:
        text = _event_text(event, ("target_object", "path", "key", "key_path", "registry_path", "name", "value_name"))
        if _contains_persistence_keyword(text):
            matches.append(f"registry persistence path: {text}")

    for event in process_events:
        text = _event_text(event, ("command_line", "commandline", "cmdline", "command", "image"))
        if _contains_scheduled_task_keyword(text):
            matches.append(f"scheduled-task command: {text}")

    return matches


def _has_raw_persistence_match(report: dict[str, Any]) -> bool:
    return bool(_raw_persistence_matches(report))


def _raw_persistence_evidence(report: dict[str, Any]) -> list[str]:
    return _raw_persistence_matches(report)[:5]


def _event_text(event: dict[str, Any], keys: tuple[str, ...]) -> str:
    values = [str(event[key]) for key in keys if event.get(key)]
    return " ".join(values).strip()


def _contains_persistence_keyword(text: str) -> bool:
    normalized = text.lower().replace("/", "\\")
    return bool(
        re.search(r"(?:^|\\)(?:run|runonce)(?:\\|$)", normalized)
        or _contains_scheduled_task_keyword(normalized)
        or any(keyword in normalized for keyword in ("autorun", "startup", "persistence"))
    )


def _contains_scheduled_task_keyword(text: str) -> bool:
    # Match operations that register/change persistence, not /Query, /Run,
    # /Delete, Get-ScheduledTask, or New-ScheduledTask (an unsaved object).
    schtasks = re.search(
        r'(?:^|[\\\s"\'])schtasks(?:\.exe)?["\']?\s+/(?:create|change)\b',
        text, re.IGNORECASE,
    )
    powershell = re.search(
        r'(?<![\w-])(?:register|set)-scheduledtask(?![\w-])',
        text, re.IGNORECASE,
    )
    return bool(schtasks or powershell)


def _count_network_connections(network: dict[str, Any]) -> int:
    if "num_network_connections" in network:
        return network["num_network_connections"]
    if not network:
        return 0

    hosts = _as_list(network.get("hosts"))
    if hosts:
        return len(hosts)

    total = 0
    for key in ("tcp", "udp", "icmp", "http"):
        total += len(_as_list(network.get(key)))
    return total


def _first_int(primary: dict[str, Any], secondary: dict[str, Any], keys: list[str]) -> int:
    for source in (primary, secondary):
        for key in keys:
            if key not in source:
                continue

            value = source.get(key)
            if isinstance(value, list):
                return len(value)
            if isinstance(value, dict):
                return len(value)
            if value is not None:
                return _safe_int(value, 0)

    return 0


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default
