"""Feature extraction for independent PE and content-analysis report schemas."""
from __future__ import annotations

import math
import re
from typing import Any

from config import (
    SCRIPT_STATIC_FORMATS, STATIC_FEATURE_COLUMNS, STATIC_PE_ARCHITECTURES, STATIC_PE_FEATURE_COLUMNS,
)


def extract_static_features(file_type: dict[str, Any], content_analysis: dict[str, Any]) -> dict[str, int]:
    """Validate and flatten one file_type/content_analysis report pair."""
    if not isinstance(file_type, dict) or not isinstance(content_analysis, dict):
        raise ValueError("Expected file_type and content_analysis objects")
    category = file_type.get("category")
    format_name = file_type.get("format")
    if not isinstance(category, str) or not category:
        raise ValueError("file_type.category must be a non-empty string")
    if not isinstance(format_name, str) or not format_name:
        raise ValueError("file_type.format must be a non-empty string")
    if content_analysis.get("category") != category or content_analysis.get("format") != format_name:
        raise ValueError("file_type and content_analysis category/format must match")
    findings = content_analysis.get("findings")
    if not isinstance(findings, list) or any(not isinstance(item, dict) for item in findings):
        raise ValueError("content_analysis.findings must be an array of objects")

    values = {name: 0 for name in STATIC_FEATURE_COLUMNS}
    values[f"category_{_category(category)}"] = 1
    values[f"format_{_format(format_name)}"] = 1
    # risk_level is derived from findings and would leak the analyzer's decision.
    _risk(content_analysis.get("risk_level"))
    values["extension_mismatch"] = int(_boolean(file_type.get("extension_mismatch"), "extension_mismatch"))
    values["file_truncated"] = int(_boolean(file_type.get("truncated"), "truncated"))
    values["finding_count"] = len(findings)
    for finding in findings:
        finding_id, severity = finding.get("id"), finding.get("severity")
        if not isinstance(finding_id, str) or not finding_id:
            raise ValueError("Each finding.id must be a non-empty string")
        if not isinstance(severity, str) or severity not in {"low", "medium", "high"}:
            raise ValueError("Each finding.severity must be low, medium, or high")
        values[f"finding_severity_{severity}"] += 1
        feature_name = f"finding_id_{finding_id}"
        if feature_name in values:
            values[feature_name] += 1
        else:
            values["finding_id_unknown_count"] += 1
        if finding_id in {"macro_autoexec", "macro_suspicious_keywords"}:
            evidence = finding.get("evidence")
            evidence_count = finding.get("evidence_count")
            if isinstance(evidence, list):
                count = len(evidence)
            elif evidence_count is not None:
                count = _nonnegative_int(evidence_count, f"{finding_id}.evidence_count")
            else:
                count = 0
            feature = ("macro_autoexec_evidence_count" if finding_id == "macro_autoexec"
                       else "macro_suspicious_keyword_evidence_count")
            values[feature] += count
    return values


def extract_script_features(file_type: dict[str, Any], content_analysis: dict[str, Any]) -> dict[str, int | float]:
    """Use bounded static measurements and rule IDs without retaining source text or filenames."""
    counts = extract_static_features(file_type, content_analysis)
    if file_type["format"] not in SCRIPT_STATIC_FORMATS or file_type["category"] != "script":
        raise ValueError("Expected a standalone shell or Python script report.")
    details = content_analysis.get("details")
    if not isinstance(details, dict):
        raise ValueError("Script report is missing its measurements.")
    size = _nonnegative_int(file_type.get("size"), "file_type.size")
    lines = _nonnegative_int(details.get("lines"), "details.lines")
    entropy = details.get("entropy")
    if type(entropy) not in (int, float) or not math.isfinite(entropy) or not 0 <= entropy <= 8:
        raise ValueError("Script entropy must be a finite number between 0 and 8.")

    features = {
        "log_file_bytes": math.log1p(size), "log_line_count": math.log1p(lines), "entropy": entropy,
        **{key: counts[key] for key in ("finding_count", "finding_severity_low", "finding_severity_medium", "finding_severity_high")},
    }
    for finding in content_analysis["findings"]:
        rule_id = finding["id"]
        if not re.fullmatch(r"[a-z0-9_]{1,100}", rule_id):
            raise ValueError("Expected a simple static analysis rule ID.")
        key = f"rule_{rule_id}"
        features[key] = features.get(key, 0) + 1
    return features


def extract_pe_features(report: dict[str, Any], known_benign_publishers: set[str] | None = None) -> dict[str, int | float]:
    """Flatten one malware_detection PE report into its independent ML vector."""
    if not isinstance(report, dict) or not isinstance(report.get("pe"), dict):
        raise ValueError("Expected a PE static-analysis report")
    pe = report["pe"]
    if pe.get("format") not in {"PE32", "PE32+"}:
        raise ValueError("pe.format must be PE32 or PE32+")
    sections = report.get("sections")
    imports = report.get("imports")
    delay = report.get("delay_imports", {"dlls": [], "apis": []})
    warnings = report.get("parser_warnings", [])
    strings = report.get("strings", {})
    if not isinstance(sections, list) or any(not isinstance(item, dict) for item in sections):
        raise ValueError("sections must be an array of objects")
    if not isinstance(imports, dict) or not isinstance(delay, dict):
        raise ValueError("imports and delay_imports must be objects")
    if not isinstance(warnings, list) or not isinstance(strings, dict):
        raise ValueError("parser_warnings and strings must have valid report shapes")
    if type(strings.get("count")) is not int or strings["count"] < 0:
        raise ValueError("strings.count must be a non-negative integer")
    summary = report.get("summary", {})
    if not isinstance(summary, dict):
        raise ValueError("summary must be an object")
    dlls, apis = imports.get("dlls", []), imports.get("apis", [])
    delay_dlls, delay_apis = delay.get("dlls", []), delay.get("apis", [])
    for name, value in (("imports.dlls", dlls), ("imports.apis", apis),
                        ("delay_imports.dlls", delay_dlls), ("delay_imports.apis", delay_apis)):
        if not isinstance(value, list):
            raise ValueError(f"{name} must be an array")
    yara, reputation = report.get("yara"), report.get("hash_reputation")
    if yara is not None and not isinstance(yara, dict):
        raise ValueError("yara must be an object")
    if reputation is not None and not isinstance(reputation, dict):
        raise ValueError("hash_reputation must be an object")

    architecture = pe.get("architecture")
    architecture = architecture if architecture in STATIC_PE_ARCHITECTURES[:-1] else "Unknown"
    entropies = []
    for section in sections:
        entropy = section.get("entropy")
        if isinstance(entropy, (int, float)) and not isinstance(entropy, bool) and 0 <= entropy <= 8:
            entropies.append(float(entropy))
    values: dict[str, int | float] = {name: 0 for name in STATIC_PE_FEATURE_COLUMNS}
    values[f"architecture_{architecture}"] = 1
    values["pe32"] = int(pe["format"] == "PE32")
    values["pe32_plus"] = int(pe["format"] == "PE32+")
    values["is_dll"] = int(pe.get("is_dll") is True)
    values["file_size"] = _nonnegative_int(report.get("file_size"), "file_size")
    values["section_count"] = len(sections)
    values["section_entropy_mean"] = sum(entropies) / len(entropies) if entropies else 0.0
    values["section_entropy_max"] = max(entropies, default=0.0)
    values["writable_sections"] = sum(section.get("writable") is True for section in sections)
    values["executable_sections"] = sum(section.get("executable") is True for section in sections)
    values["writable_executable_sections"] = sum(
        section.get("writable") is True and section.get("executable") is True for section in sections
    )
    values["imported_dll_count"] = _count_or_len(summary, "imported_dll_count", dlls)
    values["imported_api_count"] = _count_or_len(summary, "imported_api_count", apis)
    values["delay_imported_dll_count"] = len(delay_dlls)
    values["delay_imported_api_count"] = len(delay_apis)
    values["string_count"] = strings["count"]
    values["parser_warning_count"] = len(warnings)
    values["yara_completed"] = int(yara is not None and yara.get("status") == "completed")
    matches = yara.get("matches", []) if yara else []
    if not isinstance(matches, list):
        raise ValueError("yara.matches must be an array")
    values["yara_match_count"] = len(matches)
    values["reputation_available"] = int(reputation is not None and reputation.get("status") in {"match", "no_match"})
    values["reputation_match"] = int(reputation is not None and reputation.get("matched") is True)
    signature = report.get("authenticode", {})
    if isinstance(signature, dict) and signature.get("status") == "verified":
        key = signature.get("publisher_key")
        values["known_benign_publisher"] = int(
            isinstance(key, str) and key in (known_benign_publishers or set())
        )
    return values


def _nonnegative_int(value: Any, name: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")
    return value


def _count_or_len(summary: dict[str, Any], key: str, items: list[Any]) -> int:
    return _nonnegative_int(summary.get(key, len(items)), f"summary.{key}")


def _category(value: str) -> str:
    normalized = value.lower()
    if normalized not in {"executable", "installer", "office", "pdf", "script", "source", "archive", "shortcut", "web", "unknown"}:
        raise ValueError(f"Unsupported file category: {value}")
    return normalized


def _format(value: str) -> str:
    normalized = value.lower()
    allowed = {
        "pe", "dos", "elf", "macho", "java_class", "jar", "apk", "msi", "doc", "xls", "ppt",
        "ole", "docx", "xlsx", "pptx", "rtf", "onenote", "csv", "pdf", "powershell", "batch",
        "vbscript", "jscript", "wsf", "hta", "python", "shell", "c", "cpp", "c_header", "csharp",
        "go", "rust", "java", "zip", "rar", "7z", "gzip", "tar", "cab", "iso", "vhd", "img",
        "lnk", "internet_shortcut", "html", "svg", "chm", "text", "unknown",
    }
    if normalized not in allowed:
        raise ValueError(f"Unsupported file format: {value}")
    return normalized


def _risk(value: Any) -> str:
    if not isinstance(value, str) or value not in {"none", "low", "medium", "high"}:
        raise ValueError("content_analysis.risk_level must be none, low, medium, or high")
    return value


def _boolean(value: Any, name: str) -> bool:
    if type(value) is not bool:
        raise ValueError(f"file_type.{name} must be a boolean")
    return value
