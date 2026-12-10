# Defines shared ML feature names, thresholds, dataset paths, and label constants.

# Increment when feature order or extraction semantics change.
FEATURE_SCHEMA_VERSION = "sysmon-behavior-v1"

FEATURE_COLUMNS = [
    "num_processes_created",
    "num_files_written",
    "num_registry_keys_set",
    "num_network_connections",
    "num_dns_requests",
    "num_signatures_matched",
    "max_signature_severity",
    "has_persistence_signature",   # binary persistence-behavior flag
    "has_network_signature",
]

# PDF byte and string features have a separate model and size limit.
PDF_FEATURE_SCHEMA_VERSION = "ember2024-pdf-v1"
PDF_MAX_BYTES = 25 * 1024 * 1024

SCRIPT_STATIC_SCHEMA_VERSION = "script-static-evidence-v1"
SCRIPT_STATIC_FORMATS = ("shell", "python")

# Independent schema for backend file_type/content_analysis reports. Keep this
# separate from behavioral features: the two report sources have different
# meaning and may be present for different files.
STATIC_FEATURE_SCHEMA_VERSION_V3 = "content-analysis-static-v3"
STATIC_FEATURE_SCHEMA_VERSION = "content-analysis-static-v4"
STATIC_CATEGORY_VALUES = [
    "executable", "installer", "office", "pdf", "script", "source",
    "archive", "shortcut", "web", "unknown",
]
STATIC_FORMAT_VALUES = [
    "pe", "dos", "elf", "macho", "java_class", "jar", "apk", "msi",
    "doc", "xls", "ppt", "ole", "docx", "xlsx", "pptx", "rtf", "onenote",
    "csv", "pdf", "powershell", "batch", "vbscript", "jscript", "wsf",
    "hta", "python", "shell", "c", "cpp", "c_header", "csharp", "go",
    "rust", "java", "zip", "rar", "7z", "gzip", "tar", "cab", "iso",
    "vhd", "img", "lnk", "internet_shortcut", "html", "svg", "chm", "text",
    "unknown",
]
STATIC_FINDING_IDS = [
    "activex_controls", "dde_field", "embedded_objects", "equation_editor_object",
    "excel4_macro_hint", "extension_mismatch", "high_entropy", "macro_autoexec",
    "macro_parse_error", "macro_suspicious_keywords", "member_base64_blob",
    "member_equation_editor_object", "member_extension_mismatch", "member_macro_autoexec",
    "member_macro_suspicious_keywords", "member_pdf_auto_javascript",
    "member_pdf_name_obfuscation", "member_unc_path_link", "ole_package",
    "remote_ole_object", "remote_template", "risky_members", "unc_path_link", "vba_macros",
]
STATIC_FEATURE_COLUMNS_V3 = [
    *(f"category_{value}" for value in STATIC_CATEGORY_VALUES),
    *(f"format_{value}" for value in STATIC_FORMAT_VALUES),
    "extension_mismatch", "file_truncated", "finding_count",
    "finding_severity_low", "finding_severity_medium", "finding_severity_high",
    *(f"finding_id_{finding_id}" for finding_id in STATIC_FINDING_IDS),
    "finding_id_unknown_count",
]
STATIC_FEATURE_COLUMNS = [
    *STATIC_FEATURE_COLUMNS_V3,
    # Counts from the analyzer's structured macro evidence. Persisted training
    # records store counts only, not extracted macro strings.
    "macro_autoexec_evidence_count",
    "macro_suspicious_keyword_evidence_count",
]
STATIC_CONTENT_SCHEMA_COLUMNS = {
    STATIC_FEATURE_SCHEMA_VERSION_V3: STATIC_FEATURE_COLUMNS_V3,
    STATIC_FEATURE_SCHEMA_VERSION: STATIC_FEATURE_COLUMNS,
}

# Independent schema for the malware_detection PE report.
STATIC_PE_FEATURE_SCHEMA_VERSION = "pe-static-v2"
STATIC_PE_ARCHITECTURES = ["x86", "x64", "ARM64", "Unknown"]
STATIC_PE_FEATURE_COLUMNS = [
    *(f"architecture_{value}" for value in STATIC_PE_ARCHITECTURES),
    "pe32", "pe32_plus", "is_dll", "file_size", "section_count",
    "section_entropy_mean", "section_entropy_max", "writable_sections",
    "executable_sections", "writable_executable_sections", "imported_dll_count",
    "imported_api_count", "delay_imported_dll_count", "delay_imported_api_count",
    "string_count", "parser_warning_count", "yara_completed", "yara_match_count",
    "reputation_available", "reputation_match", "known_benign_publisher",
]

DEFAULT_MALICIOUS_THRESHOLD = 0.5

PERSISTENCE_KEYWORDS = [
    "persistence",
    "autorun",
    "auto-run",
    "startup",
    "run key",
    "scheduled task",
    "task scheduler",
    "service install",
    "registry run",
]

NETWORK_KEYWORDS = [
    "network",
    "dns",
    "http",
    "https",
    "beacon",
    "c2",
    "command and control",
    "exfil",
    "exfiltration",
    "callback",
    "communication",
]

# --- Dataset / synthetic data paths -----------------------------------------
# Centralized here so synthetic_reports.py, build_dataset.py, and the eventual
# train_classifier.py / train_anomaly.py all agree on where things live.
# Swap SYNTHETIC_REPORTS_DIR for a real sandbox output directory once one exists
# -- nothing downstream needs to change.
 
from pathlib import Path
 
DATA_DIR = Path("data")
SYNTHETIC_REPORTS_DIR = DATA_DIR / "synthetic_reports"
MANIFEST_PATH = DATA_DIR / "manifest.csv"          # columns: report_path,label
FEATURES_CSV_PATH = DATA_DIR / "features.csv"      # columns: FEATURE_COLUMNS + label
 
# label convention used across the dataset: 1 = malicious, 0 = benign
LABEL_MALICIOUS = 1
LABEL_BENIGN = 0
