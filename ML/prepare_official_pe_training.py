"""Analyze verified publisher-signed PEs and export labeled benign train rows."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "malware_detection"))
from analyze import analyze_file  # noqa: E402
from authenticode import publisher_key  # noqa: E402


REPORT_FIELDS = (
    "schema_version", "filename", "file_size", "sha256", "yara", "hash_reputation",
    "pe", "sections", "parser_warnings", "imports", "delay_imports", "strings", "summary",
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def compact(report: dict[str, Any]) -> dict[str, Any]:
    result = {key: report[key] for key in REPORT_FIELDS if key in report and key != "strings"}
    strings = report.get("strings")
    count = strings.get("count") if isinstance(strings, dict) else None
    if type(count) is not int:
        count = report.get("summary", {}).get("string_count")
    if type(count) is int and count >= 0:
        result["strings"] = {"count": count}
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus-dir", type=Path, default=ROOT / "ML training data/pe-official")
    args = parser.parse_args()
    corpus = args.corpus_dir if args.corpus_dir.is_absolute() else ROOT / args.corpus_dir
    with (corpus / "train-manifest.csv").open(newline="", encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    records = []
    failures = []
    for index, row in enumerate(rows, 1):
        path = corpus / row["sample_local_path"]
        digest = row["sample_sha256"].lower()
        try:
            if row.get("signature_status") != "verified":
                raise ValueError("sample lacks verified publisher Authenticode signature")
            if sha256_file(path) != digest:
                raise ValueError("sample SHA-256 does not match the corpus manifest")
            raw_report = analyze_file(path, yara_timeout=5)
            if raw_report.get("sha256", "").lower() != digest:
                raise ValueError("analyzer SHA-256 does not match the corpus manifest")
            record = {"modality": "pe", "label": 0, "sha256": digest,
                      "report": compact(raw_report)}
            signer = row.get("signer_subject", "")
            key = publisher_key(signer)
            if key:
                record["report"]["authenticode"] = {
                    "status": "verified", "signer_subject": signer, "publisher_key": key,
                }
            records.append(record)
        except Exception as exc:
            failures.append({"sample_sha256": digest, "error": f"{type(exc).__name__}: {exc}"})
        if index % 10 == 0:
            print(f"analyzed {index}/{len(rows)}", flush=True)
    if failures:
        (corpus / "analysis-failures.json").write_text(json.dumps(failures, indent=2) + "\n")
        raise SystemExit(f"{len(failures)} samples failed; see analysis-failures.json")
    if len({row["sha256"] for row in records}) != len(records):
        raise ValueError("official training records contain duplicate hashes")
    output = corpus / "official-benign.json"
    output.write_text(json.dumps(records, separators=(",", ":")) + "\n", encoding="utf-8")
    print(json.dumps({"records": len(records), "sha256_unique": True,
                      "counts_by_source_group": {
                          group: sum(row["source_group"] == group for row in rows)
                          for group in sorted({row["source_group"] for row in rows})
                      }, "output": str(output)}, indent=2))


if __name__ == "__main__":
    main()
