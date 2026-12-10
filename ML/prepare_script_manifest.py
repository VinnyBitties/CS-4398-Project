"""Build a static training manifest from locally held scripts and independent labels."""

import argparse
import hashlib
import json
from pathlib import Path
import sys

from config import SCRIPT_STATIC_FORMATS
from train_script_static import partition_reports

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend" / "scripts"))
import content_analyze as analyzer


def read_records(path):
    records = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(records, list) or not all(isinstance(row, dict) for row in records):
        raise ValueError(f"{path.name} must contain a JSON array of objects.")
    return records


def extract_report(row, index_dir, script_format):
    sample = row.get("sample_path")
    if not isinstance(sample, str) or not sample.strip():
        raise ValueError("Every labeled sample needs a local sample_path.")
    path = index_dir / sample
    if not path.is_file():
        raise ValueError(f"No regular sample file at {path}.")

    with path.open("rb") as stream:
        data = stream.read(analyzer.MAX_FILE_BYTES + 1)
    if not data or len(data) > analyzer.MAX_FILE_BYTES:
        raise ValueError(f"{path.name} must be nonempty and within the analyzer's size limit.")
    if hashlib.sha256(data).hexdigest() != row.get("sha256"):
        raise ValueError(f"{path.name} does not match the SHA-256 assigned to its label.")

    filename = row.get("filename", path.name)
    if not isinstance(filename, str) or not filename.strip():
        raise ValueError("A sample filename must be a nonempty string.")
    file_type = analyzer.detect_bytes(data, filename)
    if file_type["format"] != script_format:
        raise ValueError(f"{path.name} was detected as {file_type['format']}, expected {script_format}.")
    file_type.update(analyzer_version=analyzer.ANALYZER_VERSION, size=len(data), truncated=False)
    findings, _, details = analyzer.analyze_detected(data, file_type, filename)
    findings = analyzer.dedupe(analyzer.filename_warnings(filename, file_type) + findings)
    return {
        **{key: row.get(key) for key in ("sha256", "label", "software_group", "split")},
        "file_type": file_type,
        "content_analysis": {
            "format": file_type["format"],
            "category": file_type["category"],
            "analyzer_version": analyzer.ANALYZER_VERSION,
            "details": {key: details[key] for key in ("lines", "entropy")},
            "findings": [{"id": item["id"], "severity": item["severity"]} for item in findings],
            "risk_level": analyzer.risk_level(findings),
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=SCRIPT_STATIC_FORMATS, required=True)
    parser.add_argument("--index", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, help="Optional existing manifest records for this format.")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose an unused output path.")

    try:
        records = read_records(args.baseline) if args.baseline else []
        index_dir = args.index.resolve().parent
        records.extend(extract_report(row, index_dir, args.format) for row in read_records(args.index))
        partitions = partition_reports(records, args.format)
        with args.output.open("x", encoding="utf-8") as stream:
            stream.write(json.dumps(records, indent=2, allow_nan=False) + "\n")
        print(json.dumps({split: len(rows) for split, rows in partitions.items()}))
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
