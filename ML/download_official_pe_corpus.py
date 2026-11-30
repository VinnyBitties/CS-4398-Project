"""Collect PE samples from pinned official Windows software distributions.

This only downloads archives and reads PE files as data; it never executes
samples. Extracted files are hash-deduplicated against existing local corpora.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "ML training data/pe-official"
MAX_SAMPLE_BYTES = 128 * 1024 * 1024

# These are publisher-controlled distribution endpoints. Notepad++ publishes
# the archive digest in its official GitHub release; VLC publishes a .sha256
# sidecar. Sysinternals is downloaded from Microsoft over HTTPS and each PE is
# separately Authenticode-verified by verify_official_pe_corpus.py.
SOURCES = (
    {
        "source_group": "Microsoft-Sysinternals-Nano",
        "archive_name": "SysinternalsSuite-Nano.zip",
        "url": "https://download.sysinternals.com/files/SysinternalsSuite-Nano.zip",
        "expected_archive_sha256": None,
        "publisher": "Microsoft",
    },
    {
        "source_group": "NotepadPlusPlus-8.9.9.1-x64",
        "archive_name": "npp.8.9.9.1.portable.x64.zip",
        "url": "https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.9.9.1/npp.8.9.9.1.portable.x64.zip",
        "expected_archive_sha256": "cbcefa34677e10fe6dd19802f7d6b3b9860cd6de62afeaae7680e09c51b47779",
        "publisher": "Notepad++",
    },
    {
        "source_group": "VideoLAN-VLC-3.0.24-x64",
        "archive_name": "vlc-3.0.24-win64.zip",
        "url": "https://download.videolan.org/pub/vlc/last/win64/vlc-3.0.24-win64.zip",
        "checksum_url": "https://download.videolan.org/pub/vlc/last/win64/vlc-3.0.24-win64.zip.sha256",
        "expected_archive_sha256": None,
        "publisher": "VideoLAN",
    },
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def download(url: str, destination: Path) -> str:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".part")
    digest = hashlib.sha256()
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "CS4398-PE-Corpus/1.0"})
        with urllib.request.urlopen(request, timeout=180) as response, temporary.open("wb") as stream:
            while chunk := response.read(1024 * 1024):
                digest.update(chunk)
                stream.write(chunk)
        temporary.replace(destination)
        return digest.hexdigest()
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def used_hashes() -> set[str]:
    hashes: set[str] = set()
    data_root = ROOT / "ML training data"
    for name in ("development", "historical-test", "pe-holdout", "pe-refinement", "pe-official"):
        manifest = data_root / name / "manifest.csv"
        if not manifest.is_file():
            continue
        with manifest.open(newline="", encoding="utf-8") as stream:
            for row in csv.DictReader(stream):
                value = row.get("sample_sha256", "").lower()
                if len(value) == 64:
                    hashes.add(value)
    return hashes


def read_expected_sidecar(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "CS4398-PE-Corpus/1.0"})
    with urllib.request.urlopen(request, timeout=30) as response:
        value = response.read(4096).decode("ascii", "replace").split()[0].lower()
    if len(value) != 64 or any(char not in "0123456789abcdef" for char in value):
        raise ValueError(f"invalid SHA-256 sidecar at {url}")
    return value


def extract_source(source: dict[str, Any], out_dir: Path,
                   known_hashes: set[str]) -> list[dict[str, Any]]:
    archive_path = out_dir / "archives" / source["archive_name"]
    expected = source["expected_archive_sha256"]
    if expected is None and source.get("checksum_url"):
        expected = read_expected_sidecar(source["checksum_url"])
    archive_sha = download(source["url"], archive_path)
    if expected is not None and archive_sha != expected:
        archive_path.unlink(missing_ok=True)
        raise ValueError(f"archive checksum mismatch for {source['archive_name']}: {archive_sha}")

    output_rows = []
    output_dir = out_dir / "samples" / source["source_group"]
    output_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive_path) as archive:
        for member in sorted(archive.infolist(), key=lambda item: item.filename.casefold()):
            member_path = PurePosixPath(member.filename)
            if member.is_dir() or member.file_size <= 0 or member.file_size > MAX_SAMPLE_BYTES:
                continue
            if member_path.suffix.lower() not in {".exe", ".dll", ".sys", ".scr"}:
                continue
            try:
                with archive.open(member) as stream:
                    prefix = stream.read(2)
                    if prefix != b"MZ":
                        continue
                    payload = prefix + stream.read()
            except (OSError, EOFError, RuntimeError, zipfile.BadZipFile):
                continue
            if len(payload) != member.file_size:
                continue
            digest = sha256_bytes(payload)
            status = "duplicate_sha256" if digest in known_hashes else "candidate"
            sample_path = output_dir / f"{digest}{member_path.suffix.lower()}"
            if status == "candidate":
                sample_path.write_bytes(payload)
                known_hashes.add(digest)
            output_rows.append({
                "source_group": source["source_group"], "publisher": source["publisher"],
                "source_url": source["url"], "archive_name": source["archive_name"],
                "archive_sha256": archive_sha, "expected_archive_sha256": expected or "",
                "archive_member": member.filename, "sample_local_path": str(sample_path.relative_to(out_dir)),
                "sample_sha256": digest, "sample_size": len(payload),
                "label": 0, "label_basis": "official_publisher_distribution_pending_signature_verification",
                "status": status,
            })
    return output_rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()
    out_dir = args.out_dir if args.out_dir.is_absolute() else ROOT / args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    seen = used_hashes()
    rows: list[dict[str, Any]] = []
    for source in SOURCES:
        print(f"Downloading {source['source_group']}...", flush=True)
        added = extract_source(source, out_dir, seen)
        print(f"  found {len(added)} PE files; unique new: "
              f"{sum(row['status'] == 'candidate' for row in added)}", flush=True)
        rows.extend(added)

    manifest = out_dir / "manifest.csv"
    fields = list(rows[0]) if rows else []
    with manifest.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    summary = {
        "sources": [{"source_group": row["source_group"], "publisher": row["publisher"],
                     "source_url": row["source_url"], "archive_sha256": row["archive_sha256"],
                     "expected_archive_sha256": row["expected_archive_sha256"]}
                    for row in rows if row["archive_member"] == min(
                        candidate["archive_member"] for candidate in rows
                        if candidate["source_group"] == row["source_group"]
                    )],
        "records": len(rows),
        "unique_new_candidates": sum(row["status"] == "candidate" for row in rows),
        "duplicates": sum(row["status"] == "duplicate_sha256" for row in rows),
        "label_note": "Candidates are not training eligible until per-file Authenticode verification passes.",
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
