"""Select and download an inert, hash-deduplicated PE holdout subset from HF.

Downloads individual single-PE ZIP archives from the pinned Thcrull dataset
revision. It never executes a sample. Existing development and historical-test
samples/archives are excluded using the local provenance manifests.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import defaultdict
from pathlib import Path, PurePosixPath
from typing import Any


REPO_ID = "Thcrull/win-exe-malware-analysis"
REVISION = "dbda5905c9dd0cb00acdc33d9a63dd5000381e16"
API_BASE = f"https://huggingface.co/api/datasets/{REPO_ID}/tree/{REVISION}"
RESOLVE_BASE = f"https://huggingface.co/datasets/{REPO_ID}/resolve/{REVISION}"
DEFAULT_OUT = Path("ML training data/pe-holdout")
MAX_PE_BYTES = 256 * 1024 * 1024
PE_SUFFIXES = {".exe", ".dll", ".sys", ".scr"}
MALWARE_ZIP_PASSWORD = "infected"


def _get_json(url: str) -> tuple[Any, str]:
    request = urllib.request.Request(url, headers={"User-Agent": "CS4398-static-ml-research/1.0"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response), response.headers.get("Link", "")


def list_archives(directory: str) -> list[dict[str, Any]]:
    """List ZIPs under one class folder, following the Hub's pagination links."""
    url = f"{API_BASE}/{directory}?recursive=true&expand=true&limit=50"
    result: list[dict[str, Any]] = []
    while url:
        rows, link = _get_json(url)
        result.extend(
            row for row in rows
            if row.get("type") == "file" and row.get("path", "").lower().endswith(".zip")
        )
        url = None
        for part in link.split(","):
            if 'rel="next"' in part:
                start, end = part.find("<"), part.find(">")
                if start >= 0 and end > start:
                    url = part[start + 1:end]
                    break
    return result


def load_used_provenance(root: Path) -> tuple[set[str], set[str]]:
    used_hashes: set[str] = set()
    used_archives: set[str] = set()
    for partition in ("development", "historical-test"):
        path = root / "ML training data" / partition / "manifest.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        for record in data.get("records", []):
            digest = record.get("sample_sha256")
            if isinstance(digest, str):
                used_hashes.add(digest.lower())
            archive = record.get("source_archive_reference_only")
            if isinstance(archive, str):
                used_archives.add(archive.lower())
    return used_hashes, used_archives


def candidates_for(label: int, used_hashes: set[str], used_archives: set[str],
                   root: Path) -> list[dict[str, Any]]:
    directory = "benign_samples" if label == 0 else "malware_samples"
    candidates = []
    for row in list_archives(directory):
        path = row["path"]
        if path.lower() in used_archives:
            continue
        # Malware archive names are the sample SHA-256. Benign archive names
        # are source file names, so their historical paths are the exclusion key.
        stem = PurePosixPath(path).stem.lower()
        if stem in used_hashes:
            continue
        candidates.append({
            "path": path, "archive_size": int(row["size"]), "label": label,
            "source_group": PurePosixPath(path).parent.name,
        })
    if len(candidates) < 300:
        raise ValueError(f"Only {len(candidates)} unused class-{label} archives are available; need 300")
    return candidates


def stratified_shuffle(rows: list[dict[str, Any]], seed: int) -> list[dict[str, Any]]:
    """Interleave benign source folders, then shuffle reproducibly within them."""
    rng = random.Random(seed)
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        groups[row["source_group"]].append(row)
    for values in groups.values():
        rng.shuffle(values)
    keys = sorted(groups)
    rng.shuffle(keys)
    result = []
    while any(groups.values()):
        for key in keys:
            if groups[key]:
                result.append(groups[key].pop())
    return result


def download_archive(row: dict[str, Any], archive_path: Path) -> str:
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    url = f"{RESOLVE_BASE}/{urllib.parse.quote(row['path'], safe='/')}?download=true"
    temp_path = archive_path.with_suffix(archive_path.suffix + ".part")
    digest = hashlib.sha256()
    byte_count = 0
    request = urllib.request.Request(url, headers={"User-Agent": "CS4398-static-ml-research/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=180) as response, temp_path.open("wb") as out:
            while chunk := response.read(1024 * 1024):
                byte_count += len(chunk)
                digest.update(chunk)
                out.write(chunk)
        if byte_count != row["archive_size"]:
            raise ValueError(f"archive size mismatch: expected {row['archive_size']}, received {byte_count}")
        temp_path.replace(archive_path)
        return digest.hexdigest()
    except Exception:
        temp_path.unlink(missing_ok=True)
        raise


def extract_pe(archive_path: Path, output_dir: Path) -> tuple[Path, str, int, str, bool]:
    """Read a bounded PE member without using ZIP path extraction.

    Several benign PortableApps bundles contain many files. Prefer a PE whose
    basename matches the outer archive name; otherwise choose a stable shallow
    executable path. Only the chosen member is streamed out.
    """
    with zipfile.ZipFile(archive_path) as archive:
        archive_stem = archive_path.stem.casefold()
        ranked = []
        for member in archive.infolist():
            if member.is_dir() or member.file_size <= 0 or member.file_size > MAX_PE_BYTES:
                continue
            member_name = PurePosixPath(member.filename)
            if member_name.is_absolute() or ".." in member_name.parts:
                continue
            suffix = member_name.suffix.lower()
            if suffix not in PE_SUFFIXES:
                continue
            encrypted = bool(member.flag_bits & 0x1) or member.compress_type == 99
            if not encrypted:
                try:
                    with archive.open(member) as candidate:
                        is_pe = candidate.read(2) == b"MZ"
                except (OSError, EOFError, zipfile.BadZipFile, RuntimeError):
                    continue
                if not is_pe:
                    continue
            exact = int(member_name.stem.casefold() != archive_stem)
            suffix_rank = {".exe": 0, ".scr": 1, ".dll": 2, ".sys": 3}[suffix]
            ranked.append(((exact, suffix_rank, len(member_name.parts), member.filename.casefold()), member, encrypted))
        if not ranked:
            raise ValueError("ZIP contains no bounded MZ executable member")
        _, member, encrypted = min(ranked, key=lambda item: item[0])
        member_name = PurePosixPath(member.filename)
        suffix = member_name.suffix.lower()

        output_dir.mkdir(parents=True, exist_ok=True)
        temp_path = output_dir / f".incoming-{archive_path.stem}.part"
        digest = hashlib.sha256()
        size = 0
        try:
            if encrypted:
                # MalwareBazaar sample archives use the conventional password.
                # 7-Zip handles AES ZIP entries; Python's stdlib does not.
                process = subprocess.Popen(
                    ["7z", "x", "-so", f"-p{MALWARE_ZIP_PASSWORD}",
                     str(archive_path), member.filename],
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                )
                assert process.stdout is not None
                try:
                    with temp_path.open("wb") as target:
                        while chunk := process.stdout.read(1024 * 1024):
                            size += len(chunk)
                            if size > MAX_PE_BYTES:
                                process.kill()
                                raise ValueError("sample exceeded maximum extraction size")
                            digest.update(chunk)
                            target.write(chunk)
                    if process.wait() != 0:
                        raise ValueError("could not decrypt/read malware archive with the dataset password")
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait()
            else:
                with archive.open(member) as source, temp_path.open("wb") as target:
                    while chunk := source.read(1024 * 1024):
                        size += len(chunk)
                        if size > MAX_PE_BYTES:
                            raise ValueError("sample exceeded maximum extraction size")
                        digest.update(chunk)
                        target.write(chunk)
            if size != member.file_size:
                raise ValueError("sample size does not match ZIP metadata")
            with temp_path.open("rb") as sample:
                if sample.read(2) != b"MZ":
                    raise ValueError("sample is not a PE/DOS executable (missing MZ header)")
            sha256 = digest.hexdigest()
            final_path = output_dir / f"{sha256}{suffix}"
            if final_path.exists():
                temp_path.unlink()
            else:
                temp_path.replace(final_path)
            return final_path, sha256, size, member.filename, encrypted
        except Exception:
            temp_path.unlink(missing_ok=True)
            raise


def make_record(candidate: dict[str, Any], archive_path: Path, archive_sha256: str,
                sample_path: Path, sample_sha256: str, sample_size: int,
                member_path: str, encrypted: bool, split: str, out_dir: Path) -> dict[str, Any]:
    label = candidate["label"]
    return {
        "split": split, "label": label,
        "class_name": "benign" if label == 0 else "malicious",
        "dataset_repo": REPO_ID, "dataset_revision": REVISION,
        "archive_repo_path": candidate["path"],
        "source_group": candidate["source_group"],
        "archive_local_path": archive_path.relative_to(out_dir).as_posix(),
        "archive_sha256": archive_sha256,
        "archive_member": member_path,
        "archive_member_encrypted": encrypted,
        "sample_local_path": sample_path.relative_to(out_dir).as_posix(),
        "sample_sha256": sample_sha256, "sample_size": sample_size,
    }


def save_checkpoint(path: Path, records: list[dict[str, Any]]) -> None:
    """Atomically rewrite the small record checkpoint after each sample."""
    temp_path = path.with_suffix(path.suffix + ".part")
    with temp_path.open("w", encoding="utf-8") as stream:
        for record in records:
            stream.write(json.dumps(record, sort_keys=True) + "\n")
        stream.flush()
        import os
        os.fsync(stream.fileno())
    temp_path.replace(path)


def recover_records(out_dir: Path, selected_by_label: dict[int, list[dict[str, Any]]],
                    excluded_hashes: set[str], total_per_class: int,
                    test_per_class: int) -> list[dict[str, Any]]:
    """Recover completed downloads from archives after an interrupted run."""
    checkpoint = out_dir / "records.jsonl"
    if checkpoint.exists():
        records = [json.loads(line) for line in checkpoint.read_text(encoding="utf-8").splitlines() if line]
        counts = {label: sum(record.get("label") == label for record in records) for label in (0, 1)}
        if any(count > total_per_class for count in counts.values()):
            raise ValueError("checkpoint has more samples per class than requested")
        return records

    records: list[dict[str, Any]] = []
    seen_hashes = set(excluded_hashes)
    audit_path = out_dir / "download-audit.jsonl"
    for label in (0, 1):
        recovered = 0
        for candidate in selected_by_label[label]:
            archive_path = out_dir / "archives" / candidate["path"]
            if not archive_path.is_file() or archive_path.name.endswith(".part"):
                continue
            try:
                archive_sha256 = hashlib.sha256(archive_path.read_bytes()).hexdigest()
                sample_path, sample_sha256, sample_size, member_path, encrypted = extract_pe(
                    archive_path, out_dir / "samples" / ("benign" if label == 0 else "malware")
                )
                if sample_sha256 in seen_hashes:
                    audit_entry = {**candidate, "archive_sha256": archive_sha256,
                                   "sample_sha256": sample_sha256, "status": "duplicate_skipped"}
                else:
                    seen_hashes.add(sample_sha256)
                    split = "validation" if recovered < total_per_class - test_per_class else "test"
                    record = make_record(candidate, archive_path, archive_sha256, sample_path,
                                         sample_sha256, sample_size, member_path, encrypted, split, out_dir)
                    records.append(record)
                    recovered += 1
                    audit_entry = {**candidate, "archive_sha256": archive_sha256,
                                   "sample_sha256": sample_sha256, "status": "recovered"}
                with audit_path.open("a", encoding="utf-8") as stream:
                    stream.write(json.dumps(audit_entry, sort_keys=True) + "\n")
            except (OSError, ValueError, zipfile.BadZipFile, subprocess.SubprocessError) as exc:
                archive_path.unlink(missing_ok=True)
                with audit_path.open("a", encoding="utf-8") as stream:
                    stream.write(json.dumps({**candidate, "status": "rejected",
                                             "reason": str(exc)[:300]}, sort_keys=True) + "\n")
            if recovered >= total_per_class:
                break
    save_checkpoint(checkpoint, records)
    return records


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--seed", type=int, default=4398)
    parser.add_argument("--validation-per-class", type=int, default=100)
    parser.add_argument("--test-per-class", type=int, default=200)
    parser.add_argument("--dry-run", action="store_true",
                        help="List the deterministic selection and estimated download size without downloading")
    args = parser.parse_args()
    if args.validation_per_class <= 0 or args.test_per_class <= 0:
        parser.error("validation/test counts must be positive")

    root = Path(__file__).resolve().parents[1]
    out_dir = args.out_dir if args.out_dir.is_absolute() else root / args.out_dir
    manifest_path = out_dir / "manifest.csv"
    if manifest_path.exists():
        parser.error(f"{manifest_path} already exists; choose a new --out-dir")

    try:
        used_hashes, used_archives = load_used_provenance(root)
        total_per_class = args.validation_per_class + args.test_per_class
        selected_by_label = {}
        for label in (0, 1):
            candidates = candidates_for(label, used_hashes, used_archives, root)
            if label == 0:
                candidates = stratified_shuffle(candidates, args.seed)
            else:
                random.Random(args.seed + 1).shuffle(candidates)
            selected_by_label[label] = candidates
            sizes = sum(row["archive_size"] for row in candidates[:total_per_class])
            print(f"class {label}: {len(candidates)} unused; planned {total_per_class} archives, "
                  f"{sizes:,} compressed bytes", flush=True)

        if args.dry_run:
            planned = [row for values in selected_by_label.values() for row in values[:total_per_class]]
            print(json.dumps({
                "dataset_revision": REVISION,
                "planned_archives": len(planned),
                "estimated_download_bytes": sum(row["archive_size"] for row in planned),
                "estimated_download_gib": round(sum(row["archive_size"] for row in planned) / 1024**3, 3),
                "counts_by_class": {str(label): total_per_class for label in (0, 1)},
                "source_group_counts": {
                    str(label): {
                        group: sum(row["source_group"] == group for row in values[:total_per_class])
                        for group in sorted({row["source_group"] for row in values[:total_per_class]})
                    }
                    for label, values in selected_by_label.items()
                },
            }, indent=2))
            return

        out_dir.mkdir(parents=True, exist_ok=True)
        archive_root, sample_root = out_dir / "archives", out_dir / "samples"
        excluded_hashes = set(used_hashes)
        records = recover_records(out_dir, selected_by_label, excluded_hashes,
                                  total_per_class, args.test_per_class)
        selected_hashes = {record["sample_sha256"] for record in records}
        recovered_archive_paths = {record["archive_repo_path"] for record in records}
        if len(selected_hashes) != len(records):
            raise ValueError("checkpoint/recovery contains duplicate sample hashes")
        checkpoint_path = out_dir / "records.jsonl"
        audit_path = out_dir / "download-audit.jsonl"
        recovered_counts = {label: sum(record["label"] == label for record in records) for label in (0, 1)}
        for label in (0, 1):
            needed = total_per_class - recovered_counts[label]
            for candidate in selected_by_label[label]:
                if needed == 0:
                    break
                if candidate["path"] in recovered_archive_paths:
                    continue
                relative_archive = Path(candidate["path"])
                archive_path = archive_root / relative_archive
                output_class = "benign" if label == 0 else "malware"
                try:
                    zip_sha256 = download_archive(candidate, archive_path)
                    sample_path, sample_sha256, sample_size, member_path, encrypted = extract_pe(
                        archive_path, sample_root / output_class
                    )
                    if sample_sha256 in excluded_hashes or sample_sha256 in selected_hashes:
                        audit_entry = {
                            **candidate, "archive_sha256": zip_sha256,
                            "sample_sha256": sample_sha256, "status": "duplicate_skipped",
                        }
                        with audit_path.open("a", encoding="utf-8") as stream:
                            stream.write(json.dumps(audit_entry, sort_keys=True) + "\n")
                        archive_path.unlink(missing_ok=True)
                        if sample_path.exists() and sample_path.name.startswith(sample_sha256):
                            # Preserve a file already selected under the same digest.
                            if sample_sha256 not in selected_hashes:
                                sample_path.unlink(missing_ok=True)
                        continue
                    selected_hashes.add(sample_sha256)
                    split = ("validation" if needed > args.test_per_class else "test")
                    records.append(make_record(candidate, archive_path, zip_sha256, sample_path,
                                               sample_sha256, sample_size, member_path, encrypted,
                                               split, out_dir))
                    recovered_archive_paths.add(candidate["path"])
                    save_checkpoint(checkpoint_path, records)
                    audit_entry = {**candidate, "archive_sha256": zip_sha256,
                                   "sample_sha256": sample_sha256, "status": "selected"}
                    with audit_path.open("a", encoding="utf-8") as stream:
                        stream.write(json.dumps(audit_entry, sort_keys=True) + "\n")
                    needed -= 1
                    if sum(recovered_counts.values()) + (total_per_class - needed - recovered_counts[label]) % 20 == 0:
                        print(f"prepared class-{label}: {total_per_class - needed}/{total_per_class}", flush=True)
                except (OSError, ValueError, zipfile.BadZipFile, urllib.error.URLError) as exc:
                    audit_entry = {**candidate, "status": "rejected", "reason": str(exc)[:300]}
                    with audit_path.open("a", encoding="utf-8") as stream:
                        stream.write(json.dumps(audit_entry, sort_keys=True) + "\n")
                    if archive_path.exists():
                        archive_path.unlink()
                    print(f"skip {candidate['path']}: {exc}", file=sys.stderr, flush=True)
                    time.sleep(0.1)
            if needed:
                raise RuntimeError(f"could only prepare {total_per_class - needed}/{total_per_class} unique class-{label} PEs")

        with manifest_path.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(records[0]))
            writer.writeheader()
            writer.writerows(records)
        summary = {
            "dataset_repo": REPO_ID, "dataset_revision": REVISION,
            "selection_seed": args.seed, "records": len(records),
            "counts_by_split_and_label": {
                f"{split}_{label}": sum(r["split"] == split and r["label"] == label for r in records)
                for split in ("validation", "test") for label in (0, 1)
            },
            "old_record_sha256_excluded": len(used_hashes),
            "old_archive_paths_excluded": len(used_archives),
            "unique_sample_sha256": len({r["sample_sha256"] for r in records}),
            "limitations": [
                "Same-source evaluation only; this subset comes from the PE model's original dataset.",
                "Dataset labels are source-derived and have not been independently adjudicated.",
                "SHA separation does not establish family/software-group independence.",
                "Files are prepared for static analysis only and must not be executed.",
            ],
        }
        (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(summary, indent=2))
    except (OSError, json.JSONDecodeError, urllib.error.URLError, ValueError, RuntimeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
