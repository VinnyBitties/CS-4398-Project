"""Download a small hash-verified benign PE corpus from official app pages.

Only PortableApps.com package links are followed. Packages are integrity-checked
against the SHA-256 printed on each app page, their signature status is
recorded, and they are inspected with 7-Zip; no installer or sample is executed.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import subprocess
import urllib.parse
import urllib.request
from pathlib import Path, PurePosixPath
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "ML training data/portableapps-official"
APPS = [
    ("utilities/7-zip_portable", "train"),
    ("internet/winscp_portable", "train"),
    ("utilities/peazip_portable", "train"),
    ("internet/filezilla_portable", "train"),
    ("utilities/crystaldiskinfo_portable", "train"),
    ("utilities/winmerge_portable", "train"),
    ("internet/pidgin_portable", "train"),
    ("internet/putty_portable", "train"),
    ("utilities/windirstat_portable", "train"),
    ("internet/qbittorrent_portable", "evaluation"),
    ("music_video/audacity_portable", "evaluation"),
    ("graphics_pictures/gimp_portable", "evaluation"),
    ("office/abiword_portable", "evaluation"),
    ("utilities/bleachbit_portable", "evaluation"),
]
EXECUTABLE_HINTS = {
    "7-zip_portable": "7zfm.exe",
    "winscp_portable": "winscp.exe",
    "peazip_portable": "peazip.exe",
    "filezilla_portable": "filezilla.exe",
    "crystaldiskinfo_portable": "diskinfo64.exe",
    "winmerge_portable": "winmergeu.exe",
    "pidgin_portable": "pidgin-portable.exe",
    "putty_portable": "putty.exe",
    "windirstat_portable": "windirstat.exe",
    "qbittorrent_portable": "qbittorrent.exe",
    "audacity_portable": "audacity.exe",
    "gimp_portable": "gimp-3.2.exe",
    "abiword_portable": "abiword.exe",
    "bleachbit_portable": "bleachbit.exe",
}
MAX_PACKAGE_BYTES = 120 * 1024 * 1024


def fetch(url: str, timeout: int = 30):
    request = urllib.request.Request(url, headers={"User-Agent": "CS4398-StaticML/1.0"})
    return urllib.request.urlopen(request, timeout=timeout)


def page_metadata(slug: str) -> dict[str, str]:
    page_url = f"https://portableapps.com/apps/{slug}"
    with fetch(page_url) as response:
        if not response.geturl().startswith("https://portableapps.com/"):
            raise ValueError(f"Unexpected app page host for {slug}")
        page = response.read().decode("utf-8", "replace")
    marker = page.find("SHA256 Hash:")
    hash_match = re.search(r"\bh=([0-9a-f]{64})\b", page, re.I)
    if not hash_match and marker >= 0:
        hash_match = re.search(r"\b([0-9a-f]{64})\b", page[marker:], re.I)
    link = re.search(r'href=["\']([^"\']*downloading/\?a=[^"\']+\.paf\.exe)', page, re.I)
    if not hash_match or not link:
        raise ValueError(f"Official page did not expose a package link and SHA-256: {page_url}")
    href = html.unescape(link.group(1))
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(urllib.parse.urljoin(page_url, href)).query)
    for key in ("a", "d", "f"):
        if key not in query or not query[key]:
            raise ValueError(f"Malformed official download link: {page_url}")
    filename = Path(query["f"][0]).name
    if not filename.lower().endswith(".paf.exe"):
        raise ValueError(f"Unexpected package filename: {filename}")
    redirect = "https://portableapps.com/redir2/?" + urllib.parse.urlencode({
        "a": query["a"][0], "s": query.get("s", ["s"])[0],
        "d": query["d"][0], "f": filename,
    })
    return {"page_url": page_url, "package_filename": filename,
            "published_package_sha256": (hash_match.group(1) if hash_match.lastindex else hash_match.group(0)).lower(),
            "official_redirect_url": redirect}


def download_verified_package(metadata: dict[str, str], destination: Path) -> int:
    expected = metadata["published_package_sha256"]
    if destination.is_file() and sha256_file(destination) == expected:
        return destination.stat().st_size
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".part")
    digest, size = hashlib.sha256(), 0
    try:
        with fetch(metadata["official_redirect_url"], timeout=60) as response:
            final_host = urllib.parse.urlsplit(response.geturl()).hostname or ""
            if not final_host.endswith(".portableapps.com"):
                raise ValueError(f"Package redirect left PortableApps.com: {final_host}")
            with temporary.open("wb") as output:
                while chunk := response.read(1024 * 1024):
                    size += len(chunk)
                    if size > MAX_PACKAGE_BYTES:
                        raise ValueError(f"Package exceeds {MAX_PACKAGE_BYTES} byte limit")
                    digest.update(chunk)
                    output.write(chunk)
        if digest.hexdigest() != expected:
            raise ValueError(f"Published package SHA-256 mismatch for {destination.name}")
        temporary.replace(destination)
        return size
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def archive_executables(package: Path) -> list[tuple[str, int]]:
    result = subprocess.run(["7z", "l", "-slt", str(package)], capture_output=True,
                            text=True, timeout=60, check=False)
    if result.returncode != 0:
        raise ValueError(f"7-Zip could not inspect {package.name}: {result.stderr[-300:]}")
    candidates = []
    for block in re.split(r"\n\s*\n", result.stdout):
        path_match = re.search(r"(?m)^Path = (.+)$", block)
        size_match = re.search(r"(?m)^Size = (\d+)$", block)
        if not path_match or not size_match:
            continue
        member = path_match.group(1).strip()
        normalized = PurePosixPath(member)
        lower = member.casefold()
        if (normalized.is_absolute() or ".." in normalized.parts or
                normalized.suffix.casefold() != ".exe" or
                not lower.startswith("app/") or
                any(token in lower for token in ("/appinfo/", "/launcher/", "uninstall", "updater")) or
                "uninstaller.exe" in normalized.name.casefold()):
            continue
        candidates.append((member, int(size_match.group(1))))
    if not candidates:
        raise ValueError(f"No app executable found in {package.name}")
    return sorted(candidates, key=lambda row: (-row[1], row[0].casefold()))


def extract_member(package: Path, member: str, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("wb") as output:
        result = subprocess.run(["7z", "x", "-so", str(package), member],
                                stdout=output, stderr=subprocess.PIPE, timeout=120, check=False)
    if result.returncode != 0:
        destination.unlink(missing_ok=True)
        raise ValueError(f"Could not read {member}: {result.stderr.decode(errors='replace')[-300:]}")
    with destination.open("rb") as sample:
        if sample.read(2) != b"MZ":
            destination.unlink(missing_ok=True)
            raise ValueError(f"Selected package member is not a PE: {member}")


def load_existing_hashes() -> set[str]:
    hashes: set[str] = set()
    for path in (ROOT / "ML training data/pe-official/train.json",
                 ROOT / "ML training data/pe-official-evaluation/validation.json",
                 ROOT / "ML training data/pe-official-evaluation/test.json",
                 ROOT / "ML training data/pe-holdout/train.json",
                 ROOT / "ML training data/pe-holdout/validation.json",
                 ROOT / "ML training data/pe-holdout/test.json",
                 ROOT / "ML training data/pe-refinement/train.json"):
        if not path.is_file():
            continue
        try:
            records = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        if isinstance(records, list):
            hashes.update(str(row.get("sha256", "")).lower() for row in records if isinstance(row, dict))
    return hashes


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()
    out = args.out_dir if args.out_dir.is_absolute() else ROOT / args.out_dir
    out.mkdir(parents=True, exist_ok=True)
    existing = load_existing_hashes()
    rows: list[dict[str, Any]] = []
    failures = []
    for slug, split in APPS:
        try:
            meta = page_metadata(slug)
            package = out / "packages" / meta["package_filename"]
            size = download_verified_package(meta, package)
            safe_slug = slug.rsplit("/", 1)[-1]
            members = archive_executables(package)
            hint = EXECUTABLE_HINTS[safe_slug].casefold()
            matching = [item for item in members if PurePosixPath(item[0]).name.casefold() == hint]
            if not matching:
                raise ValueError(f"Expected primary executable {hint} was not found in the package")
            member, _member_size = matching[0]
            sample_path = out / "samples" / split / f"{safe_slug}.exe"
            extract_member(package, member, sample_path)
            digest = sha256_file(sample_path)
            if digest in existing:
                raise ValueError(f"sample SHA-256 already appears in existing PE records: {digest}")
            from authenticode import verify_authenticode
            package_signature = verify_authenticode(str(package))
            sample_signature = verify_authenticode(str(sample_path))
            sys_path = str(ROOT / "malware_detection")
            import sys
            if sys_path not in sys.path:
                sys.path.insert(0, sys_path)
            from analyze import analyze_file
            from prepare_pe_evaluation import compact_report
            analyzed = compact_report(analyze_file(sample_path, yara_timeout=5))
            if analyzed.get("sha256", "").lower() != digest:
                raise ValueError("static analyzer SHA-256 did not match extracted executable")
            if sample_signature.get("status") == "verified":
                analyzed["authenticode"] = sample_signature
            record = {"modality": "pe", "label": 0, "sha256": digest,
                      "report": analyzed, "source_name": slug,
                      "label_basis": "official_portableapps_page_and_matching_published_package_sha256"}
            rows.append({"app_slug": slug, "split": split, **meta,
                         "package_sha256": meta["published_package_sha256"], "package_size": size,
                         "package_signature_status": package_signature.get("status"),
                         "package_signer": package_signature.get("signer_subject"),
                         "package_publisher_key": package_signature.get("publisher_key"),
                         "sample_member": member, "sample_sha256": digest,
                         "sample_size": sample_path.stat().st_size,
                         "sample_signature_status": sample_signature.get("status"),
                         "sample_signer_subject": sample_signature.get("signer_subject"),
                         "sample_publisher_key": sample_signature.get("publisher_key"),
                         "sample_path": sample_path.relative_to(out).as_posix(),
                         "record": record})
            existing.add(digest)
            print(f"prepared {split}: {slug} -> {member} ({sample_signature.get('status')})", flush=True)
        except Exception as exc:
            failures.append({"app_slug": slug, "error": f"{type(exc).__name__}: {exc}"})
            print(f"failed {slug}: {exc}", file=__import__('sys').stderr, flush=True)
    if failures:
        (out / "failures.json").write_text(json.dumps(failures, indent=2) + "\n", encoding="utf-8")
        raise SystemExit(f"{len(failures)} PortableApps samples failed; refusing partial corpus")
    train = [row["record"] for row in rows if row["split"] == "train"]
    evaluation = [row["record"] for row in rows if row["split"] == "evaluation"]
    if not train or not evaluation:
        raise SystemExit("Both train and evaluation app splits must contain records")
    for filename, records in (("benign-train.json", train), ("benign-evaluation.json", evaluation)):
        (out / filename).write_text(json.dumps(records, separators=(",", ":")) + "\n", encoding="utf-8")
    (out / "failures.json").unlink(missing_ok=True)
    for row in rows:
        row.pop("record")
    (out / "manifest.json").write_text(json.dumps({
        "source": "PortableApps.com official app pages and download endpoint",
        "train_records": len(train), "evaluation_records": len(evaluation),
        "train_apps": [slug for slug, split in APPS if split == "train"],
        "evaluation_apps": [slug for slug, split in APPS if split == "evaluation"],
        "samples": rows,
        "limitations": ["The official package hash and signature support distribution provenance, not runtime safety.",
                        "Each app contributes one selected PE; application-level generalization remains limited."],
    }, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
