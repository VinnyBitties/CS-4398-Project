"""Build a reproducible staging candidate and verify its complete inventory against Git."""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PUBLIC_VERSION = "website/version.json"
MANIFEST = "release-manifest.json"
PUBLIC_TYPES = {".html", ".css", ".js", ".svg", ".mp3", ".png", ".ico", ".jpg", ".webp", ".woff2"}
CODE_TYPES = {".js", ".cjs", ".mjs", ".json", ".py", ".txt", ".yar"}
EXCLUDED_DIRS = {"uploads", "data", "datasets", "node_modules", "__pycache__", "ml training data"}


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def valid_path(name):
    path = PurePosixPath(name)
    if not re.fullmatch(r"[A-Za-z0-9_./-]+", name) or path.as_posix() != name or path.is_absolute():
        return False
    if any(p.startswith(".") or p.lower() in EXCLUDED_DIRS for p in path.parts):
        return False
    if name.startswith(("frontend/landing/", "frontend/layout/")):
        return path.suffix.lower() in PUBLIC_TYPES
    if name.startswith("website/"):
        return path.suffix.lower() in PUBLIC_TYPES and name != PUBLIC_VERSION
    if name in {"deploy/Dockerfile.app", "deploy/Dockerfile.parser", "deploy/compose.staging.yaml",
                "deploy/Caddyfile.staging", "deploy/check-health.js", "malware_detection/rules/LICENSE"}:
        return True
    if name in {"requirements.txt", "backend/package.json", "backend/package-lock.json"}:
        return True
    return name.startswith(("backend/src/", "backend/scripts/", "backend/signatures/", "malware_detection/",
                            "ML/", "llm-threat-intelligence/")) and path.suffix.lower() in CODE_TYPES


def json_bytes(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode()


def input_files(commit):
    if not re.fullmatch(r"[0-9a-f]{40}", commit) or git("rev-parse", "--verify", commit + "^{commit}").decode().strip() != commit:
        raise ValueError("Expected a full Git commit SHA")
    lines = git("show", commit + ":ci/runtime-files.txt").decode().splitlines()
    names = [line for line in lines if line and not line.startswith("#")]
    if len(set(names)) != len(names) or not all(valid_path(n) for n in names):
        raise ValueError("Invalid or duplicated runtime allowlist entry")
    required = {"website/index.html", "website/dashboard/home.html", "backend/src/server.js",
                "backend/package.json", "backend/package-lock.json"}
    # Demand an explicit decision when a new public asset or backend module is introduced.
    roots = ["frontend", "website", "backend/src", "backend/scripts", "backend/signatures"]
    inventory = git("ls-tree", "-r", "-z", "--name-only", commit, "--", *roots).decode().split("\0")
    required.update(p for p in inventory if valid_path(p))
    if PUBLIC_VERSION in inventory:
        raise ValueError(f"{PUBLIC_VERSION} is generated from the commit")
    missing = required.difference(names)
    if missing:
        raise ValueError("Add missing runtime inputs: " + ", ".join(sorted(missing)))
    tree = git("ls-tree", "-r", "-z", "--full-tree", commit, "--", *names)
    payload = {}
    total_size = 0
    for entry in tree.split(b"\0"):
        if not entry:
            continue
        meta, raw_name = entry.split(b"\t", 1)
        mode, kind, oid = meta.split()
        name = raw_name.decode()
        if mode not in (b"100644", b"100755") or kind != b"blob" or name not in names:
            raise ValueError("Release inputs must be regular tracked files: " + name)
        size = int(git("cat-file", "-s", oid.decode()))
        total_size += size
        if size > 12 * 1024**2 or total_size > 64 * 1024**2:
            raise ValueError("Runtime payload exceeds the reviewed size limits: " + name)
        payload[name] = git("cat-file", "blob", oid.decode())
        if payload[name].startswith(b"version https://git-lfs.github.com/spec/v1"):
            raise ValueError("A Git LFS pointer cannot serve as runtime content: " + name)
    if set(names) != payload.keys():
        raise ValueError("Missing Git files: " + ", ".join(sorted(set(names) - payload.keys())))
    payload[PUBLIC_VERSION] = json_bytes({"commit": commit})
    payload[MANIFEST] = json_bytes({
        "format": "cfd-staging-candidate-v1", "commit": commit,
        "sha256": {p: hashlib.sha256(data).hexdigest() for p, data in payload.items()},
    })
    return payload


def build(commit, target):
    payload = input_files(commit)
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as f:
        tmp = Path(f.name)
    try:
        with tarfile.open(tmp, "w", format=tarfile.USTAR_FORMAT) as bundle:
            for name, data in sorted(payload.items()):
                member = tarfile.TarInfo(name)
                member.mode, member.size = 0o644, len(data)
                bundle.addfile(member, io.BytesIO(data))
        tmp.replace(target)
    finally:
        tmp.unlink(missing_ok=True)


def verify(commit, target, destination=None):
    expected = input_files(commit)
    with tarfile.open(target, "r:") as bundle:
        if bundle.getnames() != sorted(expected):
            raise ValueError("Archive inventory differs from Git")
        for member in bundle:
            data = expected[member.name]
            if not member.isfile() or member.size != len(data) or bundle.extractfile(member).read() != data:
                raise ValueError("Archive data differs from Git: " + member.name)
        if destination is not None:
            destination.mkdir(parents=True, exist_ok=False)
            for member in bundle.getmembers():
                path = destination / member.name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(bundle.extractfile(member).read())
    with target.open("rb") as file:
        print(f"{commit}  {hashlib.file_digest(file, 'sha256').hexdigest()}  {len(expected)} files")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("build", "verify"):
        p = commands.add_parser(command)
        p.add_argument("commit")
        p.add_argument("archive", type=Path)
        if command == "verify":
            p.add_argument("--extract", type=Path)
    args = parser.parse_args()
    if args.command == "build":
        build(args.commit, args.archive)
    else:
        verify(args.commit, args.archive, args.extract)
