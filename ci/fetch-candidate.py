"""Retrieve an attested main candidate into private staging storage on Linux."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

REPO = "VinnyBitties/CS-4398-Project"
WORKFLOW = ".github/workflows/main-ci.yml"


def gh(*args):
    return subprocess.check_output(["gh", *args])


def main_head():
    sha = json.loads(gh("api", f"repos/{REPO}/git/ref/heads/main"))["object"]["sha"]
    if not re.fullmatch("[0-9a-f]{40}", sha):
        raise ValueError("Invalid main commit from GitHub")
    return sha


def fetch(directory):
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / ".fetch.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        commit = main_head()
        runs = json.loads(gh("api", "--method", "GET",
                             f"repos/{REPO}/actions/workflows/main-ci.yml/runs",
                             "-f", "event=push", "-f", "branch=main", "-f", "status=success",
                             "-f", f"head_sha={commit}"))["workflow_runs"]
        run = next((r for r in runs if r["event"] == "push" and r["head_branch"] == "main"
                    and r["head_sha"] == commit and r["conclusion"] == "success"
                    and r["path"] == WORKFLOW and r["head_repository"]["full_name"] == REPO), None)
        if run is None:
            raise RuntimeError(f"No successful Main CI push run for current main {commit}")
        run_id = str(int(run["id"]))
        with tempfile.TemporaryDirectory(dir=directory) as scratch:
            gh("run", "download", run_id, "--repo", REPO, "--name", f"candidate-{commit}-{run_id}", "--dir", scratch)
            archive = Path(scratch) / "candidate.tar"
            gh("attestation", "verify", str(archive), "--repo", REPO, "--source-ref", "refs/heads/main",
               "--source-digest", commit, "--signer-workflow", f"{REPO}/{WORKFLOW}",
               "--deny-self-hosted-runners", "--predicate-type", "https://slsa.dev/provenance/v1")
            with tarfile.open(archive, "r:") as bundle:
                manifest = json.load(bundle.extractfile("release-manifest.json"))
                version = json.load(bundle.extractfile("website/version.json"))
            if manifest["format"] != "cfd-staging-candidate-v1" or manifest["commit"] != commit or version != {"commit": commit}:
                raise ValueError("Attested payload names another revision or release format")
            with archive.open("rb") as f:
                digest = hashlib.file_digest(f, "sha256").hexdigest()
            if main_head() != commit:
                raise RuntimeError("Main advanced during verification; retry against the new head")
            target = directory / f"{commit}-{digest}.tar"
            os.replace(archive, target)
        print(json.dumps({"commit": commit, "sha256": digest, "archive": str(target), "run": run["html_url"]}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="Private staging spool")
    os.umask(0o077)
    fetch(parser.parse_args().directory.resolve())
