"""Regression coverage for dataset exclusions, changed files and release ordering."""
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import release


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        git = lambda *args: subprocess.check_output(["git", *args], cwd=self.root)
        git("init", "-q")
        names = ["backend/package.json", "backend/package-lock.json", "backend/src/server.js",
                 "website/index.html", "website/dashboard/home.html"]
        for name in names + ["ML training data/records.json", "website/dataset.zip", "backend/.env"]:
            p = self.root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"fixture")
        (self.root / "ci").mkdir()
        (self.root / "ci/runtime-files.txt").write_text("\n".join(names))
        git("add", ".")
        git("-c", "user.name=CI fixture", "-c", "user.email=ci@example.invalid", "commit", "-qm", "fixture")
        self.commit = git("rev-parse", "HEAD").decode().strip()
        self.archive = self.root / "candidate.tar"
        root_patch = patch.object(release, "ROOT", self.root)
        root_patch.start()
        self.addCleanup(root_patch.stop)

    def test_source_snapshot_and_dataset_exclusions(self):
        (self.root / "website/index.html").write_bytes(b"uncommitted")
        release.build(self.commit, self.archive)
        with tarfile.open(self.archive) as t:
            self.assertEqual(t.extractfile("website/index.html").read(), b"fixture")
            self.assertEqual(json.load(t.extractfile(release.PUBLIC_VERSION)), {"commit": self.commit})
            self.assertTrue({"ML training data/records.json", "website/dataset.zip", "backend/.env"}.isdisjoint(t.getnames()))
        first = self.archive.read_bytes()
        release.build(self.commit, self.archive)
        self.assertEqual(first, self.archive.read_bytes())

    def test_reject_changed_payload_and_extra_member_before_extraction(self):
        release.build(self.commit, self.archive)
        original = self.archive.read_bytes()
        with self.archive.open("r+b") as f:
            with tarfile.open(fileobj=f) as t:
                offset = t.getmember("website/index.html").offset_data
            f.seek(offset)
            f.write(b"X")
        extracted = self.root / "extracted"
        with self.assertRaisesRegex(ValueError, "data differs"):
            release.verify(self.commit, self.archive, extracted)
        self.assertFalse(extracted.exists())
        self.archive.write_bytes(original)
        with tarfile.open(self.archive, "a") as t:
            t.addfile(tarfile.TarInfo("website/training.zip"))
        with self.assertRaisesRegex(ValueError, "inventory differs"):
            release.verify(self.commit, self.archive, extracted)
        self.assertFalse(extracted.exists())


@unittest.skipUnless(os.name == "posix", "Linux outbound staging fetcher")
class FetchTests(unittest.TestCase):
    def test_verify_before_publication_and_reject_superseded_run(self):
        fetch = runpy.run_path(str(Path(__file__).with_name("fetch-candidate.py")))["fetch"]
        sha = "a" * 40
        run = dict(id=12, event="push", head_branch="main", head_sha=sha, conclusion="success",
                   path=".github/workflows/main-ci.yml", head_repository={"full_name": "VinnyBitties/CS-4398-Project"},
                   html_url="https://example.invalid/run/12")

        for outcome in ("wrong-event", "unsigned", "superseded", "success"):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                calls = []
                def gh(*args):
                    calls.append(args)
                    if args[0] == "api":
                        return json.dumps({"workflow_runs": [dict(run, event="pull_request") if outcome == "wrong-event" else run]}).encode()
                    if args[0] == "run":
                        path = Path(args[args.index("--dir") + 1]) / "candidate.tar"
                        with tarfile.open(path, "w") as tar:
                            for name, payload in [(release.MANIFEST, {"format": "cfd-staging-candidate-v1", "commit": sha}),
                                                  (release.PUBLIC_VERSION, {"commit": sha})]:
                                data = json.dumps(payload).encode()
                                member = tarfile.TarInfo(name)
                                member.size = len(data)
                                tar.addfile(member, io.BytesIO(data))
                        return b""
                    self.assertEqual(args[:2], ("attestation", "verify"))
                    self.assertEqual(args[args.index("--source-digest") + 1], sha)
                    self.assertEqual(args[args.index("--source-ref") + 1], "refs/heads/main")
                    self.assertIn("--deny-self-hosted-runners", args)
                    if outcome == "unsigned":
                        raise subprocess.CalledProcessError(1, "gh attestation verify")
                    return b""
                heads = iter([sha, "b" * 40 if outcome == "superseded" else sha])
                with patch.dict(fetch.__globals__, {"gh": gh, "main_head": lambda: next(heads)}):
                    if outcome == "success":
                        with contextlib.redirect_stdout(io.StringIO()):
                            fetch(directory)
                        self.assertEqual(len(list(directory.glob(sha + "-*.tar"))), 1)
                    else:
                        with self.assertRaises((RuntimeError, subprocess.CalledProcessError)):
                            fetch(directory)
                        self.assertEqual(list(directory.glob("*.tar")), [])
                    if outcome == "wrong-event":
                        self.assertEqual(len(calls), 1)
