from datetime import datetime, timedelta, timezone
import json
import math
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from uuid import UUID

import validate_behavioral_formats as validation


def capture(sample_id, label, fmt="pdf"):
    digest = f"{sample_id:064x}"
    run, root, child, background = [str(UUID(int=value)) for value in (sample_id, 101, 102, 103)]
    zero = str(UUID(int=0))
    origin = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def time(seconds):
        return (origin + timedelta(seconds=seconds)).isoformat()

    telemetry = {name: [] for name in validation.LISTS}
    telemetry["processes"] = [
        {"process_guid": root, "parent_process_guid": zero, "timestamp": time(1),
         "attribution": "verified_sample_open"},
        {"process_guid": child, "parent_process_guid": root, "timestamp": time(2)},
        {"process_guid": background, "parent_process_guid": zero, "timestamp": time(3)},
    ]
    telemetry["network"] = [{"process_guid": background, "timestamp": time(4)}]
    telemetry["dns"] = [{"process_guid": child, "timestamp": time(5)}] * label
    telemetry["file_drops"] = [{"process_guid": child, "timestamp": time(32)}]
    report = {
        "job_id": run, "cleanup": {"status": "complete"}, "telemetry": telemetry,
        "collection": {
            "file_type": fmt, "capture_profile": "inert-test-profile", "status": "complete", "sha256": digest,
            "job_id": run, "started_at": time(0), "finished_at": time(35), "sample_process_guid": root,
            "attribution_schema": "cfd-process-guid-v1", "collector_version": "cfd-sysmon-v1",
            "sysmon_event_ids": [1, 3, 8, 11, 12, 13, 22], "raw_sha256": "f" * 64,
        },
    }
    binding = {"sha256": digest, "run_id": run}
    return {**binding, "schema_version": "cfd-unified-input-v1", "dynamic": {**binding, "report": report}}


class BehavioralFormatTests(unittest.TestCase):
    def test_pdf_features_only_use_the_verified_tree_and_window(self):
        payload = capture(1, 1)
        row = {"sha": payload["sha256"], "run_id": payload["run_id"]}
        features = validation.extract(payload, row, "pdf", "inert-test-profile")
        self.assertEqual(features, [math.log(2), 0, math.log(2), 0, 0, 0])
        payload["dynamic"]["report"]["telemetry"]["processes"][0]["attribution"] = "launcher_only"
        with self.assertRaisesRegex(validation.InputError, "No verified sample process"):
            validation.extract(payload, row, "pdf", "inert-test-profile")

    def test_pdf_holdout_uses_frozen_cutoff_and_rejects_overlap(self):
        with TemporaryDirectory() as temp:
            folder = Path(temp)

            def manifest(name, ids):
                records = []
                for sample_id in ids:
                    payload = capture(sample_id, sample_id % 2)
                    name_on_disk = f"{sample_id}.json"
                    (folder / name_on_disk).write_text(json.dumps(payload), encoding="utf-8")
                    records.append({
                        "sample_sha256": payload["sha256"], "run_id": payload["run_id"], "label": sample_id % 2,
                        "software_group": f"sample-{sample_id}", "subgroup": "inert-fixture",
                        "label_evidence": "Inert test assignment", "label_reviewer": "Test",
                        "native_input_path": name_on_disk,
                    })
                path = folder / f"{name}.json"
                path.write_text(json.dumps({"file_type": "pdf", "capture_profile": "inert-test-profile",
                                            "records": records}), encoding="utf-8")
                return path

            development = manifest("development", range(1, 41))
            holdout = manifest("holdout", range(41, 49))
            artifact = folder / "candidate.joblib"
            args = SimpleNamespace(manifest=development, artifact=artifact, target_fpr=.01, target_recall=.90)
            fitted = validation.fit(args)
            self.assertEqual(fitted["development"]["scored"], 40)
            with self.assertRaisesRegex(ValueError, "overlaps"):
                validation.evaluate(args)
            args.manifest = holdout
            result = validation.evaluate(args)
            self.assertEqual(result["threshold"], fitted["threshold"])
            self.assertEqual(result["holdout"]["scored"], 8)
            self.assertEqual(result["status"], "below_holdout_targets")


if __name__ == "__main__":
    unittest.main()
