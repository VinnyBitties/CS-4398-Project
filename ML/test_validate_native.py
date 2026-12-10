import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import validate_native as validation


class NativeValidationTests(unittest.TestCase):
    def test_behavioral_view_projects_only_attributed_runtime_features(self):
        rows = validation.load_cohort(validation.HANDOFF / "development" / "manifest.json", "development")[:1]
        scored, vectors, unavailable = validation.replay(rows, "behavioral")
        self.assertEqual(scored, rows)
        self.assertFalse(unavailable)
        all_features = validation.native.extract(validation.read_json(rows[0]["path"]), "targets")
        self.assertEqual(vectors[0].tolist(), [all_features[key] for key in validation.FEATURE_VIEWS["behavioral"]])
        self.assertTrue(all(key.startswith("dynamic_") for key in validation.FEATURE_VIEWS["behavioral"]))

    def test_threshold_uses_software_groups(self):
        # The benign variant with the highest score controls its group's false alarm.
        # The malicious variant with the lowest score controls whether its group is detected.
        rows = [{"label": label, "group": group} for label, group in
                [(0, "app"), (0, "app"), (1, "family"), (1, "family"), (1, "other")]]
        self.assertEqual(validation.choose_threshold(rows, [.3, .8, .85, .75, .9], .01), .9)

    def test_missing_capture_counts_in_coverage_and_end_to_end_recall(self):
        rows = [
            {"sha": "a", "label": 0, "group": "app"},
            {"sha": "b", "label": 1, "group": "family"},
            {"sha": "c", "label": 1, "group": "family"},
        ]
        outcomes = validation.outcomes(rows, rows[:2], [False, True])
        self.assertEqual(outcomes["coverage"], 2 / 3)
        self.assertEqual(outcomes["recall_among_scored"], 1)
        self.assertEqual(outcomes["recall_including_unscored"], .5)
        bounds = validation.group_bounds(rows, rows[:2], [False, True])
        self.assertEqual(bounds["malicious_groups_with_all_files_detected"], 0)

    def test_fresh_manifest_rejects_overlapping_group(self):
        with TemporaryDirectory() as temp:
            manifest = Path(temp) / "manifest.json"
            manifest.write_text(json.dumps({"records": [{
                "sample_sha256": "a" * 64, "software_group": "shared",
                "label": 0, "label_evidence": "Test evidence",
                "label_reviewer": "Test reviewer", "subgroup": "signed_installer",
                "native_input_path": None,
            }]}), encoding="utf-8")
            rows = validation.load_cohort(manifest, "fresh")
            with self.assertRaisesRegex(ValueError, "1 software groups"):
                validation.check_disjoint(rows, [], ["shared"])
            scored, _, unavailable = validation.replay(rows)
            self.assertEqual(scored, [])
            self.assertEqual(unavailable[0][1], "MISSING_NATIVE_REPORT")

    def test_fresh_report_cannot_relabel_a_different_executable(self):
        with TemporaryDirectory() as temp:
            report = Path(temp) / "native.json"
            report.write_text(json.dumps({"sha256": "b" * 64}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "identity disagrees"):
                validation.replay([{"sha": "a" * 64, "run_id": None, "path": report}])


if __name__ == "__main__":
    unittest.main()
