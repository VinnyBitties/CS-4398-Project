import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from static_predict import predict
from train_script_static import load_partitions, train


def fixture_records(script_format):
    records = []
    for split in ("train", "validation", "test"):
        for label in (0, 1):
            index = len(records)
            records.append({
                "sha256": f"{index:064x}", "software_group": f"fixture-{index}", "split": split, "label": label,
                "file_type": {"format": script_format, "category": "script", "size": 100 + label * 100,
                              "extension_mismatch": False, "truncated": False},
                "content_analysis": {
                    "format": script_format, "category": "script", "risk_level": "high" if label else "none",
                    "details": {"lines": 4 + label, "entropy": 3.25},
                    "findings": [{"id": "test_indicator", "severity": "high"}] if label else [],
                },
            })
    return records


class ScriptStaticTests(unittest.TestCase):
    def test_train_and_score_one_language_with_shared_features(self):
        for script_format in ("shell", "python"):
            with self.subTest(script_format=script_format), TemporaryDirectory() as temp:
                root = Path(temp)
                records = fixture_records(script_format)
                manifest = root / "input.json"
                manifest.write_text(json.dumps(records), encoding="utf-8")
                artifact = root / "model.joblib"
                report = train(SimpleNamespace(format=script_format, artifact=artifact, manifest=manifest,
                                               report=root / "evaluation.json", target_fpr=.01))
                self.assertEqual(report["test"]["n"], 2)
                self.assertEqual(report["same_test_rule_baseline"]["n"], 2)
                prediction = predict(records[-1], script_model_path=str(artifact))
                self.assertEqual(prediction["modality"], "script")
                self.assertEqual(prediction["threshold"], report["threshold"])
                other = "python" if script_format == "shell" else "shell"
                with self.assertRaisesRegex(ValueError, "incompatible feature schema"):
                    predict(fixture_records(other)[0], script_model_path=str(artifact))
                missing = predict(records[-1], content_model_path=str(artifact), script_model_path=str(root / "missing.joblib"))
                self.assertEqual(missing["reason"], "script_model_not_configured")

    def test_software_groups_cannot_cross_splits(self):
        records = fixture_records("shell")
        records[-1]["software_group"] = records[0]["software_group"]
        with TemporaryDirectory() as temp:
            manifest = Path(temp) / "input.json"
            manifest.write_text(json.dumps(records), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "shares a software group"):
                load_partitions(manifest, "shell")
