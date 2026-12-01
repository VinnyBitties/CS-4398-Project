"""Benign provider contract checks; no key or network calls."""
import json
import importlib.util
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from llm_analyzer import provider_payload, validate_output, response_schema


class ReportingTests(unittest.TestCase):
    def base_output(self):
        return {"summary": "Collection incomplete.", "risk": "unknown", "findings": [], "techniques": [], "limitations": [], "progression_gaps": [], "attack_progression": [], "recommendations": []}

    def test_egress_allowlist_excludes_sample_strings_credentials_and_commands(self):
        marker = "secret-password-do-not-export"
        payload = provider_payload({"filename": marker, "url": "https://user:pass@example.invalid/",
            "static_analysis": {"strings": {"sample": [marker]}, "pe": {"format": marker}},
            "dynamic_analysis": {"summary": {"process_count": marker}, "telemetry": {"processes": [{"command_line": marker}]}}})
        self.assertNotIn(marker, json.dumps(payload))
        self.assertNotIn("user:pass", json.dumps(payload))

    def test_incomplete_collection_cannot_be_low_risk(self):
        output = self.base_output()
        output["risk"] = "low"
        validated = validate_output(output, provider_payload({}))
        self.assertEqual(validated["risk"], "unknown")
        self.assertTrue(validated["limitations"])

    def test_fabricated_citation_or_technique_is_rejected(self):
        output = self.base_output()
        output["findings"] = [{"kind": "interpretation", "text": "Invented behavior", "evidence_ids": ["does-not-exist"]}]
        with self.assertRaises(ValueError):
            validate_output(output, provider_payload({}))
        output = self.base_output()
        output["techniques"] = [{"id": "T1055", "evidence_ids": ["dynamic.remote_thread"], "confidence": "possible"}]
        with self.assertRaises(ValueError):
            validate_output(output, provider_payload({}))

    def test_supported_mapping_is_possible_and_evidence_linked(self):
        payload = provider_payload({"dynamic_analysis": {"telemetry": {"remote_threads": [{"source": "benign fixture"}]}}})
        output = self.base_output()
        output["techniques"] = [{"id": "T1055", "evidence_ids": ["dynamic.remote_thread"], "confidence": "possible"}]
        self.assertEqual(validate_output(output, payload)["techniques"][0]["id"], "T1055")
        output["techniques"][0]["confidence"] = "confirmed"
        with self.assertRaises(ValueError):
            validate_output(output, payload)

    def test_only_unified_classifier_and_explicit_observation_kinds_are_supported(self):
        payload = provider_payload({"ml_analysis": {"status": "unavailable", "verdict": None, "score": None,
            "reason_code": "MODEL_MISSING"}, "stage_states": {"unified_ml": "unavailable", "static_ml": "complete"}})
        self.assertEqual(payload["stage_states"], {"unified_ml": "unavailable"})
        self.assertIn("ml.unified", [item["id"] for item in payload["evidence"]])
        output = self.base_output()
        output["findings"] = [{"kind": "observation", "text": "Model unavailable.", "evidence_ids": ["ml.unified"]}]
        self.assertTrue(validate_output(output, payload)["progression_gaps"])
        output["findings"][0]["kind"] = "proven_attack"
        with self.assertRaises(ValueError): validate_output(output, payload)

    def test_strict_provider_contract_has_no_optional_or_unknown_object_fields(self):
        payload = provider_payload({})
        schema = response_schema(payload)
        self.assertTrue(schema["json_schema"]["strict"])
        root = schema["json_schema"]["schema"]
        self.assertEqual(set(root["properties"]), set(self.base_output()))
        self.assertEqual(set(root["required"]), set(root["properties"]))
        self.assertFalse(root["additionalProperties"])
        finding = root["properties"]["findings"]["items"]
        self.assertFalse(finding["additionalProperties"])
        self.assertEqual(finding["properties"]["evidence_ids"]["items"]["enum"], [item["id"] for item in payload["evidence"]])

    def test_progression_cannot_cite_unobserved_evidence(self):
        output = self.base_output()
        output["attack_progression"] = [{"text": "Invented process execution", "evidence_ids": ["invented.process"]}]
        with self.assertRaises(ValueError): validate_output(output, provider_payload({}))


class BridgeErrorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("tested_llm_bridge", Path(__file__).resolve().parents[1] / "backend/scripts/llm_bridge.py")
        cls.bridge = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.bridge)

    def outcome(self, body, kind="BadRequestError"):
        error = type(kind, (Exception,), {})("private provider detail")
        error.body = body
        error.status_code = 400
        calls = []
        def generate(report):
            calls.append(report)
            raise error
        with patch.dict(os.environ, {"GROQ_API_KEY": "inert-provider-key"}):
            result = self.bridge.explain(SimpleNamespace(generate_llm_explanation=generate), {"fixture": True})
        self.assertEqual(len(calls), 1)
        return result

    def test_generated_schema_failure_is_retryable_without_disclosing_provider_body(self):
        detail = {"code": "json_validate_failed", "type": "invalid_request_error",
            "message": "progression_gaps/0 expected string; inert-provider-key", "failed_generation": "private generated body"}
        for body in (detail, {"error": detail}):
            result = self.outcome(body)
            self.assertEqual(result, {"explanation": None, "explanation_status": "error",
                "explanation_error": "GROQ_INVALID_OUTPUT", "retryable": True})
            self.assertNotIn("inert-provider-key", json.dumps(result))
            self.assertNotIn("private generated body", json.dumps(result))
            self.assertNotIn("progression_gaps", json.dumps(result))

    def test_other_400_and_malformed_provider_bodies_remain_permanent(self):
        for body in (None, "json_validate_failed", [], {}, {"code": "invalid_argument"},
                     {"error": "json_validate_failed"}, {"code": ["json_validate_failed"]},
                     {"error": {"code": "invalid_api_key"}}):
            with self.subTest(body=body):
                result = self.outcome(body)
                self.assertEqual(result["explanation_error"], "GROQ_REQUEST")
                self.assertFalse(result["retryable"])

    def test_error_code_does_not_override_authentication_classification(self):
        result = self.outcome({"code": "json_validate_failed"}, "AuthenticationError")
        self.assertEqual(result["explanation_error"], "GROQ_AUTH")
        self.assertFalse(result["retryable"])


if __name__ == "__main__":
    unittest.main()
