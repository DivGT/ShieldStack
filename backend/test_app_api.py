import json
import unittest
from unittest.mock import patch

import app as backend


class BackendApiTests(unittest.TestCase):
    def setUp(self):
        self.client = backend.app.test_client()

    def test_health_reports_ready_loopback_backend(self):
        response = self.client.get("/health")

        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertTrue(body["ready"])
        self.assertEqual(body["host"], "127.0.0.1")
        self.assertEqual(body["port"], 5000)

    def test_cors_allows_configured_extension_but_not_unrelated_origin(self):
        allowed = self.client.get(
            "/health",
            headers={"Origin": "chrome-extension://pkedfcbnndmpcjdelcmapgbamiobbgkm"}
        )
        denied = self.client.get(
            "/health",
            headers={"Origin": "https://example.invalid"}
        )

        self.assertEqual(
            allowed.headers.get("Access-Control-Allow-Origin"),
            "chrome-extension://pkedfcbnndmpcjdelcmapgbamiobbgkm"
        )
        self.assertNotIn("Access-Control-Allow-Origin", denied.headers)

    def test_scan_rejects_malformed_and_non_json_requests(self):
        malformed = self.client.post(
            "/scan",
            data='{"prompt":',
            content_type="application/json"
        )
        non_json = self.client.post("/scan", data="prompt=test")

        self.assertEqual(malformed.status_code, 400)
        self.assertEqual(malformed.get_json()["error"], "Malformed JSON request")
        self.assertEqual(non_json.status_code, 415)

    def test_scan_rejects_empty_oversized_and_invalid_custom_patterns(self):
        empty = self.client.post("/scan", json={"prompt": "  "})
        oversized = self.client.post(
            "/scan",
            json={"prompt": "x" * (backend.MAX_PROMPT_CHARS + 1)}
        )
        invalid_patterns = self.client.post(
            "/scan",
            json={"prompt": "hello", "custom_patterns": "not-an-array"}
        )

        self.assertEqual(empty.status_code, 400)
        self.assertEqual(oversized.status_code, 413)
        self.assertEqual(invalid_patterns.status_code, 400)

    def test_request_body_size_is_bounded(self):
        response = self.client.post(
            "/scan",
            data=b'{"prompt":"' + b"x" * (backend.app.config["MAX_CONTENT_LENGTH"] + 1),
            content_type="application/json"
        )

        self.assertEqual(response.status_code, 413)
        self.assertIn("64 KiB", response.get_json()["error"])

    def test_scan_redacts_multiple_sensitive_values_without_returning_samples(self):
        prompt = "Contact test@example.invalid or +91 9123456789."
        with (
            patch.object(backend, "load_user_blocklist", return_value={"custom_patterns": []}),
            patch.object(backend, "save_audit_log_entry") as save_audit
        ):
            response = self.client.post("/scan", json={"prompt": prompt})

        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertIn("[EMAIL_REDACTED]", result["sanitized_prompt"])
        self.assertIn("[PHONE_REDACTED]", result["sanitized_prompt"])
        self.assertNotIn(prompt, result["sanitized_prompt"])
        self.assertTrue(all("matched_sample" not in entity for entity in result["entities_detected"]))

        audit_entry = save_audit.call_args.args[0]
        self.assertNotIn("prompt", audit_entry)
        self.assertNotIn(prompt, json.dumps(audit_entry))
        self.assertNotIn("test@example.invalid", json.dumps(audit_entry))

    def test_scan_uses_specific_redaction_markers_for_aadhaar_and_pan(self):
        for aadhaar in ("5421 8901 2345", "5421-8901-2345", "542189012345"):
            with self.subTest(aadhaar_format=aadhaar):
                prompt = f"Test-only Aadhaar {aadhaar} and PAN ABCDE1234F."
                with (
                    patch.object(backend, "load_user_blocklist", return_value={"custom_patterns": []}),
                    patch.object(backend, "save_audit_log_entry")
                ):
                    response = self.client.post("/scan", json={"prompt": prompt})

                self.assertEqual(response.status_code, 200)
                result = response.get_json()
                self.assertEqual(
                    result["sanitized_prompt"],
                    "Test-only Aadhaar [AADHAAR_REDACTED] and PAN [PAN_REDACTED]."
                )
                rules = [entity["rule"] for entity in result["entities_detected"]]
                self.assertIn("aadhaar", rules)
                self.assertIn("pan", rules)

    def test_audit_records_rule_ids_instead_of_matched_custom_text(self):
        private_phrase = "private phrase"
        with (
            patch.object(backend, "load_user_blocklist", return_value={"custom_patterns": []}),
            patch.object(backend, "save_audit_log_entry") as save_audit
        ):
            response = self.client.post(
                "/scan",
                json={
                    "prompt": f"This contains a {private_phrase}.",
                    "custom_patterns": [private_phrase]
                }
            )

        self.assertEqual(response.status_code, 200)
        audit_entry = save_audit.call_args.args[0]
        self.assertNotIn(private_phrase, json.dumps(audit_entry))
        self.assertIn("custom_blocklist", audit_entry["triggered_rules"])

    def test_custom_blocklist_is_normalized_and_participates_in_scan(self):
        with (
            patch.object(backend, "load_user_blocklist", return_value={"custom_patterns": []}),
            patch.object(backend, "save_audit_log_entry")
        ):
            response = self.client.post(
                "/scan",
                json={
                    "prompt": "This contains a restricted phrase.",
                    "custom_patterns": ["  RESTRICTED   phrase  ", "restricted phrase"]
                }
            )

        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["custom_patterns"], ["restricted phrase"])
        self.assertIn("[CUSTOM_BLOCKED]", result["sanitized_prompt"])

    def test_custom_blocklist_endpoint_persists_normalized_phrases(self):
        with patch.object(backend, "USER_BLOCKLIST_PATH") as blocklist_path:
            blocklist_path.exists.return_value = False
            with patch.object(backend, "save_user_blocklist") as save_blocklist:
                response = self.client.post(
                    "/user-blocklist",
                    json={"custom_patterns": ["  Keep   This ", "keep this", ""]}
                )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["blocklist"], ["keep this"])
        save_blocklist.assert_called_once_with({"custom_patterns": ["keep this"]})

    def test_hash_is_deterministic_for_equivalent_metadata(self):
        first = {"action": "SANITIZE", "rules": ["email", "phone"], "length": 20}
        reordered = {"length": 20, "rules": ["email", "phone"], "action": "SANITIZE"}

        self.assertEqual(backend.create_hash(first), backend.create_hash(reordered))
        self.assertEqual(len(backend.create_hash(first)), 64)


if __name__ == "__main__":
    unittest.main()
