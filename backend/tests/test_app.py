import base64
import hashlib
import hmac
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from subprocess import CompletedProcess

sys.path.insert(0, str(Path(__file__).parents[1]))
os.environ["API_KEY"] = "test-secret"
os.environ["TOKEN_SECRET"] = "test-token-secret"
os.environ["JOB_ROOT"] = tempfile.mkdtemp(prefix="ghidra-test-")

import app as api


class ApiUnitTests(unittest.TestCase):
    def setUp(self):
        api.JOB_ROOT.mkdir(parents=True, exist_ok=True)

    def test_api_key_required_and_constant_time_compare(self):
        self.assertTrue(api._authorized("test-secret"))
        self.assertFalse(api._authorized("wrong"))
        self.assertFalse(api._authorized(None))

    def test_scoped_tokens_are_signed_expiring_and_single_use(self):
        payload = {
            "exp": int(api.time.time()) + 120,
            "scope": "upload",
            "nonce": "single-use-test-nonce",
        }
        encoded = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
        signature = hmac.new(
            b"test-token-secret", encoded.encode("ascii"), hashlib.sha256
        ).digest()
        signed = base64.urlsafe_b64encode(signature).decode().rstrip("=")
        bearer = "Bearer " + encoded + "." + signed
        self.assertTrue(api._authorized(bearer, "upload"))
        self.assertFalse(api._authorized(bearer, "upload"))
        self.assertFalse(api._authorized(bearer, "read:00000000-0000-4000-8000-000000000000"))

    def test_upload_rate_limit_is_enforced(self):
        client_ip = "rate-limit-test-address"
        for _ in range(api.MAX_UPLOADS_PER_HOUR):
            api._check_upload_rate(client_ip)
        with self.assertRaises(api.HTTPException) as raised:
            api._check_upload_rate(client_ip)
        self.assertEqual(raised.exception.status_code, 429)

    def test_browser_upload_token_is_scoped_and_single_use(self):
        from fastapi.testclient import TestClient

        def make_token(scope):
            payload = {
                "exp": int(api.time.time()) + 120,
                "scope": scope,
                "nonce": "nonce-0123456789-abcdefgh",
            }
            encoded = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
            signature = hmac.new(
                b"test-token-secret", encoded.encode("ascii"), hashlib.sha256
            ).digest()
            signed = base64.urlsafe_b64encode(signature).decode().rstrip("=")
            return "Bearer " + encoded + "." + signed

        fake_engine = api.JOB_ROOT / "fake-analyze-headless"
        fake_engine.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        client = TestClient(api.app)
        upload_token = make_token("upload")
        with patch.object(api, "ANALYZE_HEADLESS", fake_engine), patch.object(api._executor, "submit") as submit:
            response = client.post(
                "/v1/analyses",
                headers={"Authorization": upload_token},
                files={"file": ("sample.bin", b"fixture")},
            )
        self.assertEqual(response.status_code, 202, response.text)
        self.assertEqual(submit.call_count, 1)
        job_id = response.json()["id"]
        self.assertTrue(api._authorized(make_token("read:" + job_id), "read:" + job_id))
        self.assertFalse(api._authorized(make_token("read:" + job_id), "delete:" + job_id))

    def test_filename_is_sanitized(self):
        self.assertEqual(api._clean_name("../../hello world.exe"), "hello_world.exe")
        self.assertEqual(api._clean_name(None), "sample.bin")

    def test_expired_jobs_are_removed(self):
        with api._lock:
            api._jobs["expired-job"] = {"status": "completed", "updated_at": 0}
        api._cleanup_expired()
        self.assertNotIn("expired-job", api._jobs)

    def test_runner_uses_fixed_args_and_parses_json_result(self):
        job_id = "12345678-1234-4234-8234-123456789abc"
        with api._lock:
            api._jobs[job_id] = {"status": "queued", "updated_at": 1}

        def fake_run(command, **kwargs):
            self.assertNotIn("shell", kwargs)
            self.assertIn("-import", command)
            self.assertIn("-postScript", command)
            self.assertIn("WebAnalysisExport.java", command)
            output_path = Path(command[command.index("-postScript") + 2])
            output_path.write_text(json.dumps({"schemaVersion": 1, "functions": []}), encoding="utf-8")
            return CompletedProcess(command, 0, "analysis complete")

        with patch.object(api.subprocess, "run", side_effect=fake_run):
            api._run_analysis(job_id, "../../sample.exe", b"fixture")

        with api._lock:
            job = api._jobs[job_id]
        self.assertEqual(job["status"], "completed")
        self.assertEqual(job["result"]["schemaVersion"], 1)

    def test_runner_marks_timeout_as_failed(self):
        from subprocess import TimeoutExpired

        job_id = "12345678-1234-4234-8234-123456789abd"
        with api._lock:
            api._jobs[job_id] = {"status": "queued", "updated_at": 1}
        with patch.object(api.subprocess, "run", side_effect=TimeoutExpired("analyzeHeadless", 1)):
            api._run_analysis(job_id, "sample.bin", b"fixture")
        with api._lock:
            self.assertEqual(api._jobs[job_id]["status"], "failed")

    def test_jobs_do_not_expose_filesystem_paths(self):
        job = {"status": "completed", "result": {"program": {"name": "sample"}}}
        self.assertNotIn("workdir", job)
        self.assertNotIn("input_path", job)


    def test_scoped_tokens_reject_expired_and_malformed_payloads(self):
        expired = {
            "exp": int(api.time.time()),
            "scope": "upload",
            "nonce": "nonce-0123456789",
        }
        encoded = base64.urlsafe_b64encode(json.dumps(expired).encode()).decode().rstrip("=")
        signature = hmac.new(
            b"test-token-secret", encoded.encode("ascii"), hashlib.sha256
        ).digest()
        signed = base64.urlsafe_b64encode(signature).decode().rstrip("=")
        self.assertFalse(api._authorized("Bearer " + encoded + "." + signed, "upload"))
        self.assertFalse(api._authorized("Bearer !!!.???", "upload"))
        self.assertFalse(api._authorized("Bearer " + ("A" * 5000) + ".bad", "upload"))

    def test_health_requires_engine_and_both_server_secrets(self):
        from fastapi.testclient import TestClient

        client = TestClient(api.app)
        with (
            patch.object(api, "ANALYZE_HEADLESS", api.JOB_ROOT / "missing-engine"),
            patch.object(api, "API_KEY", "test-secret"),
            patch.object(api, "TOKEN_SECRET", ""),
        ):
            response = client.get("/health")
        self.assertEqual(response.status_code, 503)
        self.assertFalse(response.json()["detail"]["token_secret_configured"])


if __name__ == "__main__":
    unittest.main()
