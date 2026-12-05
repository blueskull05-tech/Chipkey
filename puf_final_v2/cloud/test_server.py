import hashlib
import hmac
import os
import sys
import tempfile
import unittest

CLOUD_DIR = os.path.dirname(os.path.abspath(__file__))
if CLOUD_DIR not in sys.path:
    sys.path.insert(0, CLOUD_DIR)


def make_key_payload(device_id="esp32-test", key_hex=None):
    key_hex = key_hex or ("ab" * 32)
    chk = hashlib.sha256(b"PUFFE-check" + bytes.fromhex(key_hex)).hexdigest()
    return {
        "device_id": device_id,
        "key": key_hex,
        "key_check": chk,
        "info": "SRAM-PUF-FE-v4|BCH(256,131,t=18)",
    }


class ServerTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.TemporaryDirectory()
        os.environ["CLOUD_DB"] = os.path.join(cls.tmpdir.name, "test.db")
        os.environ["CLOUD_ADMIN_TOKEN"] = "test-admin-token"
        import server
        cls.server = server
        cls.server.app.testing = True
        cls.client = server.app.test_client()
        cls.admin_hdr = {"X-Admin-Token": "test-admin-token"}

    @classmethod
    def tearDownClass(cls):
        cls.tmpdir.cleanup()

    def setUp(self):
        with self.server.app.app_context():
            d = self.server.db()
            for tbl in ("devices", "nonces", "tokens", "events", "telemetry", "jobs", "poll_nonces", "poll_challenges"):
                d.execute(f"DELETE FROM {tbl}")
        self.server.reset_nonce_rate_state()

    def test_register_and_replace_rules(self):
        payload = make_key_payload("dev-1")
        r = self.client.post("/api/register", json=payload)
        self.assertEqual(r.status_code, 403)

        r = self.client.post("/api/register", json=payload, headers=self.admin_hdr)
        self.assertEqual(r.status_code, 201)

        # Duplicate without ?replace=1 -> 409
        r = self.client.post("/api/register", json=payload, headers=self.admin_hdr)
        self.assertEqual(r.status_code, 409)

        # Replace with ?replace=1 -> 201
        old_key = bytes.fromhex("ab" * 32)
        nonce = self.client.get("/api/nonce?device_id=dev-1").get_json()["nonce"]
        sig = hmac.new(old_key, f"dev-1:{nonce}".encode(), hashlib.sha256).hexdigest()
        auth = self.client.post("/api/auth", json={"device_id": "dev-1", "nonce": nonce, "response": sig})
        self.assertEqual(auth.status_code, 200)
        old_token = auth.get_json()["token"]
        outstanding = self.client.get("/api/nonce?device_id=dev-1").get_json()["nonce"]

        payload2 = make_key_payload("dev-1", "cd" * 32)
        r = self.client.post("/api/register?replace=1", json=payload2, headers=self.admin_hdr)
        self.assertEqual(r.status_code, 201)
        self.assertEqual(self.client.get("/api/data", headers={"Authorization": f"Bearer {old_token}"}).status_code, 401)
        old_sig = hmac.new(old_key, f"dev-1:{outstanding}".encode(), hashlib.sha256).hexdigest()
        old_auth = self.client.post("/api/auth", json={"device_id": "dev-1", "nonce": outstanding, "response": old_sig})
        self.assertEqual(old_auth.status_code, 401)
        self.assertEqual(old_auth.get_json()["reason"], "replayed")

        # Blocked device cannot be replaced while blocked
        self.client.post("/api/devices/dev-1/block", headers=self.admin_hdr)
        r = self.client.post("/api/register?replace=1", json=payload, headers=self.admin_hdr)
        self.assertEqual(r.status_code, 409)

    def test_bad_key_check_rejected(self):
        payload = make_key_payload("dev-bad")
        payload["key_check"] = "00" * 32
        r = self.client.post("/api/register", json=payload, headers=self.admin_hdr)
        self.assertEqual(r.status_code, 400)

    def test_nonce_hmac_auth_replay_and_telemetry(self):
        key_hex = "12" * 32
        self.client.post("/api/register", json=make_key_payload("dev-2", key_hex), headers=self.admin_hdr)

        r = self.client.get("/api/nonce?device_id=dev-2")
        self.assertEqual(r.status_code, 200)
        nonce = r.get_json()["nonce"]
        self.assertEqual(len(nonce), 32)

        sig = hmac.new(bytes.fromhex(key_hex), f"dev-2:{nonce}".encode(), hashlib.sha256).hexdigest()
        r = self.client.post("/api/auth", json={"device_id": "dev-2", "nonce": nonce, "response": sig})
        self.assertEqual(r.status_code, 200)
        token = r.get_json()["token"]

        # Replay with same nonce must fail
        r = self.client.post("/api/auth", json={"device_id": "dev-2", "nonce": nonce, "response": sig})
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.get_json()["reason"], "replayed")

        # Protected data + telemetry with token
        r = self.client.get("/api/data", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(r.status_code, 200)

        # A device that is not polling is offline: telemetry is refused even with a valid token
        r = self.client.post("/api/telemetry", json={"temperature_c": 24.5}, headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(r.status_code, 409)

        # Once the device has polled (online), telemetry is accepted
        with self.server.app.app_context():
            self.server.db().execute("UPDATE devices SET last_seen=? WHERE device_id='dev-2'", (self.server.now(),))
        r = self.client.post("/api/telemetry", json={"temperature_c": 24.5}, headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(r.status_code, 200)

        # ...and refused again once the poll is older than ONLINE_SECS
        with self.server.app.app_context():
            self.server.db().execute("UPDATE devices SET last_seen=? WHERE device_id='dev-2'",
                                     (self.server.now() - self.server.ONLINE_SECS - 5,))
        r = self.client.post("/api/telemetry", json={"temperature_c": 24.5}, headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(r.status_code, 409)

        # Telemetry without token -> 401
        r = self.client.post("/api/telemetry", json={"temperature_c": 24.5})
        self.assertEqual(r.status_code, 401)

    def test_nonce_rate_limit_returns_retry_after(self):
        self.client.post("/api/register", json=make_key_payload("dev-rate"), headers=self.admin_hdr)
        old_limit = self.server.NONCE_RATE_LIMIT
        self.server.NONCE_RATE_LIMIT = 2
        try:
            self.assertEqual(self.client.get("/api/nonce?device_id=dev-rate").status_code, 200)
            self.assertEqual(self.client.get("/api/nonce?device_id=dev-rate").status_code, 200)
            limited = self.client.get("/api/nonce?device_id=dev-rate")
            self.assertEqual(limited.status_code, 429)
            self.assertEqual(limited.get_json()["error"], "nonce request rate limit exceeded")
            self.assertGreaterEqual(int(limited.headers["Retry-After"]), 1)
        finally:
            self.server.NONCE_RATE_LIMIT = old_limit
            self.server.reset_nonce_rate_state()

    def test_api_rejects_plain_http_outside_tests(self):
        self.server.app.testing = False
        try:
            response = self.client.get("/api/nonce?device_id=dev-http")
            self.assertEqual(response.status_code, 403)
            self.assertEqual(response.get_json()["error"], "HTTPS required for API requests")
        finally:
            self.server.app.testing = True

    def test_auth_failures_throttle_only_the_source_ip(self):
        self.client.post("/api/register", json=make_key_payload("dev-3"), headers=self.admin_hdr)
        attacker = {"REMOTE_ADDR": "192.0.2.10"}
        other = {"REMOTE_ADDR": "192.0.2.11"}
        for _ in range(5):
            nonce = self.client.get("/api/nonce?device_id=dev-3", environ_overrides=attacker).get_json()["nonce"]
            r = self.client.post("/api/auth", json={"device_id": "dev-3", "nonce": nonce, "response": "ff" * 32},
                                 environ_overrides=attacker)
            self.assertEqual(r.status_code, 401)

        # A fifth bad proof throttles only that source IP; the device remains usable elsewhere.
        r = self.client.get("/api/nonce?device_id=dev-3", environ_overrides=attacker)
        self.assertEqual(r.status_code, 429)
        r = self.client.get("/api/nonce?device_id=dev-3", environ_overrides=other)
        self.assertEqual(r.status_code, 200)

        # Unlock unknown device -> 404
        r = self.client.post("/api/devices/nonexistent/unlock", headers=self.admin_hdr)
        self.assertEqual(r.status_code, 404)

        # Unlock restores access
        r = self.client.post("/api/devices/dev-3/unlock", headers=self.admin_hdr)
        self.assertEqual(r.status_code, 200)
        r = self.client.get("/api/nonce?device_id=dev-3", environ_overrides=attacker)
        self.assertEqual(r.status_code, 200)

    def test_poll_requires_a_fresh_device_hmac(self):
        key_hex = "31" * 32
        self.client.post("/api/register", json=make_key_payload("dev-poll", key_hex), headers=self.admin_hdr)
        url = "/api/poll?device_id=dev-poll"
        self.client.post("/api/devices/dev-poll/trigger", headers=self.admin_hdr)
        challenge = self.client.get(url)
        self.assertEqual(challenge.status_code, 200)
        with self.server.app.app_context():
            state = self.server.db().execute("SELECT state FROM jobs WHERE device_id='dev-poll'").fetchone()[0]
            self.assertEqual(state, "queued")
        nonce = challenge.get_json()["nonce"]
        proof = hmac.new(bytes.fromhex(key_hex), f"poll:dev-poll:{nonce}".encode(), hashlib.sha256).hexdigest()
        headers = {"X-Device-Nonce": nonce, "X-Device-Proof": proof}
        self.assertEqual(self.client.post(url).status_code, 401)
        wrong = self.client.post(url, headers={"X-Device-Nonce": nonce, "X-Device-Proof": "ff" * 32})
        self.assertEqual(wrong.status_code, 401)
        good = self.client.post(url, headers=headers)
        self.assertEqual(good.status_code, 200)
        self.assertEqual(good.get_json()["command"], "authenticate")
        replay = self.client.post(url, headers=headers)
        self.assertEqual(replay.status_code, 401)
        self.assertEqual(replay.get_json()["error"], "unknown, expired, or replayed poll challenge")

        expired = self.client.get(url).get_json()["nonce"]
        with self.server.app.app_context():
            self.server.db().execute("UPDATE poll_challenges SET expires=? WHERE nonce=?",
                                     (self.server.now() - 1, expired))
        expired_proof = hmac.new(bytes.fromhex(key_hex), f"poll:dev-poll:{expired}".encode(), hashlib.sha256).hexdigest()
        rejected = self.client.post(url, headers={"X-Device-Nonce": expired, "X-Device-Proof": expired_proof})
        self.assertEqual(rejected.status_code, 401)

    def test_healthz(self):
        r = self.client.get("/healthz")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["status"], "ok")

    def test_attacks_page_served(self):
        r = self.client.get("/attacks")
        self.assertEqual(r.status_code, 200)
        r.close()

    def test_delete_erases_all_traces(self):
        self.client.post("/api/register", json=make_key_payload("dev-del"), headers=self.admin_hdr)
        self.client.get("/api/nonce?device_id=dev-del")
        r = self.client.delete("/api/devices/dev-del", headers=self.admin_hdr)
        self.assertEqual(r.status_code, 200)
        with self.server.app.app_context():
            d = self.server.db()
            for tbl in ("devices", "nonces", "tokens", "jobs", "events", "telemetry", "poll_nonces", "poll_challenges"):
                cnt = d.execute(f"SELECT COUNT(*) FROM {tbl} WHERE device_id='dev-del'").fetchone()[0]
                self.assertEqual(cnt, 0)


class TlsTestCase(unittest.TestCase):
    def test_certificate_generation(self):
        with tempfile.TemporaryDirectory() as td:
            os.environ["CLOUD_CERT_DIR"] = os.path.join(td, "certs")
            os.environ["CLOUD_FW_HEADER"] = os.path.join(td, "server_ca.h")
            import tls
            tls.CERT_DIR = os.environ["CLOUD_CERT_DIR"]
            tls.FW_HEADER = os.environ["CLOUD_FW_HEADER"]
            cert, key = tls.ensure_certificates(log=lambda *_: None)
            self.assertTrue(os.path.exists(cert))
            self.assertTrue(os.path.exists(key))
            ctx = tls.ssl_context(cert, key)
            self.assertIsNotNone(ctx)

            os.environ["CLOUD_CERT"] = cert
            os.environ["CLOUD_KEY"] = key
            os.environ["CLOUD_CA"] = os.path.join(os.environ["CLOUD_CERT_DIR"], "ca.crt")
            self.assertEqual(tls.ensure_certificates(log=lambda *_: None), (cert, key))
            os.environ.pop("CLOUD_CA")
            with self.assertRaises(SystemExit):
                tls.ensure_certificates(log=lambda *_: None)
            os.environ.pop("CLOUD_CERT")
            os.environ.pop("CLOUD_KEY")


if __name__ == "__main__":
    unittest.main()
