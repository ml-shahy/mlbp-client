"""Retry budget, circuit breaker and Retry-After handling in MlbpClient.

    python3 -m unittest test_mlbp_resilience -v
"""
import datetime
import json
import os
import tempfile
import time
import unittest
import uuid

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import mlbp_client as m

SESSION = m.MlbpSession("partner-1", "sess-0001-abcdef", "key-0001", "token-token-token-token",
                        m.b64(bytes(32)), m.b64(bytes([7]) * 32))
KEY = "order-000000000001"


class _Resp:
    def __init__(self, status, content, headers=None):
        self.status_code, self.content, self.headers = status, content, headers or {}


class FakeServer:
    """requests.Session stand-in: decrypts each envelope and answers with `handler(path)`."""

    def __init__(self):
        self.sent, self.handler = [], None

    def post(self, url, json=None, timeout=None, allow_redirects=False, headers=None):
        path = url.split("bp.example.test", 1)[1]
        self.sent.append(path)
        self._req = (path, json["message_id"])
        return self.handler(path)

    def reply(self, status, body):
        path, request_id = self._req
        ctx = m.AadContext("sandbox", SESSION.partner_id, SESSION.session_id, SESSION.key_id, "POST", path)
        mid, ts, nonce = str(uuid.uuid4()), int(time.time() * 1000), os.urandom(12)
        ct, tag = m.encrypt(bytes([7]) * 32, nonce, m.response_aad(ctx, mid, ts, status, request_id),
                            json.dumps(body).encode())
        return _Resp(status, json.dumps({
            "protocol_version": m.VERSION, "session_id": SESSION.session_id, "key_id": SESSION.key_id,
            "message_id": mid, "response_to_message_id": request_id, "timestamp": ts,
            "nonce": m.b64(nonce), "ciphertext": m.b64(ct), "tag": m.b64(tag)}).encode())


def _ok(state="SUCCEEDED"):
    return {"success": True, "code": state, "message": "", "data": {"state": state}}


class ResilienceTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "partner-1")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
                .sign(key, hashes.SHA256()))
        cls.cert_file, cls.key_file = os.path.join(cls.dir.name, "c.pem"), os.path.join(cls.dir.name, "k.pem")
        with open(cls.cert_file, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(cls.key_file, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def setUp(self):
        self.server = FakeServer()
        self.now = 1000.0

    def client(self, max_retries=2, **res):
        c = m.MlbpClient("https://bp.example.test", "sandbox", SESSION, cert_file=self.cert_file,
                         key_file=self.key_file, max_retries=max_retries, retry_backoff=0.001,
                         resilience=m.Resilience(**res))
        c._http = self.server
        c._now = lambda: self.now
        return c

    def test_rate_limited_is_retried_after_retry_after(self):
        answers = [_Resp(429, b"<html>429</html>", {"Retry-After": "0"})]
        self.server.handler = lambda p: answers.pop() if answers else self.server.reply(200, _ok())
        r = self.client().topup(KEY, "0790000000", 10)
        self.assertEqual(r.code, "SUCCEEDED")
        self.assertEqual(len(self.server.sent), 2)

    def test_retry_after_longer_than_limit_is_not_waited_for(self):
        self.server.handler = lambda p: _Resp(429, b'{"error":"RATE_LIMITED"}', {"Retry-After": "120"})
        c = self.client()
        with self.assertRaises(m.MlbpProtocolError) as e:
            c.balance()
        self.assertEqual(e.exception.retry_after, 120.0)
        with self.assertRaises(m.MlbpOutcomeUnknown):
            c.topup(KEY, "0790000000", 10)
        self.assertEqual(len(self.server.sent), 2)

    def test_retry_after_parsing(self):
        self.assertEqual(m._retry_after("3"), 3.0)
        self.assertEqual(m._retry_after(" 10 "), 10.0)
        self.assertIsNone(m._retry_after("Wed, 21 Oct 2026 07:28:00 GMT"))
        self.assertIsNone(m._retry_after("-1"))
        self.assertIsNone(m._retry_after(None))

    def test_breaker_opens_fails_fast_without_sending_then_probes(self):
        def refuse(p):
            raise requests.ConnectionError("connection refused")
        self.server.handler = refuse
        c = self.client(max_retries=0, failure_threshold=3)
        for _ in range(3):
            with self.assertRaises(m.MlbpOutcomeUnknown):
                c.balance()
        with self.assertRaises(m.MlbpCircuitOpen) as e:
            c.balance()
        self.assertGreater(e.exception.retry_in, 0)
        self.assertEqual(len(self.server.sent), 3)
        with self.assertRaises(m.MlbpOutcomeUnknown):  # other endpoint: still closed
            c.topup(KEY, "0790000000", 10)

        self.now += 31  # one probe; a failed probe reopens at once
        with self.assertRaises(m.MlbpOutcomeUnknown):
            c.balance()
        with self.assertRaises(m.MlbpCircuitOpen):
            c.balance()

        self.now += 31  # a successful probe closes it
        self.server.handler = lambda p: self.server.reply(200, {"success": True, "code": "OK", "data": None})
        c.balance()
        c.balance()
        self.assertEqual(len(self.server.sent), 7)

    def test_breaker_trip_during_retries_is_outcome_unknown_for_topup(self):
        self.server.handler = lambda p: self.server.reply(503, _ok("SERVICE_UNAVAILABLE"))
        with self.assertRaises(m.MlbpOutcomeUnknown) as e:
            self.client(max_retries=3, failure_threshold=2, max_tokens=100).topup(KEY, "0790000000", 10)
        self.assertIn("circuit open", str(e.exception))
        self.assertEqual(len(self.server.sent), 2)

    def test_retry_budget_stops_retries_during_outage(self):
        self.server.handler = lambda p: self.server.reply(503, _ok("SERVICE_UNAVAILABLE"))
        c = self.client(max_retries=5, failure_threshold=100, max_tokens=4, token_ratio=0.5)
        with self.assertRaises(m.MlbpOutcomeUnknown):
            c.topup(KEY, "0790000000", 10)
        self.assertEqual(len(self.server.sent), 2)  # 4 -> 3 -> 2: a retry needs more than 2
        self.server.handler = lambda p: self.server.reply(200, _ok())
        for _ in range(4):
            c.transaction_status(KEY)
        self.assertEqual(c._budget.tokens, 4.0)

    def test_settings_are_validated(self):
        with self.assertRaises(ValueError):
            m.Resilience(failure_threshold=0)
        with self.assertRaises(ValueError):
            m.Resilience(max_tokens=0.5)


if __name__ == "__main__":
    unittest.main()
