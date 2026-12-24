"""Tests for mindlabs_sdk against an in-memory BP server that runs the server side of the handshake.

    python3 -m unittest test_mindlabs_sdk -v
"""
import datetime
import hashlib
import hmac
import json
import os
import stat
import tempfile
import time
import unittest
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

import mindlabs_sdk as sdk
import mlbp_client
from mlbp_client import (AadContext, MlbpProtocolError, MlbpSecurityError, b64, decrypt, encrypt, request_aad,
                         response_aad, unb64)

SECRET = bytes([5]) * 32
KID = "bp-hs-test"
VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "test-vectors", "mlbp-4.1-vectors.json")


class _Resp:
    def __init__(self, status, body, headers=None):
        self.status_code = status
        self.content = json.dumps(body).encode()
        self.headers = headers or {}

    def json(self):
        return json.loads(self.content)


class FakeBp:
    """Stands in for requests.Session: implements handshake, finish, login/logout and business calls."""

    def __init__(self, signing_key, client_cert_der):
        self.signing_key = signing_key
        self.client_cert_der = client_cert_der
        self.kid = KID
        self.corrupt_finish = False
        self.expire_next = False
        self.handshakes = self.finishes = self.logins = 0
        self.paths, self.topup_keys = [], []
        self.pending, self.live = {}, {}

    def post(self, url, json=None, timeout=None, allow_redirects=False, headers=None):
        path = url.split("bp.example.test", 1)[1]
        if path == sdk.HANDSHAKE_PATH:
            return self._hello(json)
        if path == sdk.FINISH_PATH:
            return self._finish(json)
        return self._envelope(path, json, headers or {})

    def _hello(self, h):
        self.handshakes += 1
        thumb = unb64(h["client_certificate_thumbprint"])
        assert thumb == hashlib.sha256(self.client_cert_der).digest()
        cn, cepk = unb64(h["client_nonce"]), unb64(h["client_ephemeral_public_key"])
        env, partner, hs_id = h["environment"], h["partner_id"], h["client_handshake_id"]
        cert = x509.load_der_x509_certificate(self.client_cert_der)
        try:
            cert.public_key().verify(unb64(h["client_signature"]), sdk.client_hello_signed_bytes(
                env, partner, hs_id, cn, cepk, thumb, h["requested_suite"], h["issued_at"]), ec.ECDSA(hashes.SHA256()))
        except Exception:
            return _Resp(401, {"error": "UNAUTHORIZED"})
        eph = X25519PrivateKey.generate()
        sepk = sdk._x25519_raw(eph.public_key())
        sn = os.urandom(32)
        sid, key_id, tt = f"sess_{uuid.uuid4().hex[:12]}", "k1.test", int(time.time())
        th = sdk.sha256(sdk.transcript_bytes(env, partner, hs_id, thumb, cn, cepk, sn, sepk, sid, key_id, sdk.SUITE,
                                             "mindlabs-bp", self.kid, tt))
        sig = self.signing_key.sign(sdk.server_signed_bytes(th), ec.ECDSA(hashes.SHA256()))
        keys = sdk.derive_session_keys(sdk._agree(eph, cepk), cn, sn, th, env, partner, sid, key_id)
        self.pending[sid] = (th, keys, key_id, env, partner)
        r = {k: h[k] for k in ("protocol_version", "environment", "partner_id", "client_handshake_id", "client_nonce",
                               "client_ephemeral_public_key", "client_certificate_thumbprint")}
        r.update(server_nonce=b64(sn), server_ephemeral_public_key=b64(sepk), session_id=sid, key_id=key_id,
                 selected_suite=sdk.SUITE, server_identity="mindlabs-bp", server_signing_kid=self.kid,
                 transcript_time=tt, server_signature=b64(sig))
        return _Resp(200, r)

    def _finish(self, f):
        self.finishes += 1
        p = self.pending.pop(f["session_id"], None)
        if p is None:
            return _Resp(401, {"error": "UNAUTHORIZED"})
        th, keys, key_id, env, partner = p
        cf = unb64(f["client_finish"])
        if not (hmac.compare_digest(unb64(f["credential_proof"]), sdk.credential_proof(SECRET, th))
                and hmac.compare_digest(cf, sdk.client_finish(keys["confirm_client"], th))):
            return _Resp(401, {"error": "UNAUTHORIZED"})
        sf = bytearray(sdk.server_finish(keys["confirm_server"], th, cf))
        if self.corrupt_finish:
            sf[0] ^= 1
        token = "tok_" + uuid.uuid4().hex
        self.live[token] = dict(sid=f["session_id"], key_id=key_id, env=env, partner=partner, c2s=keys["c2s"],
                                s2c=keys["s2c"], logged_in=False)
        return _Resp(200, {"server_finish": b64(bytes(sf)), "access_token": token, "token_type": "Bearer",
                           "expires_at": int(time.time() * 1000) + 8 * 3600_000, "idle_timeout_seconds": 900,
                           "login_required": True})

    def _envelope(self, path, e, headers):
        token = headers.get("Authorization", "").replace("Bearer ", "")
        s = self.live.get(token)
        if s is None:
            return _Resp(401, {"error": "UNAUTHORIZED"})
        ctx = AadContext(s["env"], s["partner"], s["sid"], s["key_id"], "POST", path)
        mid = e["message_id"]
        p = json.loads(decrypt(s["c2s"], unb64(e["nonce"]), request_aad(ctx, mid, e["timestamp"]),
                               unb64(e["ciphertext"]), unb64(e["tag"])))
        self.paths.append(path)
        if path == sdk.LOGIN_PATH:
            self.logins += 1
            if p != {"username": "acme-api", "password": "s3cret-password"}:
                return self._sealed(ctx, s, mid, 401, {"success": False, "code": "INVALID_LOGIN", "message": "bad"})
            s["logged_in"] = True
            return self._sealed(ctx, s, mid, 200, {"success": True, "code": "OK", "data": {
                "username": "acme-api", "expires_at": int(time.time() * 1000) + 3600_000, "idle_timeout_seconds": 900}})
        if path == sdk.LOGOUT_PATH:
            del self.live[token]
            return self._sealed(ctx, s, mid, 200, {"success": True, "code": "OK", "data": {"logged_out": True}})
        if not s["logged_in"]:
            return _Resp(403, {"error": "LOGIN_REQUIRED"})
        if path.endswith("/topups"):
            self.topup_keys.append(p["transaction_idempotency_key"])
        if self.expire_next:
            self.expire_next = False
            del self.live[token]
            return _Resp(401, {"error": "SESSION_RENEWAL_REQUIRED"})
        data = ({"balance": "1234.00", "currency": "AFN"} if path.endswith("/balance")
                else {"transaction_idempotency_key": p["transaction_idempotency_key"], "state": "SUCCEEDED"})
        return self._sealed(ctx, s, mid, 200, {"success": True, "code": "SUCCEEDED", "data": data})

    @staticmethod
    def _sealed(ctx, s, request_id, status, body):
        mid, ts, nonce = str(uuid.uuid4()), int(time.time() * 1000), os.urandom(12)
        ct, tag = encrypt(s["s2c"], nonce, response_aad(ctx, mid, ts, status, request_id), json.dumps(body).encode())
        return _Resp(status, {"protocol_version": "MLBP-4.1", "session_id": s["sid"], "key_id": s["key_id"],
                              "message_id": mid, "response_to_message_id": request_id, "timestamp": ts,
                              "nonce": b64(nonce), "ciphertext": b64(ct), "tag": b64(tag)})


def _pem_pub(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo).decode()


class MindLabsSdkTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-partner")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
                .sign(key, hashes.SHA256()))
        cls.cert_der = cert.public_bytes(serialization.Encoding.DER)
        cls.cert_file = os.path.join(cls.dir.name, "client.crt")
        cls.key_file = os.path.join(cls.dir.name, "client.key")
        with open(cls.cert_file, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(cls.key_file, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        cls.server_key = ec.generate_private_key(ec.SECP256R1())

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def setUp(self):
        self.server = FakeBp(self.server_key, self.cert_der)

    def _sdk(self, **over):
        cfg = dict(base_url="https://bp.example.test", environment="sandbox", partner_id="agent-1010001064",
                   client_secret=b64(SECRET), server_signing_keys={KID: _pem_pub(self.server_key)},
                   cert_file=self.cert_file, key_file=self.key_file, max_retries=0)
        cfg.update(over)
        return sdk.MindLabs(sdk.MindLabsConfig(**cfg))

    def _connect(self, mindlabs, user="acme-api", password="s3cret-password"):
        real = sdk.MlbpClient.__init__

        def patched(client, *a, **kw):
            real(client, *a, **kw)
            client._http = self.server
        sdk.MlbpClient.__init__ = patched
        try:
            return mindlabs.connect(user, password)
        finally:
            sdk.MlbpClient.__init__ = real

    def test_connect_recharge_balance_logout(self):
        unit = self._connect(self._sdk())
        self.assertEqual(unit.username, "acme-api")
        r = unit.recharge("0790000000", 100)
        self.assertTrue(r.success)
        self.assertEqual(r.data["state"], "SUCCEEDED")
        self.assertEqual(r.data["transaction_idempotency_key"], r.idempotency_key)
        self.assertEqual(unit.balance().data["balance"], "1234.00")
        unit.close()
        self.assertEqual(self.server.paths[-1], sdk.LOGOUT_PATH)
        with self.assertRaises(sdk.MlbpError):
            unit.balance()
        unit.close()  # idempotent

    def test_expired_session_is_renewed_with_same_key(self):
        with self._connect(self._sdk()) as unit:
            self.server.expire_next = True
            r = unit.recharge("0790000000", 50, idempotency_key="order-000000000002")
            self.assertTrue(r.success)
        self.assertEqual(self.server.handshakes, 2)
        self.assertEqual(self.server.logins, 2)
        self.assertEqual(self.server.topup_keys, ["order-000000000002"] * 2)

    def test_plaintext_rejection_of_topup_is_outcome_unknown(self):
        with self._connect(self._sdk()) as unit:
            real = self.server.post
            self.server.post = lambda *a, **kw: _Resp(400, {"error": "INVALID_REQUEST"})
            with self.assertRaises(mlbp_client.MlbpOutcomeUnknown) as e:
                unit.recharge("0790000000", 50, idempotency_key="order-000000000003")
            self.assertEqual(e.exception.idempotency_key, "order-000000000003")
            self.assertIsInstance(e.exception.__cause__, MlbpProtocolError)
            self.server.post = real

    def test_close_removes_unpacked_p12(self):
        with open(self.key_file, "rb") as f:
            key = serialization.load_pem_private_key(f.read(), None)
        with open(self.cert_file, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        p12 = os.path.join(self.dir.name, "client.p12")
        with open(p12, "wb") as f:
            f.write(pkcs12.serialize_key_and_certificates(b"c", key, cert, None,
                                                          serialization.BestAvailableEncryption(b"pw")))
        m = self._sdk(cert_file=None, key_file=None, p12_file=p12, p12_password="pw")
        tmp = m._tmp.name
        self.assertTrue(os.path.isdir(tmp))
        m.close()
        self.assertFalse(os.path.exists(tmp))
        with self.assertRaises(sdk.MlbpError):
            m.connect("acme-api", "s3cret-password")

    def test_wrong_password(self):
        with self.assertRaises(sdk.MindLabsLoginError) as e:
            self._connect(self._sdk(), password="wrong")
        self.assertEqual(e.exception.code, "INVALID_LOGIN")

    def test_wrong_client_secret_rejected_by_server(self):
        with self.assertRaises(MlbpProtocolError) as e:
            self._connect(self._sdk(client_secret=b64(bytes([9]) * 32)))
        self.assertEqual(e.exception.code, "UNAUTHORIZED")

    def test_unpinned_server_key(self):
        other = ec.generate_private_key(ec.SECP256R1())
        with self.assertRaisesRegex(MlbpSecurityError, "signature"):
            self._connect(self._sdk(server_signing_keys={KID: _pem_pub(other)}))
        self.assertEqual(self.server.finishes, 0)

    def test_unknown_kid(self):
        self.server.kid = "bp-hs-next"
        with self.assertRaisesRegex(MlbpSecurityError, "not pinned"):
            self._connect(self._sdk())

    def test_tampered_server_finish(self):
        self.server.corrupt_finish = True
        with self.assertRaisesRegex(MlbpSecurityError, "man-in-the-middle"):
            self._connect(self._sdk())

    def test_create_crf_request(self):
        with tempfile.TemporaryDirectory() as d:
            r = sdk.create_crf_request(os.path.join(d, "out"), "Acme Telecom", "ops@acme.example", country="AF")
            self.assertEqual(stat.S_IMODE(os.stat(r.key_file).st_mode), 0o600)
            csr = x509.load_pem_x509_csr(r.csr_pem.encode())
            self.assertTrue(csr.is_signature_valid)
            san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            self.assertEqual(san.get_values_for_type(x509.RFC822Name), ["ops@acme.example"])
            with open(r.key_file, "rb") as f:
                key = serialization.load_pem_private_key(f.read(), None)
            self.assertEqual(_pem_pub(key), csr.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode())
            with self.assertRaises(FileExistsError):
                sdk.create_crf_request(os.path.join(d, "out"), "Acme Telecom", "ops@acme.example")
            with self.assertRaises(ValueError):
                sdk.create_crf_request(d, "Acme", "not-an-email")

    def test_handshake_vector(self):
        with open(VECTORS) as f:
            expected = json.load(f)["handshake"]["expected"]
        self.assertEqual(sdk.handshake_vector()["expected"], expected)


if __name__ == "__main__":
    unittest.main()
