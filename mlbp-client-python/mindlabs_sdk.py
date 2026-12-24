"""MindLabs Business Partner SDK (Python 3.9+): one call to connect, then recharge and balance.

    from mindlabs_sdk import MindLabs, MindLabsConfig, create_crf_request

    # Once, before onboarding: make a key + certificate request file (CSR) on local disk.
    # Send ONLY the .csr to the MindLabs BP admin; the .key never leaves your server.
    crf = create_crf_request("./mindlabs-cert", company_name="Acme Telecom", email="ops@acme.example")

    config = MindLabsConfig(
        base_url="https://tapi.example.com", environment="sandbox", partner_id="agent-1010001064",
        cert_file="./mindlabs-cert/client.crt", key_file=crf.key_file,  # cert issued by the BP admin
        client_secret=os.environ["MINDLABS_CLIENT_SECRET"],             # from the BP admin, shown once
        server_signing_keys={"bp-hs-2026-01": open("bp-server-signing.pem").read()},
        ca_file="server-ca.pem")

    with MindLabs(config).connect(os.environ["MINDLABS_API_USER"], os.environ["MINDLABS_API_PASSWORD"]) as unit:
        print(unit.balance().data)
        r = unit.recharge("0790000000", 100)            # idempotency key generated for you ...
        if not r.is_final:
            r = unit.transaction_status(r.idempotency_key)   # ... and returned, to poll / resend safely

What connect() does (MLBP-4.1 spec §6, three factors):
  1. mTLS with the BP-issued client certificate;
  2. handshake: X25519 ephemeral keys, ClientHello signed with the certificate key, server
     transcript signature checked against the pinned server key, client-secret HMAC proof,
     key confirmation both ways -> session keys + access token;
  3. login: username + API password, encrypted inside the new session.
The session ends on close()/logout, after 15 min idle or the server's max lifetime; the unit
reconnects and logs in again by itself when the server asks for a new session.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import ssl
import stat
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

import mlbp_client as low
from mlbp_client import (ENVIRONMENTS, VERSION, MlbpClient, MlbpError, MlbpProtocolError, MlbpResponse,
                         MlbpSecurityError, MlbpSession, b64, new_idempotency_key, unb64)

SUITE = "MLBP-4.1-X25519-ECDSA-P256-SHA256-AES-256-GCM"
HANDSHAKE_PATH = "/bp/api/v3/session/handshake"
FINISH_PATH = "/bp/api/v3/session/handshake/finish"
LOGIN_PATH = "/bp/api/v3/session/login"
LOGOUT_PATH = "/bp/api/v3/session/logout"

_KID = re.compile(r"[A-Za-z0-9._-]{1,64}")
_PARTNER = re.compile(r"agent-[1-9][0-9]{0,18}")


class MindLabsLoginError(MlbpError):
    """Username / API password rejected (code INVALID_LOGIN), or the session was revoked after
    too many failures (SESSION_REVOKED). Repeated failures lock the API login."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code


# =========================================================================== handshake crypto
# Byte layouts are pinned by clients/test-vectors/mlbp-4.1-vectors.json ("handshake").

class _Enc:
    """Canonical encoding: u16 length-prefixed fields, big-endian integers."""

    def __init__(self):
        self._b = bytearray()

    def bytes(self, v: bytes) -> "_Enc":
        if len(v) > 0xFFFF:
            raise ValueError("field too long")
        self._b += len(v).to_bytes(2, "big") + v
        return self

    def id(self, v: str) -> "_Enc":
        if not low._ID.fullmatch(v):
            raise ValueError(f"non-canonical identifier: {v!r}")
        return self.bytes(v.encode("ascii"))

    def utf8(self, v: str) -> "_Enc":
        return self.bytes(v.encode("utf-8"))

    def u64(self, v: int) -> "_Enc":
        self._b += int(v).to_bytes(8, "big")
        return self

    def done(self) -> bytes:
        return bytes(self._b)


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def client_hello_signed_bytes(env: str, partner_id: str, hs_id: str, client_nonce: bytes, client_epk: bytes,
                              thumbprint: bytes, suite: str, issued_at: int) -> bytes:
    return (_Enc().utf8("MLBP-4.1 CLIENT_HELLO").id(VERSION).id(env).id(partner_id).id(hs_id)
            .bytes(client_nonce).bytes(client_epk).bytes(thumbprint).id(suite).u64(issued_at).done())


def transcript_bytes(env: str, partner_id: str, hs_id: str, thumbprint: bytes, client_nonce: bytes,
                     client_epk: bytes, server_nonce: bytes, server_epk: bytes, session_id: str, key_id: str,
                     suite: str, server_identity: str, kid: str, transcript_time: int) -> bytes:
    return (_Enc().id(VERSION).id(env).id(partner_id).id(hs_id).bytes(thumbprint).bytes(client_nonce)
            .bytes(client_epk).bytes(server_nonce).bytes(server_epk).id(session_id).id(key_id).id(suite)
            .id(server_identity).id(kid).u64(transcript_time).done())


def server_signed_bytes(th: bytes) -> bytes:
    return _Enc().utf8("MLBP-4.1 SERVER_TRANSCRIPT").bytes(th).done()


def derive_session_keys(z: bytes, client_nonce: bytes, server_nonce: bytes, th: bytes, env: str,
                        partner_id: str, session_id: str, key_id: str) -> Dict[str, bytes]:
    salt = sha256(_Enc().utf8("MLBP-4.1 HKDF SALT").bytes(client_nonce).bytes(server_nonce).bytes(th).done())
    info = _Enc().utf8("MLBP-4.1 SESSION KEYS").id(env).id(partner_id).id(session_id).id(key_id).bytes(th).done()
    okm = HKDF(algorithm=hashes.SHA256(), length=160, salt=salt, info=info).derive(z)
    return {"c2s": okm[0:32], "s2c": okm[32:64], "confirm_client": okm[64:96],
            "confirm_server": okm[96:128], "control": okm[128:160]}


def credential_proof(client_secret: bytes, th: bytes) -> bytes:
    return _hmac(client_secret, _Enc().utf8("MLBP-4.1 CLIENT CREDENTIAL PROOF").bytes(th).done())


def client_finish(confirm_client: bytes, th: bytes) -> bytes:
    return _hmac(confirm_client, _Enc().utf8("MLBP-4.1 CLIENT FINISH").bytes(th).done())


def server_finish(confirm_server: bytes, th: bytes, cf: bytes) -> bytes:
    return _hmac(confirm_server, _Enc().utf8("MLBP-4.1 SERVER FINISH").bytes(th).bytes(sha256(cf)).done())


def _x25519_raw(pub: X25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _agree(sk: X25519PrivateKey, peer: bytes) -> bytes:
    if len(peer) != 32 or peer[31] & 0x80:
        raise MlbpSecurityError("malformed server ephemeral key")
    z = sk.exchange(X25519PublicKey.from_public_bytes(peer))  # raises on all-zero (small-order) output
    if not any(z):
        raise MlbpSecurityError("all-zero shared secret")
    return z


def _sign_partner(key, data: bytes) -> bytes:
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key.sign(data, ec.ECDSA(hashes.SHA256()))
    if isinstance(key, rsa.RSAPrivateKey):
        return key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    raise ValueError("client key must be EC or RSA")


def _verify_partner(public_key, signature: bytes, data: bytes) -> None:
    """Raises InvalidSignature unless `signature` is a partner signature over `data`."""
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
    elif isinstance(public_key, rsa.RSAPublicKey):
        public_key.verify(signature, data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                          hashes.SHA256())
    else:
        raise ValueError("client key must be EC or RSA")


# =========================================================================== signers

class ClientSigner:
    """Makes the ClientHello signature with the client certificate's private key.

    Implement both methods to keep the key in an HSM, a smart card or a signing service:
      public_key() -> the certificate's public key (a `cryptography` public key)
      sign(data)   -> EC: DER ECDSA over SHA-256; RSA: RSASSA-PSS, SHA-256, MGF1-SHA-256, salt 32
    mTLS needs the same key: pass MindLabsConfig.ssl_context built on it (see Pkcs11Signer).
    """

    def public_key(self):
        raise NotImplementedError

    def sign(self, data: bytes) -> bytes:
        raise NotImplementedError


class KeySigner(ClientSigner):
    """Software key in memory (the default, from key_file / p12_file)."""

    def __init__(self, private_key):
        self._key = private_key

    def public_key(self):
        return self._key.public_key()

    def sign(self, data: bytes) -> bytes:
        return _sign_partner(self._key, data)

    def __repr__(self) -> str:
        return "KeySigner(" + type(self._key).__name__ + ")"


class Pkcs11Signer(ClientSigner):
    """EC P-256 key on a PKCS#11 token (HSM, smart card, SoftHSM), via python-pkcs11.

        signer = Pkcs11Signer.open("/usr/lib/softhsm/libsofthsm2.so", token_label="mindlabs",
                                   pin=os.environ["HSM_PIN"], key_label="mindlabs-client",
                                   cert_file="client.crt")

    The token hashes nothing: the SDK sends SHA-256(data) with CKM_ECDSA, which every token
    supports, and turns the raw r||s answer into DER. The key never leaves the token.
    For mTLS with the same key, build an ssl.SSLContext through OpenSSL's pkcs11 provider
    (or terminate mTLS in a local sidecar such as stunnel) and pass it as ssl_context.
    """

    def __init__(self, key, public_key, mechanism=None):
        if not isinstance(public_key, ec.EllipticCurvePublicKey) or public_key.curve.name != "secp256r1":
            raise ValueError("Pkcs11Signer supports EC P-256 client keys")
        if mechanism is None:
            import pkcs11  # python-pkcs11; only needed for HSM keys
            mechanism = pkcs11.Mechanism.ECDSA
        self._key, self._public, self._mechanism = key, public_key, mechanism

    @classmethod
    def open(cls, library: str, *, token_label: str, pin: str, key_label: str, cert_file: str) -> "Pkcs11Signer":
        import pkcs11
        with open(cert_file, "rb") as f:
            public = x509.load_pem_x509_certificate(f.read()).public_key()
        session = pkcs11.lib(library).get_token(token_label=token_label).open(user_pin=pin)
        key = session.get_key(object_class=pkcs11.ObjectClass.PRIVATE_KEY, label=key_label)
        signer = cls(key, public, pkcs11.Mechanism.ECDSA)
        signer._session = session  # keep the login alive with the signer
        return signer

    def public_key(self):
        return self._public

    def sign(self, data: bytes) -> bytes:
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
        raw = self._key.sign(hashlib.sha256(data).digest(), mechanism=self._mechanism)
        if len(raw) != 64:
            raise MlbpSecurityError("PKCS#11 token returned a malformed ECDSA signature")
        return encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))

    def __repr__(self) -> str:
        return "Pkcs11Signer()"


# =========================================================================== config

@dataclass
class MindLabsConfig:
    """Everything the SDK needs. Keep secrets out of source control (env vars / vault).

    base_url:            https://host[:port], no path
    environment:         sandbox | uat | production
    partner_id:          "agent-<id>", given by the BP admin with the client secret
    cert_file/key_file:  PEM client certificate issued by MindLabs + your private key
                         (or p12_file + p12_password for a BP-generated bundle)
    client_secret:       base64url, from the BP admin (shown to them once)
    server_signing_keys: {kid: public key PEM} from the BP admin; pinning is mandatory
    ca_file:             CA bundle for the server's TLS certificate (None: system store)
    signer:              ClientSigner for a key outside files (HSM: Pkcs11Signer); then give
                         cert_file and ssl_context (mTLS with that key), no key_file needed
    ssl_context:         your own ssl.SSLContext holding the client cert + key (see MlbpClient)
    """
    base_url: str
    environment: str
    partner_id: str
    client_secret: str = field(repr=False)
    server_signing_keys: Dict[str, str] = field(repr=False)
    cert_file: Optional[str] = None
    key_file: Optional[str] = None
    key_password: Optional[str] = field(default=None, repr=False)
    p12_file: Optional[str] = None
    p12_password: Optional[str] = field(default=None, repr=False)
    ca_file: Optional[str] = None
    connect_timeout: float = 5.0
    read_timeout: float = 30.0
    max_retries: int = 2
    clock_skew_seconds: int = 120
    signer: Optional[ClientSigner] = field(default=None, repr=False)
    ssl_context: Optional[ssl.SSLContext] = field(default=None, repr=False)

    @staticmethod
    def from_env(prefix: str = "MINDLABS_") -> "MindLabsConfig":
        """MINDLABS_BASE_URL, _ENVIRONMENT, _PARTNER_ID, _CLIENT_SECRET, _SERVER_KID,
        _SERVER_KEY_FILE, _CERT_FILE + _KEY_FILE (or _P12_FILE + _P12_PASSWORD), _CA_FILE."""
        e = os.environ
        with open(e[prefix + "SERVER_KEY_FILE"]) as f:
            server_keys = {e[prefix + "SERVER_KID"]: f.read()}
        return MindLabsConfig(
            base_url=e[prefix + "BASE_URL"], environment=e[prefix + "ENVIRONMENT"],
            partner_id=e[prefix + "PARTNER_ID"], client_secret=e[prefix + "CLIENT_SECRET"],
            server_signing_keys=server_keys, cert_file=e.get(prefix + "CERT_FILE"),
            key_file=e.get(prefix + "KEY_FILE"), key_password=e.get(prefix + "KEY_PASSWORD"),
            p12_file=e.get(prefix + "P12_FILE"), p12_password=e.get(prefix + "P12_PASSWORD"),
            ca_file=e.get(prefix + "CA_FILE"))


# =========================================================================== SDK

class MindLabs:
    """Factory: validates the configuration once; connect() opens a logged-in transaction unit."""

    def __init__(self, config: MindLabsConfig):
        c = config
        if c.environment not in ENVIRONMENTS:
            raise ValueError(f"environment must be one of {sorted(ENVIRONMENTS)}")
        if not _PARTNER.fullmatch(c.partner_id or ""):
            raise ValueError("partner_id must look like agent-<id>")
        self.config = c
        self._secret = unb64(c.client_secret)
        if len(self._secret) != 32:
            raise ValueError("client_secret must be 32 bytes, base64url")
        if not c.server_signing_keys:
            raise ValueError("server_signing_keys is required (pin the BP server signing key)")
        self._server_keys = {}
        for kid, pem in c.server_signing_keys.items():
            if not _KID.fullmatch(kid):
                raise ValueError(f"bad server key id {kid!r}")
            k = serialization.load_pem_public_key(pem.encode())
            if not isinstance(k, ec.EllipticCurvePublicKey) or k.curve.name != "secp256r1":
                raise ValueError("server signing key must be EC P-256")
            self._server_keys[kid] = k

        self._tmp = None
        try:
            self._load_client_identity(c)
        except BaseException:
            self.close()  # don't leave the unpacked p12 behind on a failed setup
            raise

    def _load_client_identity(self, c: MindLabsConfig) -> None:
        key_file = key_password = None
        if c.p12_file:
            cert_file, key_file, key_password = self._unpack_p12(c.p12_file, c.p12_password)
        elif c.signer is not None:
            if not c.cert_file:
                raise ValueError("cert_file is required with a signer")
            if c.ssl_context is None and not c.key_file:
                raise ValueError("a signer needs ssl_context (mTLS with the same key) or key_file")
            cert_file, key_file, key_password = c.cert_file, c.key_file, c.key_password
        else:
            if not c.cert_file or not (c.key_file or c.ssl_context):
                raise ValueError("cert_file + key_file (or p12_file, or signer + ssl_context) are required")
            cert_file, key_file, key_password = c.cert_file, c.key_file, c.key_password
        with open(cert_file, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        if c.signer is not None:
            signer = c.signer
        elif key_file:
            with open(key_file, "rb") as f:
                signer = KeySigner(serialization.load_pem_private_key(
                    f.read(), key_password.encode() if key_password else None))
        else:
            raise ValueError("without key_file, pass a signer for the ClientHello signature")
        spki = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        if spki(cert.public_key()) != spki(signer.public_key()):
            raise ValueError("client certificate and private key do not match")
        probe = b"mindlabs key match probe"
        try:
            _verify_partner(cert.public_key(), signer.sign(probe), probe)
        except InvalidSignature:
            raise ValueError("client certificate and private key do not match") from None
        self._signer = signer
        self._thumbprint = sha256(cert.public_bytes(serialization.Encoding.DER))
        self._tls = dict(cert_file=cert_file, key_file=key_file, key_password=key_password, ca_file=c.ca_file,
                         connect_timeout=c.connect_timeout, read_timeout=c.read_timeout,
                         max_retries=c.max_retries, clock_skew_seconds=c.clock_skew_seconds,
                         ssl_context=c.ssl_context)

    def close(self) -> None:
        """Deletes the temporary cert/key files unpacked from the p12. Open transaction units
        keep working (their TLS context is already loaded); new connect() calls will fail."""
        tmp, self._tmp = self._tmp, None
        if tmp is not None:
            tmp.cleanup()

    def __enter__(self) -> "MindLabs":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _unpack_p12(self, path: str, password: Optional[str]):
        with open(path, "rb") as f:
            key, cert, _ = pkcs12.load_key_and_certificates(f.read(), password.encode() if password else None)
        if key is None or cert is None:
            raise ValueError("p12 must contain the client certificate and its private key")
        # ssl needs files: write them to a private temp dir, encrypted with a one-off password.
        self._tmp = tempfile.TemporaryDirectory(prefix="mindlabs-")
        os.chmod(self._tmp.name, stat.S_IRWXU)
        one_off = b64(os.urandom(24))
        cert_file = os.path.join(self._tmp.name, "client.crt")
        key_file = os.path.join(self._tmp.name, "client.key")
        _write_private(cert_file, cert.public_bytes(serialization.Encoding.PEM))
        _write_private(key_file, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                   serialization.BestAvailableEncryption(one_off.encode())))
        return cert_file, key_file, one_off

    def connect(self, username: str, password: str) -> "MindLabsTransactionUnit":
        """Handshake + encrypted login. Raises MindLabsLoginError on a wrong username/password."""
        if self.config.p12_file and self._tmp is None:
            raise MlbpError("MindLabs was closed: create a new instance to connect")
        if not username or not password:
            raise ValueError("username and password are required")
        client = MlbpClient(self.config.base_url, self.config.environment, None, **self._tls)
        unit = MindLabsTransactionUnit(self, client, username, password)
        unit._open_session()
        return unit

    # ----------------------------------------------------------------- handshake

    def _handshake(self, client: MlbpClient) -> MlbpSession:
        c = self.config
        eph = X25519PrivateKey.generate()
        epk = _x25519_raw(eph.public_key())
        nonce = os.urandom(32)
        hs_id = str(uuid.uuid4())
        issued_at = int(time.time())
        signature = self._signer.sign(client_hello_signed_bytes(
            c.environment, c.partner_id, hs_id, nonce, epk, self._thumbprint, SUITE, issued_at))
        sh = self._post(client, HANDSHAKE_PATH, {
            "protocol_version": VERSION, "environment": c.environment, "partner_id": c.partner_id,
            "client_handshake_id": hs_id, "client_nonce": b64(nonce), "client_ephemeral_public_key": b64(epk),
            "client_certificate_thumbprint": b64(self._thumbprint), "requested_suite": SUITE,
            "issued_at": issued_at, "client_signature": b64(signature)})

        # Everything we sent must come back unchanged (downgrade / splice protection).
        echoed = {"protocol_version": VERSION, "environment": c.environment, "partner_id": c.partner_id,
                  "client_handshake_id": hs_id, "client_nonce": b64(nonce), "client_ephemeral_public_key": b64(epk),
                  "client_certificate_thumbprint": b64(self._thumbprint), "selected_suite": SUITE}
        for k, v in echoed.items():
            if sh.get(k) != v:
                raise MlbpSecurityError(f"ServerHello field {k} does not match")
        kid = sh.get("server_signing_kid")
        server_key = self._server_keys.get(kid)
        if server_key is None:
            raise MlbpSecurityError(f"server signing key {kid!r} is not pinned")
        t_time = sh.get("transcript_time")
        if not isinstance(t_time, int) or abs(time.time() - t_time) > c.clock_skew_seconds:
            raise MlbpSecurityError("ServerHello transcript_time outside allowed skew")
        try:
            server_nonce, server_epk = unb64(sh["server_nonce"]), unb64(sh["server_ephemeral_public_key"])
            session_id, key_id, identity = sh["session_id"], sh["key_id"], sh["server_identity"]
            th = sha256(transcript_bytes(c.environment, c.partner_id, hs_id, self._thumbprint, nonce, epk,
                                         server_nonce, server_epk, session_id, key_id, SUITE, identity, kid, t_time))
            server_key.verify(unb64(sh["server_signature"]), server_signed_bytes(th), ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            raise MlbpSecurityError("server transcript signature invalid") from None
        except (KeyError, TypeError, ValueError) as e:
            raise MlbpSecurityError("malformed ServerHello") from e
        if len(server_nonce) != 32:
            raise MlbpSecurityError("bad server nonce")

        keys = derive_session_keys(_agree(eph, server_epk), nonce, server_nonce, th, c.environment, c.partner_id,
                                   session_id, key_id)
        cf = client_finish(keys["confirm_client"], th)
        fin = self._post(client, FINISH_PATH, {"session_id": session_id, "client_handshake_id": hs_id,
                                               "credential_proof": b64(credential_proof(self._secret, th)),
                                               "client_finish": b64(cf)})
        try:
            ok = hmac.compare_digest(unb64(fin["server_finish"]), server_finish(keys["confirm_server"], th, cf))
            token = fin["access_token"]
        except (KeyError, TypeError, ValueError) as e:
            raise MlbpSecurityError("malformed handshake finish") from e
        if not ok:
            raise MlbpSecurityError("server finish does not verify: possible man-in-the-middle")
        return MlbpSession(c.partner_id, session_id, key_id, token, b64(keys["c2s"]), b64(keys["s2c"]))

    @staticmethod
    def _post(client: MlbpClient, path: str, body: dict) -> dict:
        resp = client._http.post(client.base_url + path, json=body, timeout=client.timeout, allow_redirects=False,
                                 headers={"Accept": "application/json"})
        try:
            node = resp.json()
        except ValueError:
            node = None
        if resp.status_code != 200 or not isinstance(node, dict):
            code = node.get("error") if isinstance(node, dict) and node.get("error") else f"HTTP_{resp.status_code}"
            raise MlbpProtocolError(resp.status_code, code)
        return node


class MindLabsTransactionUnit:
    """A logged-in MindLabs session. Thread-safe; use as a context manager or call close()."""

    def __init__(self, sdk: MindLabs, client: MlbpClient, username: str, password: str):
        self._sdk, self._client = sdk, client
        self._username, self._password = username, password
        self._lock = threading.RLock()
        self._closed = False
        self.username: Optional[str] = None
        self.session_expires_at: Optional[int] = None

    def __enter__(self) -> "MindLabsTransactionUnit":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ----------------------------------------------------------------- API

    def recharge(self, receiver_number: str, amount_afn, operator_id: Optional[str] = None,
                 idempotency_key: Optional[str] = None) -> MlbpResponse:
        """Top up a mobile number. Pass your own idempotency_key (stored with your order) to resend
        safely; without one a new key is made. The key is on the result as .idempotency_key.
        Raises MlbpOutcomeUnknown (with .idempotency_key) when no verified answer arrived."""
        key = idempotency_key or new_idempotency_key()
        r = self._run(lambda c: c.topup(key, receiver_number, amount_afn, operator_id))
        r.idempotency_key = key
        return r

    def transaction_status(self, idempotency_key: str) -> MlbpResponse:
        return self._run(lambda c: c.transaction_status(idempotency_key))

    def balance(self) -> MlbpResponse:
        return self._run(lambda c: c.balance())

    def logout(self) -> None:
        """Ends the session on the server. Further calls raise."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                if self._client.session is not None:
                    self._client._call(LOGOUT_PATH, {}, None)
            except MlbpError:
                pass  # already gone server-side
            finally:
                self._client.set_session(None)
                self._password = ""

    close = logout

    # ----------------------------------------------------------------- internals

    def _run(self, op: Callable[[MlbpClient], MlbpResponse]) -> MlbpResponse:
        with self._lock:
            if self._closed:
                raise MlbpError("transaction unit is closed")
            try:
                return op(self._client)
            except MlbpProtocolError as e:
                # Idle timeout / max lifetime / key limit: the request was NOT processed, so a
                # fresh session + login and one retry (same idempotency key) is safe.
                if e.code != "SESSION_RENEWAL_REQUIRED":
                    raise
            self._open_session()
            return op(self._client)

    def _open_session(self) -> None:
        self._client.set_session(self._sdk._handshake(self._client))
        r = self._client._call(LOGIN_PATH, {"username": self._username, "password": self._password}, None)
        if not r.success:
            self._client.set_session(None)
            raise MindLabsLoginError(r.code or "LOGIN_FAILED", r.message or "login failed")
        data: Any = r.data or {}
        self.username = data.get("username")
        self.session_expires_at = data.get("expires_at")


# =========================================================================== CRF (certificate request)

@dataclass
class CrfRequest:
    key_file: str      # your private key: stays on this machine
    csr_file: str      # send this to the MindLabs BP admin
    csr_pem: str


def _write_private(path: str, data: bytes, mode: int = 0o600) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def create_crf_request(out_dir: str, company_name: str, email: str, *, common_name: Optional[str] = None,
                       country: Optional[str] = None, key_password: Optional[str] = None,
                       name: str = "client") -> CrfRequest:
    """Create an EC P-256 private key and a certificate request (CSR) in out_dir.

    Writes <name>.key (mode 0600, PKCS#8; encrypted if key_password is given) and <name>.csr.
    Never overwrites existing files. The e-mail goes into subjectAltName: the BP admin's
    issued certificate is e-mailed there. Send only the .csr to MindLabs.
    """
    if not company_name or len(company_name) > 64:
        raise ValueError("company_name is required (max 64 chars)")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email or ""):
        raise ValueError("a valid e-mail address is required")
    os.makedirs(out_dir, mode=0o700, exist_ok=True)
    key_file, csr_file = os.path.join(out_dir, name + ".key"), os.path.join(out_dir, name + ".csr")
    for p in (key_file, csr_file):
        if os.path.exists(p):
            raise FileExistsError(f"{p} exists; refusing to overwrite a key or request")

    key = ec.generate_private_key(ec.SECP256R1())
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, common_name or company_name),
             x509.NameAttribute(NameOID.ORGANIZATION_NAME, company_name)]
    if country:
        attrs.append(x509.NameAttribute(NameOID.COUNTRY_NAME, country))
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name(attrs))
           .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(email)]), critical=False)
           .sign(key, hashes.SHA256()))
    enc = (serialization.BestAvailableEncryption(key_password.encode()) if key_password
           else serialization.NoEncryption())
    _write_private(key_file, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc))
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode()
    _write_private(csr_file, csr_pem.encode(), 0o644)
    return CrfRequest(key_file, csr_file, csr_pem)


# =========================================================================== self-test / CLI

def handshake_vector() -> dict:
    """Deterministic handshake inputs and every derived value (for the shared test vectors)."""
    h = lambda s: bytes.fromhex(s)  # noqa: E731
    v = {
        "environment": "sandbox", "partner_id": "agent-1010001064",
        "client_handshake_id": "6f1c2b9e-3d4a-4b5c-8d6e-7f8091a2b3c4",
        "client_x25519_private_hex": "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        "server_x25519_private_hex": "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        "client_nonce_hex": "00" * 16 + "11" * 16, "server_nonce_hex": "22" * 16 + "33" * 16,
        "client_certificate_thumbprint_hex": sha256(b"test certificate").hex(),
        "session_id": "sess_TestVector0001", "key_id": "k1.TestVector",
        "server_identity": "mindlabs-bp", "server_signing_kid": "bp-hs-test",
        "issued_at": 1797760800, "transcript_time": 1797760801,
        "client_secret": b64(bytes(range(32))),
    }
    csk = X25519PrivateKey.from_private_bytes(h(v["client_x25519_private_hex"]))
    ssk = X25519PrivateKey.from_private_bytes(h(v["server_x25519_private_hex"]))
    cepk, sepk = _x25519_raw(csk.public_key()), _x25519_raw(ssk.public_key())
    cn, sn, thumb = h(v["client_nonce_hex"]), h(v["server_nonce_hex"]), h(v["client_certificate_thumbprint_hex"])
    hello = client_hello_signed_bytes(v["environment"], v["partner_id"], v["client_handshake_id"], cn, cepk, thumb,
                                      SUITE, v["issued_at"])
    tb = transcript_bytes(v["environment"], v["partner_id"], v["client_handshake_id"], thumb, cn, cepk, sn, sepk,
                          v["session_id"], v["key_id"], SUITE, v["server_identity"], v["server_signing_kid"],
                          v["transcript_time"])
    th = sha256(tb)
    z = _agree(csk, sepk)
    assert z == ssk.exchange(X25519PublicKey.from_public_bytes(cepk))
    k = derive_session_keys(z, cn, sn, th, v["environment"], v["partner_id"], v["session_id"], v["key_id"])
    cf = client_finish(k["confirm_client"], th)
    v["expected"] = {
        "client_ephemeral_public_key_hex": cepk.hex(), "server_ephemeral_public_key_hex": sepk.hex(),
        "client_hello_signed_bytes_hex": hello.hex(), "transcript_bytes_hex": tb.hex(),
        "transcript_hash_hex": th.hex(), "server_signed_bytes_hex": server_signed_bytes(th).hex(),
        "shared_secret_hex": z.hex(), "c2s_key_hex": k["c2s"].hex(), "s2c_key_hex": k["s2c"].hex(),
        "confirm_client_key_hex": k["confirm_client"].hex(), "confirm_server_key_hex": k["confirm_server"].hex(),
        "control_key_hex": k["control"].hex(),
        "credential_proof_hex": credential_proof(unb64(v["client_secret"]), th).hex(),
        "client_finish_hex": cf.hex(), "server_finish_hex": server_finish(k["confirm_server"], th, cf).hex(),
    }
    return v


def _selftest(path: str) -> int:
    low._selftest(path)
    with open(path) as f:
        expected = json.load(f).get("handshake")
    if expected is None:
        print("no 'handshake' section in vectors", file=sys.stderr)
        return 1
    got = handshake_vector()
    for k, val in expected["expected"].items():
        assert got["expected"][k] == val, f"handshake: {k} mismatch"
    print("ok  handshake")
    return 0


def main(argv: list) -> int:
    if len(argv) >= 2 and argv[0] == "selftest":
        return _selftest(argv[1])
    if argv[:1] == ["handshake-vector"]:
        print(json.dumps(handshake_vector(), indent=2))
        return 0
    if len(argv) >= 4 and argv[0] == "crf":
        r = create_crf_request(argv[1], company_name=argv[2], email=argv[3])
        print(f"private key (keep it here): {r.key_file}\nrequest (send to MindLabs): {r.csr_file}")
        return 0
    if argv[:1] in (["balance"], ["recharge"], ["status"]):
        sdk = MindLabs(MindLabsConfig.from_env())
        with sdk.connect(os.environ["MINDLABS_API_USER"], os.environ["MINDLABS_API_PASSWORD"]) as unit:
            if argv[0] == "balance":
                r = unit.balance()
            elif argv[0] == "status":
                r = unit.transaction_status(argv[1])
            else:
                r = unit.recharge(argv[1], argv[2], idempotency_key=argv[3] if len(argv) > 3 else None)
            print(json.dumps(r.__dict__, indent=2, default=str))
        return 0
    print("usage: mindlabs_sdk.py crf OUT_DIR COMPANY EMAIL | balance | status KEY | recharge NUMBER AMOUNT [KEY]\n"
          "       mindlabs_sdk.py selftest VECTORS.json | handshake-vector", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
