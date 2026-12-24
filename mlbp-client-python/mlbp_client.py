"""MLBP-4.1 client for the Business Partner v3 API (Python 3.9+).

Dependencies: requests, cryptography  (pip install -r requirements.txt)

    from mlbp_client import MlbpClient, MlbpSession, new_idempotency_key

    session = MlbpSession(partner_id="partner-1", session_id="...", key_id="...",
                          access_token=os.environ["MLBP_ACCESS_TOKEN"],
                          c2s_key=os.environ["MLBP_C2S_KEY"], s2c_key=os.environ["MLBP_S2C_KEY"])
    client = MlbpClient("https://tapi.example.com", "sandbox", session,
                        cert_file="client.crt", key_file="client.key", ca_file="server-ca.pem")

    key = new_idempotency_key()          # persist with your order FIRST
    r = client.topup(key, "0790000000", 100)
    if not r.is_final:                   # 202: PROCESSING / UNKNOWN
        r = client.transaction_status(key)   # poll later with the SAME key

Per request: fresh message_id and nonce; AAD binds version, environment, direction,
partner, session, key, method, path, message_id, timestamp; AES-256-GCM with K_c2s; sent
over TLS 1.3 + mTLS with the bearer token. Responses are verified (version, session,
key, response_to_message_id, timestamp, AAD incl. the real HTTP status) and decrypted
with K_s2c before anything is returned.
"""
from __future__ import annotations

import base64
import json
import os
import random
import re
import ssl
import struct
import threading
import sys
import time
import uuid
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any, Optional

import requests
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from requests.adapters import HTTPAdapter

VERSION = "MLBP-4.1"
C2S, S2C = "C2S", "S2C"
NONCE_BYTES, TAG_BYTES = 12, 16
ENVIRONMENTS = {"sandbox", "uat", "production"}

TOPUP_PATH = "/bp/api/v3/business-partners/topups"
BALANCE_PATH = "/bp/api/v3/business-partners/balance"
STATUS_PATH = "/bp/api/v3/transactions/status"

_ID = re.compile(r"[\x21-\x7E]{1,512}")
_KEY = re.compile(r"[A-Za-z0-9._:-]{16,64}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


# --------------------------------------------------------------------------- errors

class MlbpError(Exception):
    pass


class MlbpProtocolError(MlbpError):
    """Plaintext rejection. A genuine one is sent before authentication (request NOT processed),
    but the response itself is unauthenticated: never treat it as a business outcome. For a
    top-up the client raises MlbpOutcomeUnknown instead (except SESSION_RENEWAL_REQUIRED)."""

    def __init__(self, http_status: int, code: str, retry_after: Optional[float] = None):
        super().__init__(f"MLBP protocol error {http_status} {code}")
        self.http_status, self.code = http_status, code
        self.retry_after = retry_after  # seconds from Retry-After (429, 503), or None


class MlbpSecurityError(MlbpError):
    """Response failed verification. Treat the outcome as UNKNOWN and reconcile."""


class MlbpOutcomeUnknown(MlbpError):
    """No verified answer after retries. Query transaction_status with the SAME key."""

    def __init__(self, idempotency_key: Optional[str], cause: Optional[BaseException]):
        super().__init__(f"MLBP outcome unknown{' for key ' + idempotency_key if idempotency_key else ''}: {cause!r}")
        self.idempotency_key = idempotency_key


class MlbpCircuitOpen(MlbpError):
    """Not sent: this endpoint failed repeatedly and the client is holding calls back.
    Nothing reached the server for this call, so a top-up can be resent later with the
    SAME idempotency key."""

    def __init__(self, path: str, retry_in: float):
        super().__init__(f"MLBP endpoint {path} unavailable (circuit open); retry in {retry_in:.1f}s")
        self.path, self.retry_in = path, retry_in


class _RetryableServerError(Exception):
    def __init__(self, code, retry_after: Optional[float] = None):
        super().__init__(code)
        self.retry_after = retry_after or 0.0


# --------------------------------------------------------------------------- resilience

@dataclass(frozen=True)
class Resilience:
    """Client-side load shedding; only decides whether to SEND, never how to read an answer.

    Retry budget (token bucket, as in gRPC retry throttling): each retryable failure costs a
    token, each verified answer earns token_ratio; retries only while more than half remain.
    Circuit breaker per endpoint: failure_threshold consecutive transport errors or 5xx open
    it for open_seconds, then one probe goes out. A 429 (or a 503 with Retry-After) is retried
    no sooner than asked; waits over max_retry_after seconds are not retried."""
    failure_threshold: int = 5
    open_seconds: float = 30.0
    max_tokens: float = 10.0
    token_ratio: float = 0.1
    max_retry_after: float = 30.0

    def __post_init__(self):
        if not 1 <= self.failure_threshold <= 100:
            raise ValueError("failure_threshold must be 1..100")
        if not (1 <= self.max_tokens <= 1000 and 0 < self.token_ratio <= self.max_tokens):
            raise ValueError("bad retry budget")


class _Breaker:
    def __init__(self, settings: Resilience):
        self._s, self._lock = settings, threading.Lock()
        self.state, self._failures, self._opened_at, self._probe = "CLOSED", 0, 0.0, False

    def acquire(self, now: float) -> float:
        """0 if the call may go out, else seconds until it might."""
        with self._lock:
            if self.state == "CLOSED":
                return 0.0
            if self.state == "OPEN":
                wait = self._opened_at + self._s.open_seconds - now
                if wait > 0:
                    return wait
                self.state, self._probe = "HALF_OPEN", True
                return 0.0
            if self._probe:
                return max(0.001, self._s.open_seconds / 10)
            self._probe = True
            return 0.0

    def success(self) -> None:
        with self._lock:
            self.state, self._failures, self._probe = "CLOSED", 0, False

    def failure(self, now: float) -> None:
        with self._lock:
            self._probe = False
            self._failures += 1
            if self.state == "HALF_OPEN" or self._failures >= self._s.failure_threshold:
                self.state, self._opened_at = "OPEN", now

    def release(self) -> None:
        with self._lock:
            self._probe = False


class _Budget:
    def __init__(self, settings: Resilience):
        self._s, self._lock, self.tokens = settings, threading.Lock(), settings.max_tokens

    def retry_allowed(self) -> bool:
        with self._lock:
            return self.tokens > self._s.max_tokens / 2

    def failure(self) -> None:
        with self._lock:
            self.tokens = max(0.0, self.tokens - 1)

    def success(self) -> None:
        with self._lock:
            self.tokens = min(self._s.max_tokens, self.tokens + self._s.token_ratio)


def _retry_after(header: Optional[str]) -> Optional[float]:
    """Retry-After in delta-seconds; an HTTP-date or junk is ignored."""
    if header is None or not re.fullmatch(r"[0-9]{1,6}", header.strip()):
        return None
    return float(header.strip())


# --------------------------------------------------------------------------- wire primitives

def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64(text: str) -> bytes:
    if not isinstance(text, str) or "=" in text or not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise ValueError("expected unpadded base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _id(value: str) -> bytes:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ValueError(f"non-canonical AAD field: {value!r}")
    raw = value.encode("ascii")
    return struct.pack(">H", len(raw)) + raw


@dataclass(frozen=True)
class AadContext:
    environment: str
    partner_id: str
    session_id: str
    key_id: str
    http_method: str
    external_path: str


def _base(ctx: AadContext, direction: str, message_id: str, ts: int) -> bytes:
    return b"".join([
        _id(VERSION), _id(ctx.environment), _id(direction), _id(ctx.partner_id),
        _id(ctx.session_id), _id(ctx.key_id), _id(ctx.http_method), _id(ctx.external_path),
        _id(message_id), struct.pack(">Q", ts),
    ])


def request_aad(ctx: AadContext, message_id: str, ts: int) -> bytes:
    return _base(ctx, C2S, message_id, ts)


def response_aad(ctx: AadContext, message_id: str, ts: int, status: int, response_to: str) -> bytes:
    return _base(ctx, S2C, message_id, ts) + struct.pack(">H", status) + _id(response_to)


def encrypt(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    out = AESGCM(key).encrypt(nonce, plaintext, aad)
    return out[:-TAG_BYTES], out[-TAG_BYTES:]


def decrypt(key: bytes, nonce: bytes, aad: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    return AESGCM(key).decrypt(nonce, ciphertext + tag, aad)  # raises InvalidTag


# --------------------------------------------------------------------------- client

@dataclass
class MlbpSession:
    partner_id: str
    session_id: str
    key_id: str
    access_token: str = field(repr=False)
    c2s_key: str = field(repr=False)   # base64url, 32 bytes
    s2c_key: str = field(repr=False)

    def keys(self) -> tuple[bytes, bytes]:
        c2s, s2c = unb64(self.c2s_key), unb64(self.s2c_key)
        if len(c2s) != 32 or len(s2c) != 32:
            raise ValueError("session keys must be 32 bytes")
        return c2s, s2c


@dataclass
class MlbpResponse:
    http_status: int
    success: bool
    code: Optional[str]
    message: Optional[str]
    data: Any

    @property
    def is_final(self) -> bool:
        """False for 202 (PROCESSING / UNKNOWN / RECONCILIATION_REQUIRED): poll status later."""
        return self.http_status != 202


class _Tls13Adapter(HTTPAdapter):
    def __init__(self, context: ssl.SSLContext, **kw):
        self._context = context
        super().__init__(**kw)

    def init_poolmanager(self, *args, **kw):
        kw["ssl_context"] = self._context
        return super().init_poolmanager(*args, **kw)

    def proxy_manager_for(self, *args, **kw):
        kw["ssl_context"] = self._context
        return super().proxy_manager_for(*args, **kw)


def new_idempotency_key() -> str:
    """Random key. Store it with your order before calling topup."""
    return str(uuid.uuid4())


class MlbpClient:
    def __init__(self, base_url: str, environment: str, session: Optional[MlbpSession], *,
                 cert_file: Optional[str] = None, key_file: Optional[str] = None, ca_file: Optional[str] = None,
                 key_password: Optional[str] = None, connect_timeout: float = 5.0,
                 read_timeout: float = 30.0, max_retries: int = 2, retry_backoff: float = 0.5,
                 clock_skew_seconds: int = 120, resilience: Optional[Resilience] = None,
                 ssl_context: Optional[ssl.SSLContext] = None):
        """ssl_context: a context you built that already holds the client certificate and key,
        e.g. one whose key lives in an HSM (OpenSSL pkcs11 provider). It must verify the
        server (CERT_REQUIRED + check_hostname); TLS 1.3 is enforced on it. cert_file,
        key_file and ca_file are then ignored."""
        if not base_url.startswith("https://") or re.search(r"https://[^/]+/.", base_url) or "?" in base_url:
            raise ValueError("base_url must be https://host[:port] with no path (the path is bound into the AAD)")
        if environment not in ENVIRONMENTS:
            raise ValueError(f"environment must be one of {sorted(ENVIRONMENTS)}")
        if not 0 <= max_retries <= 5:
            raise ValueError("max_retries must be 0..5")
        self.base_url = base_url.rstrip("/")
        self.environment = environment
        self.session: Optional[MlbpSession] = None
        self._c2s = self._s2c = b""
        if session is not None:
            self.set_session(session)
        self.timeout = (connect_timeout, read_timeout)
        self.max_retries, self.retry_backoff = max_retries, retry_backoff
        self.clock_skew_ms = clock_skew_seconds * 1000
        self.resilience = resilience or Resilience()
        self._budget = _Budget(self.resilience)
        self._breakers: dict[str, _Breaker] = {}
        self._breakers_lock = threading.Lock()
        self._now = time.monotonic  # overridable in tests

        if ssl_context is not None:
            if ssl_context.verify_mode != ssl.CERT_REQUIRED or not ssl_context.check_hostname:
                raise ValueError("ssl_context must verify the server: CERT_REQUIRED and check_hostname")
            ctx = ssl_context
        else:
            if not (cert_file and key_file):
                raise ValueError("cert_file + key_file (or ssl_context) are required")
            ctx = ssl.create_default_context(cafile=ca_file)  # hostname + chain verification on
            ctx.load_cert_chain(cert_file, key_file, password=key_password)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self._http = requests.Session()
        self._http.trust_env = False  # no surprise proxies rewriting the path
        self._http.mount("https://", _Tls13Adapter(ctx))

    def set_session(self, session: Optional[MlbpSession]) -> None:
        """Switch to another session (after a handshake), or None to drop the current one."""
        if session is None:
            self.session, self._c2s, self._s2c = None, b"", b""
            return
        c2s, s2c = session.keys()
        self.session, self._c2s, self._s2c = session, c2s, s2c

    # ----------------------------------------------------------------- operations

    def topup(self, idempotency_key: str, receiver_number: str, amount_afn, operator_id: Optional[str] = None) -> MlbpResponse:
        """Send or safely resend a top-up. The same key never charges twice."""
        _require_key(idempotency_key)
        payload = {
            "transaction_idempotency_key": idempotency_key,
            "receiver_number": receiver_number,
            "amount": _whole_afn(amount_afn),
            "currency": "AFN",
        }
        if operator_id is not None:
            payload["operator_id"] = operator_id
        return self._call(TOPUP_PATH, payload, idempotency_key)

    def transaction_status(self, idempotency_key: str) -> MlbpResponse:
        _require_key(idempotency_key)
        return self._call(STATUS_PATH, {"transaction_idempotency_key": idempotency_key, "operation": "TOPUP"},
                          idempotency_key)

    def balance(self) -> MlbpResponse:
        return self._call(BALANCE_PATH, {}, None)

    # ----------------------------------------------------------------- transport

    def _breaker(self, path: str) -> _Breaker:
        with self._breakers_lock:
            return self._breakers.setdefault(path, _Breaker(self.resilience))

    def _call(self, path: str, payload: dict, idempotency_key: Optional[str]) -> MlbpResponse:
        plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        last: Optional[BaseException] = None
        money_moving = path == TOPUP_PATH
        breaker = self._breaker(path)
        sent = False
        server_wait = 0.0
        for attempt in range(self.max_retries + 1):
            if attempt:
                if not self._budget.retry_allowed():
                    break  # retry budget spent: stop adding load
                time.sleep(max(server_wait, _jittered(self.retry_backoff * (2 ** (attempt - 1)))))
                server_wait = 0.0
            wait = breaker.acquire(self._now())
            if wait > 0:
                if not sent:
                    raise MlbpCircuitOpen(path, wait)  # nothing went out for this call
                last = MlbpCircuitOpen(path, wait)
                break
            judged = False
            try:
                sent = True
                r = self._exchange(path, plaintext)
                judged = True
                breaker.success()
                self._budget.success()
                return r
            except MlbpProtocolError as e:
                judged = True
                if e.http_status == 429 or (e.http_status == 503 and e.retry_after is not None):
                    breaker.release()  # overloaded, not broken
                    self._budget.failure()
                    last, server_wait = e, e.retry_after or 0.0
                    if server_wait > self.resilience.max_retry_after:
                        if money_moving:
                            raise MlbpOutcomeUnknown(idempotency_key, e) from e
                        raise
                    continue
                if e.http_status >= 500:
                    breaker.failure(self._now())
                    self._budget.failure()
                    last = e
                    continue
                breaker.success()  # reachable and answering
                if money_moving and e.code != "SESSION_RENEWAL_REQUIRED":
                    # Plaintext is unauthenticated: a proxy could have answered after forwarding
                    # the top-up. Never proof that it was not executed.
                    raise MlbpOutcomeUnknown(idempotency_key, e) from e
                raise
            except _RetryableServerError as e:
                judged = True
                breaker.failure(self._now())
                self._budget.failure()
                last, server_wait = e, e.retry_after
            except (requests.ConnectionError, requests.Timeout) as e:
                judged = True
                breaker.failure(self._now())
                self._budget.failure()
                last = e
            finally:
                if not judged:
                    breaker.release()  # e.g. security error: the probe slot must not leak
        raise MlbpOutcomeUnknown(idempotency_key, last)

    def _exchange(self, path: str, plaintext: bytes) -> MlbpResponse:
        s = self.session
        if s is None:
            raise MlbpError("no session: connect first")
        ctx = AadContext(self.environment, s.partner_id, s.session_id, s.key_id, "POST", path)
        message_id = str(uuid.uuid4())
        ts = int(time.time() * 1000)
        nonce = os.urandom(NONCE_BYTES)
        ct, tag = encrypt(self._c2s, nonce, request_aad(ctx, message_id, ts), plaintext)
        envelope = {
            "protocol_version": VERSION, "session_id": s.session_id, "key_id": s.key_id,
            "message_id": message_id, "timestamp": ts,
            "nonce": b64(nonce), "ciphertext": b64(ct), "tag": b64(tag),
        }
        resp = self._http.post(self.base_url + path, json=envelope, timeout=self.timeout, allow_redirects=False,
                               headers={"Authorization": "Bearer " + s.access_token, "Accept": "application/json"})
        return self._open(ctx, message_id, resp.status_code, resp.content,
                          _retry_after(resp.headers.get("Retry-After")))

    def _open(self, ctx: AadContext, request_message_id: str, status: int, body: bytes,
              retry_after: Optional[float] = None) -> MlbpResponse:
        try:
            node = json.loads(body)
        except ValueError:
            node = None
        if not isinstance(node, dict) or "ciphertext" not in node:
            code = node.get("error") if isinstance(node, dict) and node.get("error") else f"HTTP_{status}"
            raise MlbpProtocolError(status, code, retry_after)
        s = self.session
        if (node.get("protocol_version") != VERSION or node.get("session_id") != s.session_id
                or node.get("key_id") != s.key_id or node.get("response_to_message_id") != request_message_id):
            raise MlbpSecurityError("response not bound to this request")
        message_id = node.get("message_id")
        if not isinstance(message_id, str) or not _UUID.fullmatch(message_id):
            raise MlbpSecurityError("malformed response message_id")
        ts = node.get("timestamp")
        if not isinstance(ts, int) or abs(int(time.time() * 1000) - ts) > self.clock_skew_ms:
            raise MlbpSecurityError("response timestamp outside allowed skew")
        try:
            nonce, tag, ct = unb64(node["nonce"]), unb64(node["tag"]), unb64(node["ciphertext"])
            if len(nonce) != NONCE_BYTES or len(tag) != TAG_BYTES:
                raise MlbpSecurityError("bad nonce/tag length")
            plain = decrypt(self._s2c, nonce, response_aad(ctx, message_id, ts, status, request_message_id), ct, tag)
            b = json.loads(plain)
        except InvalidTag as e:
            raise MlbpSecurityError("response authentication failed") from e
        except (ValueError, KeyError, TypeError) as e:
            raise MlbpSecurityError("malformed response") from e
        result = MlbpResponse(status, bool(b.get("success")), b.get("code"), b.get("message"), b.get("data"))
        if status >= 500:
            raise _RetryableServerError(result.code, retry_after)
        return result


def _jittered(base: float) -> float:
    """Uniform on [base/2, base]: spreads retries from many partners after a shared outage."""
    return base / 2 + random.uniform(0, base / 2)


def _require_key(key: str) -> None:
    if not isinstance(key, str) or not _KEY.fullmatch(key):
        raise ValueError("idempotency key must be 16-64 chars of [A-Za-z0-9._:-]")


def _whole_afn(amount) -> str:
    if isinstance(amount, float):
        raise ValueError("pass amount as int, str or Decimal, never float")
    try:
        d = Decimal(str(amount))
    except InvalidOperation:
        raise ValueError("amount must be a number") from None
    if d != d.to_integral_value() or d <= 0 or d > 999_999_999:
        raise ValueError("amount must be a whole number of AFN, 1..999999999")
    return str(int(d))


# --------------------------------------------------------------------------- CLI

def _selftest(path: str) -> int:
    """Check this implementation against the shared MLBP-4.1 test vectors."""
    with open(path) as f:
        vectors = json.load(f)
    for v in vectors["vectors"]:
        ctx = AadContext(**v["context"])
        rq, rs = v["request"], v["response"]
        aad = request_aad(ctx, rq["message_id"], rq["timestamp"])
        assert aad.hex() == rq["aad_hex"], f"{v['name']}: request AAD mismatch"
        ct, tag = encrypt(unb64(v["c2s_key"]), unb64(rq["nonce"]), aad, rq["plaintext"].encode())
        assert (b64(ct), b64(tag)) == (rq["ciphertext"], rq["tag"]), f"{v['name']}: request ciphertext mismatch"
        raad = response_aad(ctx, rs["message_id"], rs["timestamp"], rs["status"], rq["message_id"])
        assert raad.hex() == rs["aad_hex"], f"{v['name']}: response AAD mismatch"
        pt = decrypt(unb64(v["s2c_key"]), unb64(rs["nonce"]), raad, unb64(rs["ciphertext"]), unb64(rs["tag"]))
        assert pt.decode() == rs["plaintext"], f"{v['name']}: response plaintext mismatch"
        print(f"ok  {v['name']}")
    return 0


def _client_from_env() -> MlbpClient:
    e = os.environ
    session = MlbpSession(e["MLBP_PARTNER_ID"], e["MLBP_SESSION_ID"], e["MLBP_KEY_ID"],
                          e["MLBP_ACCESS_TOKEN"], e["MLBP_C2S_KEY"], e["MLBP_S2C_KEY"])
    return MlbpClient(e["MLBP_BASE_URL"], e["MLBP_ENVIRONMENT"], session,
                      cert_file=e["MLBP_CERT_FILE"], key_file=e["MLBP_KEY_FILE"], ca_file=e.get("MLBP_CA_FILE"))


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[0] == "selftest":
        return _selftest(argv[1])
    if not argv or argv[0] not in {"topup", "status", "balance"}:
        print("usage: mlbp_client.py selftest VECTORS.json | balance | status KEY | topup RECEIVER AMOUNT [KEY]",
              file=sys.stderr)
        return 2
    client = _client_from_env()
    if argv[0] == "balance":
        r = client.balance()
    elif argv[0] == "status":
        r = client.transaction_status(argv[1])
    else:
        key = argv[3] if len(argv) > 3 else new_idempotency_key()
        print(f"idempotency key: {key}", file=sys.stderr)
        r = client.topup(key, argv[1], argv[2])
    print(json.dumps(r.__dict__, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
