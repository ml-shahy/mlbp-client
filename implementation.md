# MLBP-4.1 SDK Implementation Guide

For engineering teams implementing a partner SDK for the MindLabs Business Partner v3 API in **any language**.

> **Authoritative references**
> - Protocol/spec: MindLabs API Security Architecture Specification v4.1 (MLBP-4.1)
> - **Conformance test vectors (normative bytes):** [`test-vectors/mlbp-4.1-vectors.json`](test-vectors/mlbp-4.1-vectors.json)
> - Reference implementations: [`mlbp-client-java`](mlbp-client-java) and [`mlbp-client-python`](mlbp-client-python)
> - Onboarding / who-does-what: MindLabs onboarding guide (available from MindLabs support)

A correct SDK is validated by matching the **test vectors** bit-for-bit before talking to a server. Do that first (see §11).

---

## 1. What the SDK must do

1. Present the partner's **client certificate + private key** over **TLS 1.3 with mTLS**.
2. Perform the **MLBP-4.1 handshake** to establish a session (X25519 + HKDF → directional AES-256-GCM keys + an opaque bearer token).
3. Prove the **client secret** during the handshake.
4. Perform an **encrypted login** with the admin-issued **API username + password**.
5. Send business calls (`topup`, `balance`, `transactionStatus`) as **AES-256-GCM envelopes** with a canonical **AAD**.
6. Verify and decrypt every response envelope before returning data.
7. Handle **session renewal** transparently and **idempotent retries** safely.

Nothing unverified may ever be returned to the caller.

---

## 2. Constants

| Name | Value |
|---|---|
| `protocol_version` | `MLBP-4.1` |
| `suite` | `MLBP-4.1-X25519-ECDSA-P256-SHA256-AES-256-GCM` |
| `environment` | `sandbox` \| `uat` \| `production` |
| AES key size | 32 bytes (AES-256) |
| GCM nonce | 12 bytes (random, fresh per message) |
| GCM tag | 16 bytes |
| Handshake nonce | 32 bytes |
| X25519 public key | 32 bytes, raw little-endian |
| Certificate thumbprint | 32 bytes = SHA-256 of the client certificate **DER** |
| HKDF key block | 160 bytes = c2s(32) ‖ s2c(32) ‖ confirmClient(32) ‖ confirmServer(32) ‖ control(32) |
| Clock skew | ±120 s (server default) |
| Max ciphertext | 64 KiB (decoded) |
| Max operations per directional key | 2²⁴ |

**Base64:** all binary JSON fields are **base64url without padding** (`-`/`_`, no `=`). Reject padded input when decoding.

---

## 3. Canonical binary encoding

Every structure that is signed, hashed, MACed, or used as AAD is built with this encoding. There are **no delimiters or terminators**.

| Element | Encoding |
|---|---|
| `u16` | 2 bytes, unsigned, **big-endian** |
| `u64` | 8 bytes, unsigned, **big-endian** |
| `id` (identifier) | `u16 length ‖ ASCII bytes`; must match `[\x21-\x7E]{1,512}` |
| `bytes` / `utf8` | `u16 length ‖ bytes` (utf8 = UTF-8; id = ASCII) |

Implement a tiny `Encoder` with `id()`, `bytes()`, `utf8()`, `u16()`, `u64()` and a `done()` returning the byte array. All multi-field structures below are simply fields appended in the stated order.

---

## 4. Transport

- **TLS 1.3** only.
- **mTLS:** present the partner client certificate + private key. The server (nginx) verifies the chain against the MLBP issuing CA and forwards the certificate to BP.
- **HTTP/1.1**, `Content-Type: application/json`, `Accept: application/json`.
- **No redirects.**
- Do **not** add query strings to encrypted endpoints (the server rejects them).
- `Authorization: Bearer <access_token>` on all **encrypted** calls and on `login`/`logout`.
- The handshake endpoints are **plaintext** JSON and require **no** bearer token (mTLS is the only transport auth there).

### Endpoints

| Method | Path | Auth | Body |
|---|---|---|---|
| GET | `/bp/api/v3/business-partners/health` | none (plaintext) | — |
| POST | `/bp/api/v3/session/handshake` | mTLS | ClientHello (plaintext JSON) |
| POST | `/bp/api/v3/session/handshake/finish` | mTLS | FinishRequest (plaintext JSON) |
| POST | `/bp/api/v3/session/login` | mTLS + Bearer | encrypted envelope `{username,password}` |
| POST | `/bp/api/v3/session/logout` | mTLS + Bearer | encrypted envelope `{}` |
| POST | `/bp/api/v3/business-partners/topups` | mTLS + Bearer | encrypted envelope |
| POST | `/bp/api/v3/business-partners/balance` | mTLS + Bearer | encrypted envelope |
| POST | `/bp/api/v3/transactions/status` | mTLS + Bearer | encrypted envelope |

### TLS/mTLS expectations

- If the TLS certificate has no SAN for the configured host, connection must fail.
- If the server requires mTLS and the client presents none, TLS fails.
- The client SHOULD allow configuring a **trusted CA** (when the server TLS cert is not publicly trusted).

---

## 5. Handshake (session establishment)

Two round trips, plaintext JSON over mTLS. All binary fields are base64url.

### 5.1 ClientHello → ServerHello

#### Client generates
- an ephemeral **X25519** key pair; `client_ephemeral_public_key` = raw 32-byte public (little-endian)
- `client_nonce` = 32 random bytes
- `client_handshake_id` = random **UUID v4** (lowercase)
- `issued_at` = current **Unix seconds**
- `client_certificate_thumbprint` = SHA-256 of the **DER** of the client certificate

#### Signed bytes (client signature)

```
Encoder:
  utf8("MLBP-4.1 CLIENT_HELLO")
  id("MLBP-4.1")
  id(environment)
  id(partner_id)                    // "agent-<digits>"
  id(client_handshake_id)
  bytes(client_nonce)               // 32
  bytes(client_ephemeral_public_key)// 32
  bytes(client_certificate_thumbprint) // 32
  id(requested_suite)               // the suite constant
  u64(issued_at)
```

Sign those bytes with the **client certificate's private key**:
- EC (P-256/P-384): `SHA256withECDSA` (DER-encoded signature)
- RSA (3072–8192): `RSASSA-PSS`, SHA-256, MGF1-SHA-256, 32-byte salt

#### Request JSON (`POST /bp/api/v3/session/handshake`)

```json
{
  "protocol_version": "MLBP-4.1",
  "environment": "uat",
  "partner_id": "agent-16291",
  "client_handshake_id": "<uuid>",
  "client_nonce": "<b64url 32B>",
  "client_ephemeral_public_key": "<b64url 32B>",
  "client_certificate_thumbprint": "<b64url 32B>",
  "requested_suite": "MLBP-4.1-X25519-ECDSA-P256-SHA256-AES-256-GCM",
  "issued_at": 1797760800,
  "client_signature": "<b64url>"
}
```

#### ServerHello response

```json
{
  "protocol_version": "MLBP-4.1",
  "environment": "uat",
  "partner_id": "agent-16291",
  "client_handshake_id": "<echo>",
  "client_certificate_thumbprint": "<echo>",
  "client_nonce": "<echo>",
  "client_ephemeral_public_key": "<echo>",
  "server_nonce": "<b64url 32B>",
  "server_ephemeral_public_key": "<b64url 32B>",
  "session_id": "...",
  "key_id": "k1....",
  "selected_suite": "MLBP-4.1-...",
  "server_identity": "mindlabs-bp",
  "server_signing_kid": "bp-hs-...",
  "transcript_time": 1797760801,
  "server_signature": "<b64url>"
}
```

#### Client MUST verify before deriving keys
1. Every echoed field (`protocol_version`, `environment`, `partner_id`, `client_handshake_id`, `client_nonce`, `client_ephemeral_public_key`, `client_certificate_thumbprint`) **equals** what was sent.
2. `selected_suite` is the expected suite.
3. `server_signing_kid` is **pinned** (look up the configured EC P-256 public key for that kid; unknown kid → abort).
4. `transcript_time` is within ±clockSkew of now (Unix seconds).
5. `server_signature` verifies over `serverSignedBytes(th)` with the pinned server key (`SHA256withECDSA`).

#### Transcript hash

```
Encoder:
  id("MLBP-4.1")
  id(environment)
  id(partner_id)
  id(client_handshake_id)
  bytes(client_certificate_thumbprint)   // 32
  bytes(client_nonce)                    // 32
  bytes(client_ephemeral_public_key)     // 32
  bytes(server_nonce)                    // 32
  bytes(server_ephemeral_public_key)     // 32
  id(session_id)
  id(key_id)
  id(selected_suite)
  id(server_identity)
  id(server_signing_kid)
  u64(transcript_time)
            ↓
TH = SHA-256(transcript_bytes)

serverSignedBytes = Encoder: utf8("MLBP-4.1 SERVER_TRANSCRIPT"), bytes(TH)
```

#### Key agreement + derivation

```
Z = X25519(client_ephemeral_private, server_ephemeral_public_key)   // 32 bytes, raw LE
    reject: wrong length, top bit set, or all-zero shared secret

salt = SHA-256( Encoder:
          utf8("MLBP-4.1 HKDF SALT")
          bytes(client_nonce_32)      // NOTE: 32-byte handshake nonce
          bytes(server_nonce_32)
          bytes(TH) )

info = Encoder:
          utf8("MLBP-4.1 SESSION KEYS")
          id(environment)
          id(partner_id)
          id(session_id)
          id(key_id)
          bytes(TH)

OKM = HKDF-SHA-256(salt, IKM=Z, info=info, length=160)

c2sKey          = OKM[0:32]
s2cKey          = OKM[32:64]
confirmClient   = OKM[64:96]
confirmServer   = OKM[96:128]
controlKey      = OKM[128:160]
```

> **Important:** the HKDF salt uses the **32-byte** `client_nonce`/`server_nonce` from the handshake, not the 12-byte envelope nonce.

### 5.2 Finish (credential proof + key confirmation)

```
credential_proof = HMAC-SHA256(client_secret,
                     Encoder: utf8("MLBP-4.1 CLIENT CREDENTIAL PROOF"), bytes(TH))

client_finish    = HMAC-SHA256(confirmClient_key,
                     Encoder: utf8("MLBP-4.1 CLIENT FINISH"), bytes(TH))
```

`client_secret` is the admin-issued 32-byte secret (base64url decoded).

#### Request JSON (`POST /bp/api/v3/session/handshake/finish`)

```json
{
  "session_id": "...",
  "client_handshake_id": "<same uuid>",
  "credential_proof": "<b64url>",
  "client_finish": "<b64url>"
}
```

#### Response

```json
{
  "server_finish": "<b64url>",
  "access_token": "<opaque token>",
  "token_type": "Bearer",
  "expires_at": 1797789600000,
  "idle_timeout_seconds": 900,
  "login_required": true
}
```

#### Client MUST verify
```
expected = HMAC-SHA256(confirmServer_key,
              Encoder: utf8("MLBP-4.1 SERVER FINISH"), bytes(TH), bytes(SHA-256(client_finish)))
```
Constant-time compare `expected` with `server_finish`. If it fails → abort (possible MITM).
Store `access_token`, `c2sKey`, `s2cKey`, `session_id`, `key_id`. **Discard** `confirmClient`, `confirmServer`, `controlKey` and the ephemeral private key. The session is now `ACTIVE` but **pre-login**.

---

## 6. Encrypted envelope

### 6.1 Envelope JSON

Request:
```json
{
  "protocol_version": "MLBP-4.1",
  "session_id": "...",
  "key_id": "...",
  "message_id": "<uuid v4 lowercase>",
  "timestamp": 1797760800123,
  "nonce": "<b64url 12B>",
  "ciphertext": "<b64url>",
  "tag": "<b64url 16B>"
}
```

Response adds:
```json
"response_to_message_id": "<the request's message_id>"
```

Rules:
- `message_id` = lowercase UUID v4 (regex `[0-9a-f]{8}-...`).
- `timestamp` = **milliseconds** Unix time; must be within ±clockSkew (±120 s) of server time.
- `nonce` = fresh random 12 bytes **per message**.
- `ciphertext`/`tag` are base64url **without padding**.
- Requests must **not** contain `response_to_message_id`.
- No query string.

### 6.2 AAD (normative field order)

**C2S (request):**
```
Encoder:
  id("MLBP-4.1")
  id(environment)
  id("C2S")
  id(partner_id)
  id(session_id)
  id(key_id)
  id(http_method)        // "POST"
  id(external_path)      // e.g. "/bp/api/v3/business-partners/balance"  (external path, no query)
  id(message_id)
  u64(timestamp_ms)
```

**S2C (response)** = same base with `direction = "S2C"`, then:
```
  u16(http_status)        // actual HTTP status of the response
  id(response_to_message_id)
```

The AAD binds the **method and path** and, for responses, the **HTTP status** and the request `message_id`.

### 6.3 AES-256-GCM

- Key: `c2sKey` for requests, `s2cKey` for responses.
- Nonce: 12 bytes, fresh.
- Tag: 16 bytes. On the wire the tag is transmitted **separately**; pass `ciphertext ‖ tag` to the AEAD and split the output.
- Any authentication failure = reject the whole message.

### 6.4 Sending an encrypted call

```
message_id = random uuid v4;  ts = now_millis();  nonce = random 12B
aad = request_aad(...)
(ciphertext, tag) = AES-256-GCM-Encrypt(c2sKey, nonce, aad, plaintext_json_bytes)
POST path  with Authorization: Bearer <token>  and envelope JSON
```

### 6.5 Receiving/verifying a response (all checks mandatory)

1. If the response is not an envelope (`ciphertext` missing) → it is a **plaintext protocol error** `{"error":"CODE"}` (or a proxy error). Handle by `error`/HTTP status (see §9).
2. Verify `protocol_version`, `session_id`, `key_id`, and `response_to_message_id == request message_id`.
3. `response message_id` is a valid lowercase UUID v4.
4. `timestamp` within ±clockSkew of now.
5. Decode `nonce` (12B), `tag` (16B), `ciphertext`.
6. `aad = response_aad(ctx, response_message_id, response_timestamp, http_status, request_message_id)`.
7. `plaintext = AES-256-GCM-Decrypt(s2cKey, nonce, aad, ciphertext, tag)` — any failure → reject.
8. Parse plaintext JSON: `{"success":bool,"code":"...","message":"...","data":{...}|null}`.

Nothing may be returned to the caller before steps 1–8 pass.

---

## 7. Session login / logout (encrypted)

After the handshake, the session is pre-login and may only `login`/`logout`.

### Login
`POST /bp/api/v3/session/login` with an envelope whose plaintext is:
```json
{"username": "<api-login-username>", "password": "<api-login-password>"}
```
Response `data`:
```json
{"username": "...", "expires_at": <epoch ms>, "idle_timeout_seconds": 900}
```
On success the session is `LOGGED_IN` and business scopes are available.
Second login on the same session → error `ALREADY_LOGGED_IN`.

### Logout
`POST /bp/api/v3/session/logout` with encrypted `{}`. Response `data`: `{"logged_out": true}`.
Server marks the session `REVOKED` and clears the access token.

---

## 8. Business operations

All are `POST` encrypted envelopes. Idempotency keys match `[A-Za-z0-9._:-]{16,64}` (case-sensitive). Recommend UUID text.

### Top-up — `/bp/api/v3/business-partners/topups`
Plaintext payload:
```json
{
  "transaction_idempotency_key": "order-...",
  "receiver_number": "0794793333",
  "amount": "100",
  "currency": "AFN",
  "operator_id": "optional"
}
```
- `amount` is a **decimal string of whole AFN** (1..999999999); fractional is rejected.
- `operator_id` optional (omit to let the server detect).

### Balance — `/bp/api/v3/business-partners/balance`
Plaintext payload: `{}`.

### Transaction status — `/bp/api/v3/transactions/status`
Plaintext payload:
```json
{"transaction_idempotency_key": "order-...", "operation": "TOPUP"}
```

### Response body (decrypted)
```json
{"success": true, "code": "SUCCEEDED", "message": "ok", "data": { ... }}
```

`data` for topup/status (`TransactionResult`):
```json
{
  "transaction_idempotency_key": "order-...",
  "operation": "TOPUP",
  "transaction_id": "...",
  "state": "SUCCEEDED | FAILED_FINAL | PROCESSING | UNKNOWN | RECONCILIATION_REQUIRED",
  "receiver_number": "0794793333",
  "amount": "100",
  "currency": "AFN",
  "error_code": null,
  "message": "ok"
}
```

`data` for balance (`BalanceResult`):
```json
{"account_reference": "1010013453", "balance": "-1334.79", "currency": "AFN", "as_of": "<timestamp>"}
```

### HTTP status meaning
| Status | Meaning |
|---|---|
| `200` | final result |
| `202` | **not final** (`PROCESSING` / `UNKNOWN` / `RECONCILIATION_REQUIRED`) → poll `status` with the **same** idempotency key |
| `4xx` | business rejection (decrypted body carries `code`/`message`) |
| plaintext `4xx`/`5xx` with `{"error": CODE}` | protocol error (see §9) |

`isFinal` = `http_status != 202`.

---

## 9. Errors, retries, renewal

### Plaintext protocol errors (before authentication)
Body `{"error":"CODE"}`, HTTP status as in the table:

| Code | HTTP | Meaning |
|---|---|---|
| `INVALID_REQUEST` | 400 | malformed envelope/message |
| `UNAUTHORIZED` | 401 | auth failure (token, session, signature, cert, login) |
| `FORBIDDEN` | 403 | missing scope / forbidden |
| `LOGIN_REQUIRED` | 403 | business call before encrypted login |
| `REPLAY_REJECTED` | 409 | duplicated message id / replay |
| `SESSION_RENEWAL_REQUIRED` | 401 | session expired/idle/max lifetime → re-handshake |
| `SESSION_LIMIT_REACHED` | 429 | too many active sessions |
| `PAYLOAD_TOO_LARGE` | 413 | ciphertext over 64 KiB |

### Encrypted business errors (after authentication)
Decrypted `{success:false, code, message, data:null}` with e.g.:
- `INVALID_LOGIN`, `SESSION_ENDED`, `SESSION_REVOKED`, `ALREADY_LOGGED_IN`
- `IDEMPOTENCY_KEY_CONFLICT` (409; same key, different body)
- `INVALID_PAYLOAD`, `INVALID_AMOUNT`, `UNKNOWN_OPERATOR`, etc.

### Retry / renewal algorithm (recommended)
```
for attempt in 0..maxRetries:
    session = ensure_session()            # handshake + login if none
    try:
        return exchange(session, ...)
    on ProtocolError e:
        if e.code == SESSION_RENEWAL_REQUIRED and not renewed:
            invalidate(session); renewed = true; attempt--   # renewal is not a retry
            continue
        if e.http_status >= 500:          # retryable
            last = e; continue
        throw e
    on verified encrypted 5xx:            # retryable (server dedupes)
        last = ...; continue
    on network/timeout:
        last = ...; continue
throw OutcomeUnknown(idempotency_key, last)
```
- **Never** retry a non-5xx rejection with the same bytes.
- **Timeouts / outcome unknown** → caller must reconcile via `status` with the same idempotency key (the server never double-charges).
- Renewal = drop session, redo handshake + login, then resend the **same** request with the **same** idempotency key.

### Session limits (server-enforced)
- idle timeout 15 min (configurable), max lifetime 8 h (configurable)
- max 5 concurrent ACTIVE sessions per partner
- max 3 wrong logins per session → session REVOKED
- max 10 consecutive wrong API passwords → credential LOCKED (admin reissue)
- max 2²⁴ operations per directional key → forces renewal

---

## 10. Conformance requirements for a new SDK

Before integrating with a live server, the SDK MUST pass the shared vectors:

1. For each vector in `test-vectors/mlbp-4.1-vectors.json` `vectors[]`:
   - Build the AAD and assert it equals `aad_hex`.
   - Encrypt the `plaintext` with the given key/nonce and assert `ciphertext`/`tag`.
   - Decrypt `response` and assert plaintext.
   - `topup-200`, `status-202`, `balance-empty-utf8` must all round-trip.
2. For the `handshake` section:
   - Derive the X25519 public keys from the given private scalars (`client_ephemeral_public_key_hex`, `server_ephemeral_public_key_hex`).
   - Assert `client_hello_signed_bytes_hex`, `transcript_bytes_hex`, `transcript_hash_hex`, `server_signed_bytes_hex`.
   - Assert `shared_secret_hex`, all five derived keys, `credential_proof_hex`, `client_finish_hex`, `server_finish_hex`.

Passing these guarantees byte-for-byte interoperability with the BP server (the same vectors are asserted by `InteropVectorsTest` on the server and by the Java and Python SDKs).

See `mlbp-client-java/src/test/java/mls/mlbp/client/MlbpCryptoVectorsTest.java` and
`mlbp-client-python/mindlabs_sdk.py selftest` for reference test harnesses.

---

## 11. Implementation checklist (per language)

- [ ] Base64url (no padding) encode/decode; reject padded.
- [ ] `Encoder` with `id`/`bytes`/`utf8`/`u16`/`u64` (big-endian).
- [ ] SHA-256, HMAC-SHA-256, HKDF-SHA-256, AES-256-GCM (use a vetted library; do not hand-roll crypto).
- [ ] X25519 (RFC 7748) with raw 32-byte little-endian public keys; reject bad keys / all-zero secret.
- [ ] ECDSA P-256/P-384 `SHA256withECDSA` (DER) and RSA `RSASSA-PSS` (SHA-256, MGF1-SHA-256, 32-byte salt) sign+verify.
- [ ] TLS 1.3 + client certificate + configurable trusted CA; reject redirects.
- [ ] Handshake: ClientHello signing, ServerHello echo/pinning/timestamp verification, transcript hash, key derivation, finish MAC verification.
- [ ] Encrypted envelope build/open with AAD binding (method, path, status, response_to_message_id).
- [ ] Session login/logout; **pre-login scope** enforcement (business calls only after login).
- [ ] Fresh message_id + nonce per message & retry.
- [ ] Renewal on `SESSION_RENEWAL_REQUIRED`; safe retry/OutcomeUnknown with idempotency reconciliation.
- [ ] Zero/clear sensitive buffers (shared secret, session keys, client secret, passwords) where the language allows.
- [ ] Config: `base-url`, `environment`, `partner-id`, cert+key (or p12), `server-signing-kid`, `server-signing-key`, `client-secret`, optional `trusted-ca`.
- [ ] Secret management: never hardcode; allow env vars; never log plaintext payloads/keys/tokens.
- [ ] Conformance tests against the vectors (§10) in CI.

---

## 12. Minimal call sequence (reference)

```
connect():
  handshake()          # plaintext over mTLS → session keys + token
  login(username, pw)  # encrypted envelope → LOGGED_IN

balance():
  envelope({}, POST /bp/api/v3/business-partners/balance)

topup(key, phone, amount, operator?):
  envelope({..., "transaction_idempotency_key": key, ...},
           POST /bp/api/v3/business-partners/topups)
  if status == 202: transactionStatus(key)

logout():
  envelope({}, POST /bp/api/v3/session/logout)   # revokes session
```
