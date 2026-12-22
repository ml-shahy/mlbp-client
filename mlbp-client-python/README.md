# mlbp_client (Python)

Single-file client for the Business Partner v3 API (MLBP-4.1). Python 3.9+.

```bash
pip install -r requirements.txt
python mlbp_client.py selftest ../test-vectors/mlbp-4.1-vectors.json   # interop check, no network
python mindlabs_sdk.py selftest ../test-vectors/mlbp-4.1-vectors.json  # includes the handshake vector
python -m unittest test_mindlabs_sdk -v                                 # SDK flow against a fake server
```

## MindLabs SDK (recommended)

`mindlabs_sdk.py` does the handshake, the client-secret proof, the server-signature check and the
encrypted login, then returns a `MindLabsTransactionUnit`. An expired session is renewed and
the request is resent with the same idempotency key.

```python
from mindlabs_sdk import MindLabs, MindLabsConfig, MindLabsLoginError, create_crf_request

# 1. Certificate request file: the key stays here (0600); send client.csr to MindLabs
crf = create_crf_request("/etc/partner", "Acme Telecom", "ops@acme.example")

# 2. Connect
cfg = MindLabsConfig(base_url="https://mlbp.example.com", environment="sandbox",
                     partner_id="agent-1010001064", client_secret=os.environ["MINDLABS_CLIENT_SECRET"],
                     server_signing_keys={"bp-hs-2026-01": open("bp-server-signing.pem").read()},
                     cert_file="client.crt", key_file="client.key", ca_file="mindlabs-ca.pem")
# or MindLabsConfig.from_env()  (MINDLABS_BASE_URL, _ENVIRONMENT, _PARTNER_ID, _CLIENT_SECRET, _SERVER_KID,
#     _SERVER_KEY_FILE, _CERT_FILE + _KEY_FILE [+ _KEY_PASSWORD] or _P12_FILE + _P12_PASSWORD, _CA_FILE)

with MindLabs(cfg).connect("acme-api", os.environ["MINDLABS_API_PASSWORD"]) as unit:
    r = unit.recharge("0790000000", 100)          # r.idempotency_key: store it with the order
    print(r.data["state"], unit.balance().data)
    unit.transaction_status(r.idempotency_key)
# leaving the block logs out
```

CLI:

```bash
python mindlabs_sdk.py crf ./out "Acme Telecom" ops@acme.example
MINDLABS_API_USER=acme-api MINDLABS_API_PASSWORD=... python mindlabs_sdk.py balance
python mindlabs_sdk.py recharge 0790000000 100 [key]
python mindlabs_sdk.py status <key>
```

## Low-level client (static session)

```python
import os
from mlbp_client import MlbpClient, MlbpSession, MlbpOutcomeUnknown, MlbpSecurityError, new_idempotency_key

session = MlbpSession(partner_id="partner-1", session_id=os.environ["MLBP_SESSION_ID"],
                      key_id=os.environ["MLBP_KEY_ID"], access_token=os.environ["MLBP_ACCESS_TOKEN"],
                      c2s_key=os.environ["MLBP_C2S_KEY"], s2c_key=os.environ["MLBP_S2C_KEY"])
client = MlbpClient("https://mlbp.example.com", "sandbox", session,
                    cert_file="partner.crt", key_file="partner.key", ca_file="server-ca.pem")

key = new_idempotency_key()           # store with the order BEFORE calling
try:
    r = client.topup(key, "0790000000", 100)
    print(r.http_status, r.data["state"])
    if not r.is_final:                # 202: PROCESSING / UNKNOWN
        ...                           # later: client.transaction_status(key)
except (MlbpOutcomeUnknown, MlbpSecurityError):
    ...                               # NOT failed: reconcile with transaction_status(key)
```

CLI (reads `MLBP_BASE_URL`, `MLBP_ENVIRONMENT`, `MLBP_CERT_FILE`, `MLBP_KEY_FILE`, `MLBP_CA_FILE`
and the session variables above):

```bash
python mlbp_client.py balance
python mlbp_client.py topup 0790000000 100            # prints the generated key to stderr
python mlbp_client.py status <key>
```

The money-safety rules and per-request behaviour are the same as the Java client; see
`../mlbp-client-java/README.md`. Pass amounts as `int`, `str` or `Decimal`, never `float`.
