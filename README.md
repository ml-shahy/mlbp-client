# mlbp-client

MindLabs Business Partner **MLBP-4.1** client SDKs and conformance test vectors for the
encrypted Business Partner v3 API.

**Protocol:** TLS 1.3 + mTLS, X25519/HKDF handshake, AES-256-GCM envelopes with canonical AAD,
three-factor authentication (mTLS certificate + client secret + API login), idempotent top-ups,
balance and transaction status.

## Contents

| Path | Description |
|---|---|
| [`mlbp-client-java/`](mlbp-client-java/) | Java 17+ client library + `mlbpsdk` command-line tool. Core needs only Jackson; optional Spring Boot 3 auto-configuration. |
| [`mlbp-client-python/`](mlbp-client-python/) | Single-file Python 3.9+ client (`mlbp_client.py`) and full SDK (`mindlabs_sdk.py`). |
| [`test-vectors/`](test-vectors/) | Shared MLBP-4.1 conformance vectors (`mlbp-4.1-vectors.json`), asserted by the server, the Java SDK and the Python SDK. |

## Quick start

### Java

```bash
cd mlbp-client-java
gradle assemble     # builds build/libs/mlbpsdk.jar (self-contained CLI)
java -jar build/libs/mlbpsdk.jar --help
```

Drop-in usage in an application: see [`mlbp-client-java/README.md`](mlbp-client-java/README.md)
and the step-by-step [`docs/INTEGRATION_GUIDE.md`](mlbp-client-java/docs/INTEGRATION_GUIDE.md).

### Python

```bash
cd mlbp-client-python
pip install -r requirements.txt
python mindlabs_sdk.py selftest ../test-vectors/mlbp-4.1-vectors.json
```

See [`mlbp-client-python/README.md`](mlbp-client-python/README.md).

## Onboarding & further docs

- Onboarding (who does what, testing before coding): see the MindLabs onboarding guide.
- Language-agnostic SDK implementation guide: see the MindLabs MLBP-4.1 implementation guide.
- Wire format: [`test-vectors/mlbp-4.1-vectors.json`](test-vectors/mlbp-4.1-vectors.json).

## Support

`tech.support@mindlabssolutions.com`
