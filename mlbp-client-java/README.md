# mlbp-client (Java / Spring Boot)

Client for the Business Partner v3 API (MLBP-4.1: TLS 1.3 + mTLS, AES-256-GCM envelopes
with a canonical AAD, idempotent top-ups). Java 17+. The core needs only Jackson;
Spring Boot 3 auto-configuration is used if it is on the classpath.

**New partner?** Follow the step-by-step [Integration Guide](docs/INTEGRATION_GUIDE.md), from
creating the CSR to the first top-up, with troubleshooting.

## Install

```groovy
implementation 'mls.mlbp:mlbp-client:0.1.0'
```

## `mlbpsdk` command-line tool (no code needed)

`build/libs/mlbpsdk.jar` (made by `gradle assemble` or `gradle sdkJar`) is a single runnable jar.
`bin/mlbpsdk` (Linux/macOS) and `bin/mlbpsdk.cmd` (Windows) start it. They need Java 17 or newer.
It is written for people who are not IT staff: it asks plain questions, picks sensible
defaults, and explains failures in plain words.

### For partners: three steps

1. **`mlbpsdk --csr`** asks two things: company name and e-mail. It creates
   `mindlabs-cert/client.key` (owner-only, never overwritten: a second run makes `client-2.key`)
   and `mindlabs-cert/client.csr`. It then prints a ready e-mail: To
   `tech.support@mindlabssolutions.com`, Subject `Certificate request - <company>`, and a message
   to copy between two marked lines. The same e-mail is saved as `mindlabs-cert/client-email-to-mindlabs.txt`.
2. **MindLabs replies** with the certificate (`mlbp-client-<agent>-<n>.crt.pem`), the issuing CA and
   `mindlabs-connection.properties`. The partner saves them in `mindlabs-cert`. A secret code, the
   username and the password come separately, never in the same e-mail.
3. **`mlbpsdk --userName=<user name>`.** On the first run it sets the computer up. It asks only
   which folder holds the files (default `mindlabs-cert`) and the secret code. The agent number
   comes from the certificate, and the server address and keys from the connection file. Then it
   asks for the password, connects, shows the balance and signs out. Later runs ask only for
   the password.

```text
  ▸ Loading your settings .......................... DONE
  ▸ Checking your certificate ...................... DONE  valid until 2027-12-20
  ▸ Finding MindLabs ............................... DONE
  ▸ Opening an encrypted connection ................ DONE
  ▸ Connection ..................................... SECURE  encrypted end to end
  ▸ Making sure this is really MindLabs ............ DONE  verified
  ▸ Signing in ..................................... DONE  acme.trading
  ▸ Fetching balance ............................... DONE
  ┌───────────────────────────────┐
  │  BALANCE                      │
  │  1,254,300.75 AFN             │
  ...
```

When something fails, the step is marked FAILED, followed by what to do and the support address.

### Other commands and options

| Command / option | What it does |
|---|---|
| `--setup` | Runs setup again (new certificate, new secret code). |
| `--advanced` | For IT staff. `--csr --advanced` also asks the common name, country, folder and file name, and shows the key fingerprint. `--setup --advanced` asks every value by hand (URL, environment, agent number of 9-13 digits, files, kid, trusted CA, client secret). |
| `--verbose` | Technical step names (TLS version, X25519, HKDF, ...) and stack traces. |
| `--config=<file>` | Settings file. Otherwise `$MLBPSDK_CONFIG`, then `./mlbpsdk.properties`, then `~/.mlbpsdk/mlbpsdk.properties`. |
| `--plain`, `--help`, `--version` | No colours or animation; help; version. |

`MINDLABS_CLIENT_SECRET` and `MINDLABS_P12_PASSWORD` override the saved values.
Exit codes: `0` success, `1` failure, `2` wrong usage.

### `mindlabs-connection.properties`

| Key | Meaning |
|---|---|
| `base-url` | API address, `https://...` |
| `environment` | `production` (default) or `sandbox` |
| `server-signing-kid` | Id of the MindLabs handshake signing key |
| `server-signing-key` | That public key, base64 (SubjectPublicKeyInfo) |
| `trusted-ca` | Optional. Base64 DER of the CA for the API's TLS certificate. Leave it out for a public CA. |

The server attaches this file to the certificate e-mail when `mlbp.ca.public-base-url` is set
(and the handshake keys are loaded). A build can also bake defaults into the jar as
`/mlbpsdk-defaults.properties` (same keys). The folder's file wins.

### Trying it locally (MindLabs developers)

`business-partners` has a dev server backed by H2. It uses its own throwaway CAs and keys and
does what nginx does (mTLS on 8443; an onboarding endpoint on http://127.0.0.1:8081, local only):

```bash
./gradlew :business-partners:mlbpDevServer          # from the monorepo root; files go to business-partners/build/mlbp-dev
mlbpsdk --csr                                       # in a scratch folder
curl -s --data-binary @mindlabs-cert/client.csr \
  'http://127.0.0.1:8081/dev/onboard?agent=1010001064&username=partner.ops'
cp ../business-partners/build/mlbp-dev/inbox/agent-1010001064/* mindlabs-cert/   # the "e-mail"
mlbpsdk --userName=partner.ops                      # enter the secret code and password onboard printed
```

Each agent may hold at most two active certificates and credentials, so use a new agent number
once those are used up.

## MindLabs SDK (recommended)

`MindLabs.connect(...)` does everything: mTLS, the signed X25519 handshake, the client-secret
proof, checking the server's signature against the key you pinned, and the encrypted login.
It returns a `MindLabsTransactionUnit`. When the session expires (15 min idle, 8 h at most) the
unit runs the handshake and login again and resends the request with the same idempotency key.

### 1. Get your certificate (CRF = certificate request file)

```java
MindLabs.CrfRequest crf = MindLabs.createCrfRequest(Path.of("/etc/partner"), "Acme Telecom", "ops@acme.example");
// /etc/partner/client.key  private key (0600, never overwritten) - it stays with you
// /etc/partner/client.csr  send this to MindLabs; the signed certificate comes back by e-mail
```

MindLabs then gives you these: your partner id (`agent-<n>`), a client secret, the server
signing key (kid + PEM), an API username and password, and the CA certificate.

### 2. Connect and transact

```java
MindLabsConfig cfg = MindLabsConfig.builder()
        .baseUrl("https://mlbp.example.com")
        .environment("sandbox")
        .partnerId("agent-1010001064")
        .clientCertificatePem(Path.of("/etc/partner/client.crt"), Path.of("/etc/partner/client.key"))
        // or .clientCertificateP12(Path.of("client.p12"), p12Password)
        .trustedCaPem(Path.of("/etc/partner/mindlabs-ca.pem"))
        .clientSecret(System.getenv("MINDLABS_CLIENT_SECRET"))
        .serverSigningKey("bp-hs-2026-01", Files.readString(Path.of("/etc/partner/bp-server-signing.pem")))
        .build();

try (MindLabsTransactionUnit unit = MindLabs.connect(cfg, "acme-api", passwordChars)) {
    String key = MindLabsTransactionUnit.newIdempotencyKey();   // store with the order first
    var r = unit.recharge(key, "0790000000", new BigDecimal("100"), null);
    var balance = unit.balance();
    var later = unit.transactionStatus(key);
}   // close() logs out
```

A wrong username or password throws `MindLabsLoginException` (`code()` is `INVALID_LOGIN`).
A server whose signature or finish does not verify throws `MlbpException.Security`, and
nothing is sent to it.

### Spring Boot (handshake mode)

Setting `mlbp.client.handshake.username` switches the auto-configuration to the SDK. Inject
`MindLabsTransactionUnit`. It connects on first use and logs out on shutdown.

```properties
mlbp.client.base-url=https://mlbp.example.com
mlbp.client.environment=sandbox
mlbp.client.handshake.partner-id=agent-1010001064
mlbp.client.handshake.certificate-pem=/etc/partner/client.crt
mlbp.client.handshake.private-key-pem=/etc/partner/client.key
mlbp.client.handshake.trusted-ca-pem=/etc/partner/mindlabs-ca.pem
mlbp.client.handshake.client-secret=${MINDLABS_CLIENT_SECRET}
mlbp.client.handshake.server-signing-kid=bp-hs-2026-01
mlbp.client.handshake.server-signing-key-file=/etc/partner/bp-server-signing.pem
mlbp.client.handshake.username=acme-api
mlbp.client.handshake.password=${MINDLABS_API_PASSWORD}
```

## Low-level client (static session)

The rest of this page describes `MlbpClient` with a session that you supply yourself. The SDK
is built on it.

### Spring Boot

```properties
mlbp.client.base-url=https://mlbp.example.com          # origin only, no path
mlbp.client.environment=sandbox                         # sandbox | uat | production
mlbp.client.key-store=/etc/partner/client.p12           # your client certificate + key (PKCS12)
mlbp.client.key-store-password=${MLBP_KEYSTORE_PASSWORD}
mlbp.client.trust-store=/etc/partner/server-ca.p12      # optional; default = JVM trust store
mlbp.client.trust-store-password=${MLBP_TRUSTSTORE_PASSWORD}

# Session issued to you by MindLabs (until the handshake endpoint is live)
mlbp.client.session.partner-id=partner-1
mlbp.client.session.session-id=${MLBP_SESSION_ID}
mlbp.client.session.key-id=${MLBP_KEY_ID}
mlbp.client.session.access-token=${MLBP_ACCESS_TOKEN}
mlbp.client.session.c2s-key=${MLBP_C2S_KEY}
mlbp.client.session.s2c-key=${MLBP_S2C_KEY}

# optional
mlbp.client.max-retries=2
mlbp.client.request-timeout=30s
```

Keep passwords, the token and the keys in environment variables or a secret manager.

```java
@Service
class TopupService {
    private final MlbpClient mlbp;
    TopupService(MlbpClient mlbp) { this.mlbp = mlbp; }

    void send(Order order) {
        // 1. Create the key ONCE and store it with the order before the first call.
        String key = order.mlbpKey();                       // e.g. MlbpClient.newIdempotencyKey()
        try {
            var r = mlbp.topup(key, order.msisdn(), order.amountAfn(), null);
            switch (r.data().state()) {
                case "SUCCEEDED"    -> order.markDone(r.data().transactionId());
                case "FAILED_FINAL" -> order.markFailed(r.data().errorCode());
                default             -> order.markPending();  // 202: poll transactionStatus(key) later
            }
        } catch (MlbpException.OutcomeUnknown | MlbpException.Security e) {
            order.markPending();                            // NOT failed: reconcile with transactionStatus(key)
        }
    }
}
```

### Without Spring

```java
SSLContext tls = MlbpClientConfig.mtlsContext(Path.of("client.p12"), pw, Path.of("server-ca.p12"), tpw);
MlbpClient client = new MlbpClient(MlbpClientConfig.of("https://mlbp.example.com", "sandbox", tls),
        new MlbpSessionProvider.Static(MlbpSession.of(partnerId, sessionId, keyId, token, c2s, s2c)));
```

## Rules that keep money safe

| Situation | Meaning | What to do |
|---|---|---|
| 200 `SUCCEEDED` / `FAILED_FINAL` | final | record it |
| 202 `PROCESSING` / `UNKNOWN` / `RECONCILIATION_REQUIRED` | not final | poll `transactionStatus(key)` |
| `OutcomeUnknown` (timeouts, 5xx after retries) | may or may not have executed | poll status or resend **with the same key** |
| `Security` (response failed verification) | treat as unknown | poll status, alert |
| `Protocol` (plaintext `{"error":...}`) | request was rejected before processing | fix the cause; safe to resend |
| 409 `IDEMPOTENCY_KEY_CONFLICT` | key reused for a different top-up | bug on your side: one key per top-up |

Never retry a top-up with a **new** key unless status says the first one is `FAILED_FINAL`.

Amounts are whole AFN. The client already retries transport failures and 5xx with the same key
and a fresh message id; you do not need your own retry loop around a single call.

## What the client does per request

Fresh `message_id` (UUID) and 96-bit nonce → AAD = version, environment, direction, partner,
session, key id, method, path, message id, timestamp → AES-256-GCM with the C2S key →
POST over TLS 1.3 with your client certificate and `Authorization: Bearer <token>`.
The response must echo the session, key and your `message_id`, be within ±120 s, and
authenticate under the S2C key with an AAD that includes the actual HTTP status.
Otherwise you get `MlbpException.Security` and nothing from the body.

Interop is pinned by `../test-vectors/mlbp-4.1-vectors.json`, which the server, this client and
the Python client all test against.
