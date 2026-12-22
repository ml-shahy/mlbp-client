# MLBP v3 Java client: step-by-step integration guide

This guide takes a partner from nothing to a working top-up with the Java client
(`mls.mlbp:mlbp-client`). It covers creating the key and CSR, getting the certificate,
checking it, configuring the client (plain Java or Spring Boot), and fixing common errors.

The README is the short version. This guide is the long one.

---

## 0. What you end up with

Access to the API needs **three factors**, and all three are checked on every session:

| # | Factor | Who creates it | Where it lives |
|---|--------|----------------|----------------|
| 1 | Client certificate + private key (mTLS) | You create the key; MindLabs signs the certificate | Your server only |
| 2 | Client secret (32 bytes, base64url) | MindLabs BP admin, shown once | Secret store / env var |
| 3 | API username + password (login inside the session) | MindLabs BP admin, shown once | Secret store / env var |

You also **pin** the MindLabs server signing public key (a `kid` plus a PEM file). The client
refuses to send anything to a server that cannot sign with that key.

A session ends at logout, after 15 minutes idle, or after 8 hours. The SDK runs the handshake and
login again on its own when that happens.

### Checklist of files and values

By the end of step 4 you should have:

```
/etc/partner/                        (directory mode 0700, owned by the app user)
├── client.key                       your private key        – created by YOU in step 2, never sent anywhere
├── client.csr                       certificate request     – sent to MindLabs in step 3
├── client.crt                       your certificate        – e-mailed back by MindLabs (step 4)
├── mlbp-issuing-ca.pem              CA that signed client.crt – e-mailed with it
└── bp-server-signing.pem            MindLabs server signing PUBLIC key – from MindLabs

Environment / secret store:
  MINDLABS_PARTNER_ID     agent-1010001064          (example)
  MINDLABS_CLIENT_SECRET  <43-char base64url>
  MINDLABS_SERVER_KID     bp-hs-2026-01             (example)
  MINDLABS_API_USER       acme-api
  MINDLABS_API_PASSWORD   <password>
```

---

## 1. Prerequisites

- **Java 17 or newer.** TLS 1.3 is required, and the client offers nothing older.
- **Outbound HTTPS (443)** to the MindLabs endpoint you were given. Corporate TLS-inspecting
  proxies **break mTLS**, so the API host must bypass them.
- **An accurate clock (NTP).** Responses more than ±120 s off are rejected as a security error.
- `openssl` (1.1.1 or 3.x) is useful for the checks below but not required.

### Add the dependency

The library is shipped to partners as a JAR or a Maven artifact. Use the one MindLabs gives you,
or build it from the client source:

```bash
cd mlbp-client-java
gradle publishToMavenLocal          # installs mls.mlbp:mlbp-client:0.1.0 into ~/.m2
```

Gradle:

```groovy
repositories { mavenLocal(); mavenCentral() }
dependencies {
    implementation 'mls.mlbp:mlbp-client:0.1.0'
}
```

Maven:

```xml
<dependency>
  <groupId>mls.mlbp</groupId>
  <artifactId>mlbp-client</artifactId>
  <version>0.1.0</version>
</dependency>
```

The core library needs only Jackson. Spring Boot 3 auto-configuration is used only if Spring Boot
is on the classpath.

---

## 2. Create your private key and certificate request (CSR)

Run this **on the server, or in the secret store environment, where the key will live**. The
private key must never be e-mailed, committed, or copied around.

Pick **one** of the two options.

### Option A (recommended): the SDK helper

Create a small one-off class:

```java
import mls.mlbp.client.MindLabs;
import java.nio.file.Path;

public class CreateCsr {
    public static void main(String[] args) {
        MindLabs.CrfRequest crf = MindLabs.createCrfRequest(
                Path.of("/etc/partner"),      // directory (created if missing)
                "Acme Telecom",               // company name, max 64 chars
                "ops@acme.example");          // where the certificate will be e-mailed
        System.out.println("private key (keep it here): " + crf.keyFile());
        System.out.println("send this to MindLabs     : " + crf.csrFile());
        System.out.println(crf.csrPem());
    }
}
```

What it does:

- It generates an **EC P-256** key pair.
- It writes `/etc/partner/client.key` as **unencrypted PKCS#8** (`BEGIN PRIVATE KEY`) with mode
  **0600** on POSIX systems.
- It writes `/etc/partner/client.csr` (PKCS#10, signed with SHA256withECDSA). The subject is
  CN and O set to your company name, and your e-mail goes in subjectAltName.
- It **refuses to overwrite** an existing `client.key` or `client.csr`. To create a second
  key (e.g. for renewal), use the long form and give it another file name:

  ```java
  MindLabs.createCrfRequest(Path.of("/etc/partner"), "Acme Telecom", "ops@acme.example",
          null /* CN = company */, "AF" /* optional ISO country */, "client-2027");
  // -> client-2027.key, client-2027.csr
  ```

### Option B: openssl

```bash
umask 077
mkdir -p /etc/partner && cd /etc/partner

# EC P-256 key, PKCS#8 ("BEGIN PRIVATE KEY") – the format the Java client reads
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out client.key

# CSR (subject is informational – MindLabs sets the final subject)
openssl req -new -key client.key -out client.csr -sha256 \
  -subj "/O=Acme Telecom/CN=Acme Telecom" \
  -addext "subjectAltName=email:ops@acme.example"
```

> ⚠️ Do **not** use `openssl ecparam -genkey` or `openssl genrsa`. They write
> `BEGIN EC PRIVATE KEY` or `BEGIN RSA PRIVATE KEY`, and `clientCertificatePem(...)` rejects both.
> If you already have such a key, convert it:
> `openssl pkcs8 -topk8 -nocrypt -in old.key -out client.key`

Accepted key types (the server enforces these): **EC P-256 or P-384**, or **RSA 3072–8192 bits**.
P-256 is recommended.

### Check the CSR before sending it

```bash
openssl req -in /etc/partner/client.csr -noout -verify -text | head -20
# "verify OK" (openssl 1.1: "verify OK"; 3.x: "Certificate request self-signature verify OK")
```

---

## 3. Send the CSR to MindLabs

Send **only `client.csr`** to your MindLabs BP admin (a plain e-mail attachment is fine, because
a CSR holds no secrets). Include:

- your company name
- a contact name and phone number
- the e-mail address the certificate should go to
- the environment: `sandbox`, `uat` or `production`

What happens on the MindLabs side (for your information):

- The admin issues the certificate with
  `POST /bp/admin/v1/partners/{agentId}/certificates/csr`.
- **Only the public key comes from your CSR.** MindLabs sets the subject, extensions and validity,
  so a different subject on the certificate is normal.
- Validity is **365 days by default** (397 days at most).
- A partner can have at most **2 active certificates** at once (this allows overlap during renewal).
- In the same step the admin creates your **client secret** and **API login**, and gives you the
  **server signing key**.

> There is also a "generated" mode, where MindLabs creates the key for you and e-mails a `.p12`
> (the password is sent separately). Use it only if you cannot run step 2. With a CSR, your key
> never leaves your systems.

---

## 4. Receive the certificate and credentials

### By e-mail: subject "Your MLBP API client certificate (<env>, agent <id>)"

| Attachment | What it is | Save as |
|------------|-----------|---------|
| `mlbp-client-<agent>-<id>.crt.pem` | your client certificate | `/etc/partner/client.crt` |
| `mlbp-issuing-ca.pem` | the CA that issued it (used for your own checks) | `/etc/partner/mlbp-issuing-ca.pem` |

The e-mail body lists the **serial**, the **SHA-256 fingerprint** and the **expiry date**.
Confirm the fingerprint with MindLabs over a second channel (e.g. phone) before going live.

### Over a separate, secure channel (never in the same e-mail)

| Value | Format | Used as |
|-------|--------|---------|
| Partner id | `agent-<digits>` | `.partnerId(...)` |
| Client secret | base64url, decodes to exactly 32 bytes; **shown once** | `.clientSecret(...)` |
| Server signing key id | e.g. `bp-hs-2026-01` | first argument of `.serverSigningKey(...)` |
| Server signing public key | PEM, `BEGIN PUBLIC KEY`, EC P-256 | save as `/etc/partner/bp-server-signing.pem` |
| API username + password | text; **shown once** | `MindLabs.connect(cfg, user, password)` |
| Base URL + environment | e.g. `https://mlbp.example.com`, `sandbox` | `.baseUrl(...)`, `.environment(...)` |

If a "shown once" value is lost, ask the admin to revoke it and issue a new one.

---

## 5. Check the certificate and key before using them

```bash
cd /etc/partner

# 5.1 Fingerprint – must match the e-mail and what MindLabs told you by phone
openssl x509 -in client.crt -noout -fingerprint -sha256

# 5.2 Validity dates and subject
openssl x509 -in client.crt -noout -subject -issuer -dates

# 5.3 The certificate belongs to YOUR key (both lines must be identical)
openssl x509 -in client.crt -noout -pubkey | openssl sha256
openssl pkey -in client.key -pubout       | openssl sha256

# 5.4 The certificate chains to the MindLabs issuing CA
openssl verify -CAfile mlbp-issuing-ca.pem client.crt      # -> client.crt: OK

# 5.5 Permissions
chmod 600 client.key && chmod 644 client.crt mlbp-issuing-ca.pem bp-server-signing.pem
chown -R <app-user>: /etc/partner && chmod 700 /etc/partner
```

The Java client runs check 5.3 again when you call `build()`. It signs a probe with the key and
verifies it with the certificate, and fails with
`client certificate and private key do not match` if they differ.

### Optional: bundle into PKCS#12

You need a `.p12` if:

- you want the private key **encrypted at rest** (the PEM loader accepts only an unencrypted key), or
- you use the low-level static-session Spring mode (section 9.2), which reads only PKCS#12.

```bash
openssl pkcs12 -export -inkey client.key -in client.crt -name client -out client.p12
# enter an export password; keep it in your secret store (e.g. MINDLABS_P12_PASSWORD)
chmod 600 client.p12
# once client.p12 works, you can remove client.key from disk (keep a secured backup)
```

The `.p12` must hold **exactly one private key**, otherwise you get
`client key store must hold exactly one private key`.

---

## 6. Server trust: which CA to trust (read this, it is a common mistake)

Two different CAs are involved:

| CA | Signs | Who checks it |
|----|-------|---------------|
| `mlbp-issuing-ca.pem` | **your** client certificate | the MindLabs server |
| the server's TLS CA (a public CA such as Let's Encrypt) | **the MindLabs server's** certificate | your client |

- **Default:** leave out `trustedCaPem(...)` / `trustStoreP12(...)`. The JVM trust store already
  trusts public CAs.
- Use `.trustedCaPem(path)` **only** if MindLabs tells you the endpoint uses a private server CA,
  and then give the file **they** name for that.
- **Do not** pass `mlbp-issuing-ca.pem` as the trusted CA. The TLS handshake will fail with
  `PKIX path building failed`.

---

## 7. Configure and connect (plain Java)

```java
import mls.mlbp.client.*;

import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

public class MindLabsDemo {
    public static void main(String[] args) throws Exception {
        MindLabsConfig cfg = MindLabsConfig.builder()
                .baseUrl("https://mlbp.example.com")            // origin only, no path
                .environment("sandbox")                         // sandbox | uat | production – must match the server
                .partnerId(System.getenv("MINDLABS_PARTNER_ID")) // agent-<digits>

                // Factor 1: certificate + key. Pick ONE:
                .clientCertificatePem(Path.of("/etc/partner/client.crt"),
                                      Path.of("/etc/partner/client.key"))
                // .clientCertificateP12(Path.of("/etc/partner/client.p12"),
                //                       System.getenv("MINDLABS_P12_PASSWORD").toCharArray())

                // Server trust: usually leave out (JVM default). See section 6.
                // .trustedCaPem(Path.of("/etc/partner/server-ca.pem"))

                // Factor 2: client secret
                .clientSecret(System.getenv("MINDLABS_CLIENT_SECRET"))

                // Pinned server signing key(s). Add the next kid here before MindLabs rotates.
                .serverSigningKey(System.getenv("MINDLABS_SERVER_KID"),
                        Files.readString(Path.of("/etc/partner/bp-server-signing.pem")))

                // Optional tuning
                // .connectTimeout(Duration.ofSeconds(5)).requestTimeout(Duration.ofSeconds(30)).maxRetries(2)
                .build();   // checks everything locally; fails fast on bad files or values

        // Factor 3: API login
        char[] password = System.getenv("MINDLABS_API_PASSWORD").toCharArray();
        try (MindLabsTransactionUnit unit =
                     MindLabs.connect(cfg, System.getenv("MINDLABS_API_USER"), password)) {
            Arrays.fill(password, '\0');        // the SDK keeps its own copy

            System.out.println("session until " + unit.sessionExpiresAt());
            System.out.println("balance: " + unit.balance());

            // Store the key with your order BEFORE calling, so a retry reuses it.
            String key = MindLabsTransactionUnit.newIdempotencyKey();
            var r = unit.recharge(key, "0790000000", new BigDecimal("100"), null);
            System.out.println("recharge: " + r);

            System.out.println("status: " + unit.transactionStatus(key));
        }   // close() = logout
    }
}
```

What `MindLabs.connect(...)` does, in order:

1. It opens TLS 1.3 to `baseUrl` and presents your certificate (**mTLS**).
2. It sends a **ClientHello** signed with your private key. The ClientHello carries an ephemeral
   X25519 key, a nonce and the SHA-256 thumbprint of your certificate
   (`POST /bp/api/v3/session/handshake`).
3. It checks the server's signature against the **pinned** key. If that fails, it throws
   `MlbpException.Security` and sends nothing more.
4. It sends the **client-secret proof** and finishes (`/handshake/finish`). The session keys are
   now derived, and the session and token are bound to your certificate.
5. It sends the **encrypted login** with your username and password (`/login`). If they are wrong,
   it throws `MindLabsLoginException`.

Every call after that is AES-256-GCM encrypted. When a session expires, the SDK runs steps 2–5
again and resends the request with the same idempotency key.

---

## 8. Configure with Spring Boot

Setting `mlbp.client.handshake.username` switches the auto-configuration to handshake mode, which
gives you a `MindLabsTransactionUnit` bean. The bean connects on first use (a MindLabs outage does
not stop your app starting) and logs out on shutdown.

```properties
mlbp.client.base-url=https://mlbp.example.com
mlbp.client.environment=sandbox
mlbp.client.handshake.partner-id=${MINDLABS_PARTNER_ID}

# Certificate: PEM pair ...
mlbp.client.handshake.certificate-pem=/etc/partner/client.crt
mlbp.client.handshake.private-key-pem=/etc/partner/client.key
# ... or PKCS#12 instead (used only if certificate-pem is NOT set)
# mlbp.client.key-store=/etc/partner/client.p12
# mlbp.client.key-store-password=${MINDLABS_P12_PASSWORD}

# Server trust – usually leave out (section 6)
# mlbp.client.handshake.trusted-ca-pem=/etc/partner/server-ca.pem

mlbp.client.handshake.client-secret=${MINDLABS_CLIENT_SECRET}
mlbp.client.handshake.server-signing-kid=${MINDLABS_SERVER_KID}
mlbp.client.handshake.server-signing-key-file=/etc/partner/bp-server-signing.pem
mlbp.client.handshake.username=${MINDLABS_API_USER}
mlbp.client.handshake.password=${MINDLABS_API_PASSWORD}

# optional
mlbp.client.connect-timeout=5s
mlbp.client.request-timeout=30s
mlbp.client.max-retries=2
```

```java
@Service
class TopupService {
    private final MindLabsTransactionUnit mindlabs;
    TopupService(MindLabsTransactionUnit mindlabs) { this.mindlabs = mindlabs; }

    void send(Order order) {
        String key = order.mlbpKey();     // created once with MindLabsTransactionUnit.newIdempotencyKey() and saved
        try {
            var r = mindlabs.recharge(key, order.msisdn(), order.amountAfn(), null);
            // SUCCEEDED / FAILED_FINAL are final; anything else -> poll transactionStatus(key)
        } catch (MlbpException.OutcomeUnknown | MlbpException.Security e) {
            order.markPending();          // NOT failed – reconcile with transactionStatus(key)
        }
    }
}
```

Keep secrets in environment variables or a secret manager, never in a committed
`application.properties`. Every bean backs off if you define your own.

### 8.1 Low-level static-session mode

Only for setups where MindLabs issued you a fixed session. This mode needs
`mlbp.client.key-store` (**PKCS#12 only**). See the README section "Low-level client".

---

## 9. Smoke test

1. **TLS and certificate only** (no Java). This shows whether mTLS is accepted:

   ```bash
   curl -sv --tlsv1.3 --cert /etc/partner/client.crt --key /etc/partner/client.key \
        https://mlbp.example.com/bp/api/v3/business-partners/health
   ```

   Getting an HTTP response at all (any status) means the server accepted your certificate.
   `alert bad certificate`, `certificate required` or a 400 "No required SSL certificate" page
   means it did not (see section 10).

2. **Full stack.** Run `MindLabsDemo` (section 7) against `sandbox`. Calling `unit.balance()`
   proves all three factors and the pinned key.

3. **Without writing code.** `mlbpsdk --userName=<api user>` (it sets the computer up on first
   run from the files in `mindlabs-cert`) does the same full-stack check. When something fails it names the failed step and explains what to fix
   (see the README, "`mlbpsdk` command-line tool").

---

## 10. Troubleshooting

### Errors from `build()` (local; nothing was sent)

| Message | Cause | Fix |
|---------|-------|-----|
| `private key must be unencrypted PKCS#8 (BEGIN PRIVATE KEY); or use clientCertificateP12` | key is `EC/RSA PRIVATE KEY` or encrypted | `openssl pkcs8 -topk8 -nocrypt -in in.key -out client.key`, or build a `.p12` (5) |
| `client certificate and private key do not match` | wrong key for this certificate (e.g. a key from an older CSR) | use the key that made the CSR; check with 5.3 |
| `client key store must hold exactly one private key` / `holds no private key` | `.p12` has several keys, or holds the certificate only | rebuild it with `openssl pkcs12 -export -inkey ... -in ...` |
| `cannot read client PKCS12 ...` | wrong path or wrong password | check the path and password |
| `no certificate in ...` | wrong file given as the certificate | give the `.crt.pem` from the e-mail |
| `partnerId must look like agent-<id>` | wrong id format | use `agent-<digits>` exactly as given |
| `clientSecret is not base64url` / `must be 32 bytes` | secret truncated, padded wrongly or copied badly | copy it again; ask for a new one if it is lost |
| `pin at least one serverSigningKey` / `server signing key must be P-256` / `not an EC public key PEM` | server key missing or wrong file | use the `BEGIN PUBLIC KEY` PEM from MindLabs |
| `client certificate is required (clientCertificateP12 or -Pem)` | no certificate configured | set one of the two |

### Errors during `connect` / calls

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| `SSLHandshakeException: PKIX path building failed` | your client does not trust the **server** certificate: wrong `trustedCaPem` (often `mlbp-issuing-ca.pem` given by mistake), or a TLS-inspecting proxy | remove `trustedCaPem` (section 6); bypass the proxy |
| `SSLHandshakeException ... bad_certificate` / `certificate_required` | server rejected **your** certificate: expired, revoked, issued for another environment, or not sent | check dates (5.2); confirm the environment; ask the admin for its status |
| `protocol_version` / `handshake_failure` | TLS 1.3 not available (old JVM, middlebox) | Java 17+; direct connection |
| `MlbpException.Security` at connect | server signature does not match the pinned key: wrong kid or PEM, wrong environment, or MITM | check the kid and PEM with MindLabs; **do not** turn off pinning |
| `MindLabsLoginException` (`code()` = `INVALID_LOGIN`) | wrong API username or password | check them; ask for a reset if needed |
| `MlbpException.Security` on responses, intermittently | clock skew over ±120 s | fix NTP |
| Handshake rejected after the TLS step | client secret revoked or wrong; environment string does not match the server | check `environment` and the secret |

---

## 11. Renewal and rotation

**Your certificate** (365 days by default):

1. About 30 days before expiry, create a **new** key and CSR under another name
   (`createCrfRequest(..., "client-2027")`, or openssl into new files).
2. Send it to MindLabs. You can hold 2 active certificates, so the old one keeps working.
3. Run the checks in section 5 on the new pair, switch your config to it, and restart or redeploy.
4. Ask MindLabs to **revoke** the old certificate.

Revoking a certificate ends its sessions immediately.

**MindLabs server signing key:** MindLabs announces the new `kid` ahead of time. Pin **both**
(call `.serverSigningKey(...)` once per key) until the switch is done, then remove the old one:

```java
.serverSigningKey("bp-hs-2026-01", Files.readString(Path.of("bp-server-signing-2026.pem")))
.serverSigningKey("bp-hs-2027-01", Files.readString(Path.of("bp-server-signing-2027.pem")))
```

(The Spring properties take only one kid. For a rotation window, define your own
`MindLabsConfig` bean.)

**Client secret / API password:** ask the admin for new ones, deploy them, then ask the admin to
revoke the old ones. Revoking a credential also ends its sessions.

---

## 12. Security checklist

- [ ] The private key was created on your server and has never left it; mode 0600, directory 0700.
- [ ] Only the `.csr` was sent to MindLabs.
- [ ] The certificate fingerprint was confirmed with MindLabs over a second channel.
- [ ] The client secret, API password and `.p12` password are in a secret store or env vars, not in git.
- [ ] Server signing key pinned; `MlbpException.Security` is never caught and ignored.
- [ ] Not trusting `mlbp-issuing-ca.pem` as a server CA; no "trust all" `SSLContext`.
- [ ] NTP running.
- [ ] Idempotency key saved with the order **before** the first call; never retried with a new key
      unless status says `FAILED_FINAL` (see README "Rules that keep money safe").
- [ ] A calendar reminder for certificate renewal.
