# mlbp-client

**End-to-end flow (CSR to balance check):** see the [sequence diagram on the wiki](https://github.com/ml-shahy/mlbp-client/wiki/End-to-end-flow) ([source](docs/flow.mmd)).

Client SDKs for the **Shahy Topup** Business Partner API (MLBP-4.1).

**Who this is for:** business partners and developers who want to top up mobile numbers,
check their wallet balance and track transactions on Shahy Topup from their own systems.

## Start right away (no coding)

1. Download **`mlbpsdk.jar`** from the [Releases](../../releases) page.
2. Create your key and certificate request:

   ```bash
   java -jar mlbpsdk.jar --csr
   ```

   Send the `.csr` file to **tech.support@mindlabssolutions.com**.
3. Save the files you get back in the `mindlabs-cert` folder.
4. Connect and see your balance:

   ```bash
   java -jar mlbpsdk.jar --userName=<your-user-name>
   ```

Requires Java 17 or newer. More detail: [mlbp-client-java/README.md](mlbp-client-java/README.md)
and the [Integration Guide](mlbp-client-java/docs/INTEGRATION_GUIDE.md).

## Use it from your application

- **Java:** add `mlbpsdk.jar` (or `mls.mlbp:mlbp-client`) to your project —
  see [mlbp-client-java/README.md](mlbp-client-java/README.md).
- **Python:** see [mlbp-client-python/README.md](mlbp-client-python/README.md).

Both SDKs throttle themselves during an outage. Each endpoint has a circuit breaker: after 5
failures in a row it fails fast for 30 s with `CircuitOpen`, and nothing is sent. Retries stop
once failures use up the retry budget. A `Retry-After` header on 429 (or 503) is honored. If a
top-up is cut off this way, the SDK raises `OutcomeUnknown`. Then ask `transaction_status` with
the same idempotency key. Tune these with `MlbpResilience` (Java) or `Resilience` (Python).

**Client key in an HSM:**
- **Java:** `MindLabsConfig.builder().pkcs11(config, pin, alias)` or `clientKeyStore(keyStore, pin, alias)`.
- **Python:** `MindLabsConfig(signer=Pkcs11Signer.open(...), ssl_context=...)`.

The key never leaves the token.

## Implementing in another language

Read [implementation.md](implementation.md): the language-agnostic MLBP-4.1 SDK implementation
guide (wire format, handshake, envelopes, error handling, conformance vectors).

## Contents

| Path | What it is |
|---|---|
| [mlbp-client-java/](mlbp-client-java/) | Java 17+ client library + `mlbpsdk` command-line tool |
| [mlbp-client-python/](mlbp-client-python/) | Python 3.9+ client SDK |
| [test-vectors/](test-vectors/) | Shared MLBP-4.1 conformance test vectors |
| [implementation.md](implementation.md) | How to implement the SDK in any language |

## Support

tech.support@mindlabssolutions.com
