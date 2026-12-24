package mls.mlbp.client;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import mls.mlbp.client.MlbpModels.BalanceResult;
import mls.mlbp.client.MlbpModels.Response;
import mls.mlbp.client.MlbpModels.TransactionResult;

import javax.net.ssl.SSLParameters;
import java.io.IOException;
import java.math.BigDecimal;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;
import java.util.regex.Pattern;

/**
 * MLBP-4.1 client for the Business Partner v3 API. Thread-safe; create one and reuse it.
 *
 * <pre>{@code
 * String key = MlbpClient.newIdempotencyKey();       // persist this with your order FIRST
 * Response<TransactionResult> r = client.topup(key, "0790000000", new BigDecimal("100"), null);
 * if (!r.isFinal()) {                                // 202: PROCESSING / UNKNOWN
 *     r = client.transactionStatus(key);             // poll later with the SAME key
 * }
 * }</pre>
 *
 * <p>Per request the client: picks a fresh message_id and nonce, binds method, path,
 * session and timestamp into the AAD, encrypts with K_c2s, sends over mTLS (TLS 1.3)
 * with the bearer token, then verifies the response envelope (version, session, key,
 * response_to_message_id, timestamp, AAD including the actual HTTP status) and decrypts
 * with K_s2c. Nothing unverified is ever returned.
 */
public class MlbpClient {

    public static final String TOPUP_PATH = "/bp/api/v3/business-partners/topups";
    public static final String BALANCE_PATH = "/bp/api/v3/business-partners/balance";
    public static final String STATUS_PATH = "/bp/api/v3/transactions/status";

    private static final Pattern IDEMPOTENCY_KEY = Pattern.compile("[A-Za-z0-9._:-]{16,64}");
    private static final Pattern UUID_LOWER =
            Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");

    private final MlbpClientConfig config;
    private final MlbpSessionProvider sessions;
    private final HttpClient http;
    private final ObjectMapper json;
    private final Clock clock;
    private final MlbpResilience.State resilience;

    public MlbpClient(MlbpClientConfig config, MlbpSessionProvider sessions) {
        this(config, sessions, MlbpResilience.defaults());
    }

    /** @param resilience retry budget, circuit breaker and Retry-After limits */
    public MlbpClient(MlbpClientConfig config, MlbpSessionProvider sessions, MlbpResilience resilience) {
        this(config, sessions, null, Clock.systemUTC(), resilience);
    }

    MlbpClient(MlbpClientConfig config, MlbpSessionProvider sessions, HttpClient http, Clock clock) {
        this(config, sessions, http, clock, MlbpResilience.defaults());
    }

    /** @param http a preconfigured client (tests); null builds the default mTLS client */
    MlbpClient(MlbpClientConfig config, MlbpSessionProvider sessions, HttpClient http, Clock clock,
               MlbpResilience resilience) {
        this.config = Objects.requireNonNull(config);
        this.sessions = Objects.requireNonNull(sessions);
        this.clock = clock;
        this.resilience = new MlbpResilience.State(Objects.requireNonNull(resilience, "resilience"));
        this.json = new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
        if (http != null) {
            this.http = http;
        } else {
            SSLParameters tls = new SSLParameters();
            tls.setProtocols(new String[]{"TLSv1.3"});
            this.http = HttpClient.newBuilder()
                    .sslContext(config.sslContext())
                    .sslParameters(tls)
                    .version(HttpClient.Version.HTTP_1_1)
                    .connectTimeout(config.connectTimeout())
                    .followRedirects(HttpClient.Redirect.NEVER)
                    .build();
        }
    }

    /** A new random business idempotency key. Store it with your order before calling topup. */
    public static String newIdempotencyKey() {
        return UUID.randomUUID().toString();
    }

    // ------------------------------------------------------------------ operations

    /**
     * Send (or safely resend) a top-up. Calling again with the same key never charges twice:
     * the server returns the original outcome. A different request under a used key is
     * rejected with 409 IDEMPOTENCY_KEY_CONFLICT.
     *
     * @param amountAfn  whole AFN, e.g. 100
     * @param operatorId optional; null lets the server detect the operator
     * @throws MlbpException.OutcomeUnknown no verified answer: call {@link #transactionStatus}
     */
    public Response<TransactionResult> topup(String idempotencyKey, String receiverNumber,
                                             BigDecimal amountAfn, String operatorId) {
        requireKey(idempotencyKey);
        ObjectNode p = json.createObjectNode();
        p.put("transaction_idempotency_key", idempotencyKey);
        p.put("receiver_number", Objects.requireNonNull(receiverNumber, "receiverNumber"));
        p.put("amount", wholeAfn(amountAfn));
        p.put("currency", "AFN");
        if (operatorId != null) {
            p.put("operator_id", operatorId);
        }
        return call(TOPUP_PATH, p, TransactionResult.class, idempotencyKey);
    }

    /** Current state of a top-up, by the idempotency key you sent. */
    public Response<TransactionResult> transactionStatus(String idempotencyKey) {
        requireKey(idempotencyKey);
        ObjectNode p = json.createObjectNode();
        p.put("transaction_idempotency_key", idempotencyKey);
        p.put("operation", "TOPUP");
        return call(STATUS_PATH, p, TransactionResult.class, idempotencyKey);
    }

    public Response<BalanceResult> balance() {
        return call(BALANCE_PATH, json.createObjectNode(), BalanceResult.class, null);
    }

    // ------------------------------------------------------------------ session plumbing (SDK)

    /** Plaintext JSON POST, used by the handshake. 200 with a JSON object, else {@link MlbpException.Protocol}. */
    JsonNode postPlain(String path, ObjectNode body) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(URI.create(stripSlash(config.baseUrl().toString()) + path))
                .timeout(config.requestTimeout())
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(json.writeValueAsBytes(body)))
                .build();
        HttpResponse<byte[]> response = http.send(request, HttpResponse.BodyHandlers.ofByteArray());
        JsonNode node;
        try {
            node = json.readTree(response.body());
        } catch (IOException e) {
            node = null;
        }
        if (response.statusCode() != 200 || node == null || !node.isObject()) {
            String code = node != null && node.hasNonNull("error") ? node.get("error").asText()
                    : "HTTP_" + response.statusCode();
            throw new MlbpException.Protocol(response.statusCode(), code);
        }
        return node;
    }

    /** One encrypted exchange under an explicit session (login / logout); no retry, no renewal. */
    <T> Response<T> callIn(MlbpSession session, String path, ObjectNode payload, Class<T> type)
            throws IOException, InterruptedException {
        try {
            return exchange(session, path, json.writeValueAsBytes(payload), type);
        } catch (RetryableServerError e) {
            throw new MlbpException.Protocol(500, e.getMessage() == null ? "INTERNAL_ERROR" : e.getMessage());
        }
    }

    ObjectMapper json() {
        return json;
    }

    MlbpClientConfig config() {
        return config;
    }

    Clock clock() {
        return clock;
    }

    // ------------------------------------------------------------------ transport

    private <T> Response<T> call(String path, ObjectNode payload, Class<T> type, String idempotencyKey) {
        byte[] plaintext;
        try {
            plaintext = json.writeValueAsBytes(payload);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        Exception last = null;
        boolean renewed = false;
        boolean sent = false;
        boolean moneyMoving = TOPUP_PATH.equals(path);
        MlbpResilience.Breaker breaker = resilience.breaker(path);
        java.time.Duration serverWait = java.time.Duration.ZERO;
        for (int attempt = 0; attempt <= config.maxRetries(); attempt++) {
            if (attempt > 0) {
                if (!resilience.retryAllowed()) {
                    break; // retry budget spent: stop adding load
                }
                java.time.Duration backoff = jittered(config.retryBackoff().multipliedBy(1L << (attempt - 1)));
                sleep(serverWait.compareTo(backoff) > 0 ? serverWait : backoff);
                serverWait = java.time.Duration.ZERO;
            }
            long wait = breaker.acquire(clock.millis());
            if (wait > 0) {
                MlbpException.CircuitOpen open = new MlbpException.CircuitOpen(path, java.time.Duration.ofMillis(wait));
                if (!sent) {
                    throw open; // nothing went out for this call
                }
                last = open;
                break;
            }
            MlbpSession session = null;
            boolean judged = false;
            try {
                session = sessions.current();
                sent = true;
                Response<T> r = exchange(session, path, plaintext, type);
                judged = true;
                breaker.onSuccess();
                resilience.onVerifiedAnswer();
                return r;
            } catch (MlbpException.Protocol e) {
                judged = true;
                if (e.httpStatus() == 429 || e.httpStatus() == 503 && e.retryAfter() != null) {
                    breaker.release(); // overloaded, not broken
                    resilience.onRetryableFailure();
                    last = e;
                    serverWait = e.retryAfter() == null ? java.time.Duration.ZERO : e.retryAfter();
                    if (serverWait.compareTo(resilience.settings().maxRetryAfter()) > 0) {
                        // Asked to wait longer than we hold a caller.
                        if (moneyMoving) {
                            throw new MlbpException.OutcomeUnknown(idempotencyKey, e);
                        }
                        throw e;
                    }
                    continue;
                }
                if (e.httpStatus() >= 500) {
                    breaker.onFailure(clock.millis());
                    resilience.onRetryableFailure();
                    last = e;
                    continue;
                }
                breaker.onSuccess(); // reachable and answering
                if ("SESSION_RENEWAL_REQUIRED".equals(e.code()) && !renewed && sessions.canRenew()) {
                    sessions.invalidate(session);
                    renewed = true;
                    attempt--; // renewal is not a retry
                    continue;
                }
                if (moneyMoving) {
                    // A plaintext answer is not authenticated: anything between us and BP
                    // (nginx, a proxy) could have produced it after forwarding the top-up.
                    // It is never proof the instruction was not executed.
                    throw new MlbpException.OutcomeUnknown(idempotencyKey, e);
                }
                throw e; // not processed; retrying the same bytes will not help
            } catch (RetryableServerError e) {
                judged = true;
                breaker.onFailure(clock.millis());
                resilience.onRetryableFailure();
                last = e;
                serverWait = e.retryAfter;
            } catch (IOException e) {
                judged = true;
                breaker.onFailure(clock.millis());
                resilience.onRetryableFailure();
                last = e;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new MlbpException.OutcomeUnknown(idempotencyKey, e);
            } finally {
                if (!judged) {
                    breaker.release(); // e.g. Security: the probe slot must not leak
                }
            }
        }
        throw new MlbpException.OutcomeUnknown(idempotencyKey, last);
    }

    /** One attempt: fresh message id and nonce every time. */
    private <T> Response<T> exchange(MlbpSession s, String path, byte[] plaintext, Class<T> type)
            throws IOException, InterruptedException {
        MlbpCrypto.AadContext ctx = new MlbpCrypto.AadContext(config.environment(), s.partnerId(),
                s.sessionId(), s.keyId(), "POST", path);
        String messageId = UUID.randomUUID().toString();
        long ts = clock.millis();
        byte[] nonce = MlbpCrypto.newNonce();
        MlbpCrypto.Sealed sealed;
        try {
            sealed = MlbpCrypto.encrypt(s.c2sKey(), nonce, MlbpCrypto.requestAad(ctx, messageId, ts), plaintext);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-GCM unavailable", e);
        }
        ObjectNode env = json.createObjectNode();
        env.put("protocol_version", MlbpCrypto.VERSION);
        env.put("session_id", s.sessionId());
        env.put("key_id", s.keyId());
        env.put("message_id", messageId);
        env.put("timestamp", ts);
        env.put("nonce", MlbpCrypto.b64(nonce));
        env.put("ciphertext", MlbpCrypto.b64(sealed.ciphertext()));
        env.put("tag", MlbpCrypto.b64(sealed.tag()));

        HttpRequest request = HttpRequest.newBuilder(URI.create(stripSlash(config.baseUrl().toString()) + path))
                .timeout(config.requestTimeout())
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .header("Authorization", "Bearer " + s.accessToken())
                .POST(HttpRequest.BodyPublishers.ofByteArray(json.writeValueAsBytes(env)))
                .build();
        HttpResponse<byte[]> response = http.send(request, HttpResponse.BodyHandlers.ofByteArray());
        return open(ctx, s, messageId, response.statusCode(), response.body(), type,
                retryAfter(response.headers().firstValue("Retry-After").orElse(null)));
    }

    private <T> Response<T> open(MlbpCrypto.AadContext ctx, MlbpSession s, String requestMessageId,
                                 int status, byte[] body, Class<T> type, java.time.Duration retryAfter) {
        JsonNode node;
        try {
            node = json.readTree(body);
        } catch (IOException e) {
            node = null;
        }
        if (node == null || !node.isObject() || !node.has("ciphertext")) {
            // Plaintext: protocol rejection from BP, or an error page from a proxy.
            String code = node != null && node.hasNonNull("error") ? node.get("error").asText() : "HTTP_" + status;
            throw new MlbpException.Protocol(status, code, retryAfter);
        }
        try {
            if (!MlbpCrypto.VERSION.equals(text(node, "protocol_version"))
                    || !s.sessionId().equals(text(node, "session_id"))
                    || !s.keyId().equals(text(node, "key_id"))
                    || !requestMessageId.equals(text(node, "response_to_message_id"))) {
                throw new MlbpException.Security("response not bound to this request");
            }
            String messageId = text(node, "message_id");
            if (messageId == null || !UUID_LOWER.matcher(messageId).matches()) {
                throw new MlbpException.Security("malformed response message_id");
            }
            long ts = node.path("timestamp").asLong(Long.MIN_VALUE);
            if (Math.abs(clock.millis() - ts) > config.clockSkew().toMillis()) {
                throw new MlbpException.Security("response timestamp outside allowed skew");
            }
            byte[] nonce = MlbpCrypto.unb64(text(node, "nonce"));
            byte[] tag = MlbpCrypto.unb64(text(node, "tag"));
            byte[] ct = MlbpCrypto.unb64(text(node, "ciphertext"));
            if (nonce.length != MlbpCrypto.NONCE_BYTES || tag.length != MlbpCrypto.TAG_BYTES) {
                throw new MlbpException.Security("bad nonce/tag length");
            }
            byte[] aad = MlbpCrypto.responseAad(ctx, messageId, ts, status, requestMessageId);
            byte[] plain = MlbpCrypto.decrypt(s.s2cKey(), nonce, aad, ct, tag);
            JsonNode b = json.readTree(new String(plain, StandardCharsets.UTF_8));
            JsonNode data = b.get("data");
            T typed = data == null || data.isNull() ? null : json.treeToValue(data, type);
            Response<T> result = new Response<>(status, b.path("success").asBoolean(),
                    text(b, "code"), text(b, "message"), typed);
            if (status >= 500) {
                throw new RetryableServerError(result.code(), retryAfter);
            }
            return result;
        } catch (GeneralSecurityException e) {
            throw new MlbpException.Security("response authentication failed", e);
        } catch (IOException | IllegalArgumentException e) {
            throw new MlbpException.Security("malformed response", e);
        }
    }

    // ------------------------------------------------------------------ helpers

    /** Full jitter on [base/2, base]: spreads retries from many partners after a shared outage. */
    static java.time.Duration jittered(java.time.Duration base) {
        long ms = base.toMillis();
        if (ms <= 1) {
            return base;
        }
        return java.time.Duration.ofMillis(ms / 2 + ThreadLocalRandom.current().nextLong(ms - ms / 2 + 1));
    }

    /** Verified encrypted 5xx: safe to retry because the server deduplicates by idempotency key. */
    private static final class RetryableServerError extends RuntimeException {
        final java.time.Duration retryAfter;

        RetryableServerError(String code, java.time.Duration retryAfter) {
            super(code, null, false, false);
            this.retryAfter = retryAfter == null ? java.time.Duration.ZERO : retryAfter;
        }
    }

    /** Retry-After in delta-seconds; an HTTP-date or junk is ignored. */
    static java.time.Duration retryAfter(String header) {
        if (header == null || !header.trim().matches("[0-9]{1,6}")) {
            return null;
        }
        return java.time.Duration.ofSeconds(Long.parseLong(header.trim()));
    }

    /** Visible for tests. */
    MlbpResilience.State resilience() {
        return resilience;
    }

    static String wholeAfn(BigDecimal amount) {
        Objects.requireNonNull(amount, "amount");
        try {
            String s = amount.toBigIntegerExact().toString();
            if (amount.signum() <= 0 || s.length() > 9) {
                throw new IllegalArgumentException("amount must be 1..999999999 AFN");
            }
            return s;
        } catch (ArithmeticException e) {
            throw new IllegalArgumentException("amount must be a whole number of AFN");
        }
    }

    private static void requireKey(String key) {
        if (key == null || !IDEMPOTENCY_KEY.matcher(key).matches()) {
            throw new IllegalArgumentException("idempotency key must be 16-64 chars of [A-Za-z0-9._:-]");
        }
    }

    private static String text(JsonNode n, String field) {
        JsonNode v = n.get(field);
        return v == null || v.isNull() ? null : v.asText();
    }

    private static String stripSlash(String s) {
        return s.endsWith("/") ? s.substring(0, s.length() - 1) : s;
    }

    private static void sleep(java.time.Duration d) {
        try {
            Thread.sleep(d.toMillis());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new MlbpException.OutcomeUnknown(null, e);
        }
    }
}
