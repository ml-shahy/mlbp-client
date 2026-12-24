package mls.mlbp.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import mls.mlbp.client.MlbpModels.Response;
import mls.mlbp.client.MlbpModels.TransactionResult;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigDecimal;
import java.net.Authenticator;
import java.net.CookieHandler;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.Flow;
import java.util.function.Function;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Drives the client against an in-memory MLBP server built from the same primitives. */
class MlbpClientTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final MlbpSession SESSION = MlbpSession.of("partner-1", "sess-0001-abcdef", "key-0001",
            "token-token-token-token-token-token",
            MlbpCrypto.b64(new byte[32]), MlbpCrypto.b64(filled(32, 7)));

    private FakeServer server;
    private MlbpClient client;

    @BeforeEach
    void setUp() throws Exception {
        server = new FakeServer();
        MlbpClientConfig config = new MlbpClientConfig(URI.create("https://bp.example.test"), "sandbox",
                SSLContext.getDefault(), null, null, 2, Duration.ofMillis(1), null);
        client = new MlbpClient(config, new MlbpSessionProvider.Static(SESSION), server, Clock.systemUTC());
    }

    @Test
    void topupRoundTripBindsPathAndDecryptsResult() {
        server.handler = req -> server.reply(req, 200, ok("SUCCEEDED"));
        Response<TransactionResult> r = client.topup("order-000000000001", "0790000000", new BigDecimal("100"), null);

        assertThat(r.httpStatus()).isEqualTo(200);
        assertThat(r.isFinal()).isTrue();
        assertThat(r.data().state()).isEqualTo("SUCCEEDED");
        Seen seen = server.seen.get(0);
        assertThat(seen.path).isEqualTo(MlbpClient.TOPUP_PATH);
        assertThat(seen.authorization).isEqualTo("Bearer " + SESSION.accessToken());
        assertThat(seen.payload.get("amount").asText()).isEqualTo("100");
        assertThat(seen.payload.get("currency").asText()).isEqualTo("AFN");
        assertThat(seen.payload.has("operator_id")).isFalse();
    }

    @Test
    void notFinalOn202() {
        server.handler = req -> server.reply(req, 202, ok("UNKNOWN"));
        Response<TransactionResult> r = client.transactionStatus("order-000000000001");
        assertThat(r.isFinal()).isFalse();
        assertThat(server.seen.get(0).path).isEqualTo(MlbpClient.STATUS_PATH);
    }

    @Test
    void retriesTransportFailureWithSameKeyAndFreshMessageId() {
        List<Integer> calls = new ArrayList<>();
        server.handler = req -> {
            calls.add(1);
            if (calls.size() == 1) {
                throw new UncheckedIo(new IOException("connection reset"));
            }
            return server.reply(req, 200, ok("SUCCEEDED"));
        };
        client.topup("order-000000000001", "0790000000", BigDecimal.TEN, null);
        assertThat(server.seen).hasSize(2);
        assertThat(server.seen.get(0).messageId).isNotEqualTo(server.seen.get(1).messageId);
        assertThat(server.seen.get(0).nonce).isNotEqualTo(server.seen.get(1).nonce);
        assertThat(server.seen.get(1).payload.get("transaction_idempotency_key").asText())
                .isEqualTo("order-000000000001");
    }

    @Test
    void outcomeUnknownAfterRetriesExhausted() {
        server.handler = req -> server.reply(req, 503, ok("SERVICE_UNAVAILABLE"));
        assertThatThrownBy(() -> client.topup("order-000000000001", "0790000000", BigDecimal.TEN, null))
                .isInstanceOf(MlbpException.OutcomeUnknown.class)
                .satisfies(e -> assertThat(((MlbpException.OutcomeUnknown) e).idempotencyKey())
                        .isEqualTo("order-000000000001"));
        assertThat(server.seen).hasSize(3);
    }

    @Test
    void plaintextProtocolErrorIsNotRetried() {
        server.handler = req -> server.raw(401, "{\"error\":\"UNAUTHORIZED\"}");
        assertThatThrownBy(() -> client.balance())
                .isInstanceOf(MlbpException.Protocol.class)
                .satisfies(e -> assertThat(((MlbpException.Protocol) e).code()).isEqualTo("UNAUTHORIZED"));
        assertThat(server.seen).hasSize(1);
    }

    @Test
    void plaintextRejectionOfTopupIsNotAuthoritative() {
        // A proxy could answer 4xx after forwarding: the top-up outcome is unknown, not "rejected".
        server.handler = req -> server.raw(400, "{\"error\":\"INVALID_REQUEST\"}");
        assertThatThrownBy(() -> client.topup("order-000000000001", "0790000000", BigDecimal.TEN, null))
                .isInstanceOf(MlbpException.OutcomeUnknown.class)
                .satisfies(e -> {
                    assertThat(((MlbpException.OutcomeUnknown) e).idempotencyKey()).isEqualTo("order-000000000001");
                    assertThat(e.getCause()).isInstanceOf(MlbpException.Protocol.class);
                });
        assertThat(server.seen).hasSize(1);
    }

    @Test
    void backoffJitterStaysWithinBounds() {
        for (int i = 0; i < 200; i++) {
            long ms = MlbpClient.jittered(Duration.ofMillis(400)).toMillis();
            assertThat(ms).isBetween(200L, 400L);
        }
    }

    @Test
    void statusSwappedByProxyFailsAuthentication() {
        // Server sealed a 4xx, something on the path rewrote it to 200.
        server.handler = req -> server.replyWithAadStatus(req, 200, 409, ok("FAILED_FINAL"));
        assertThatThrownBy(() -> client.topup("order-000000000001", "0790000000", BigDecimal.TEN, null))
                .isInstanceOf(MlbpException.Security.class);
    }

    @Test
    void responseForAnotherRequestIsRejected() {
        server.handler = req -> {
            ObjectNode env = server.envelope(req, 200, 200, ok("SUCCEEDED"));
            env.put("response_to_message_id", UUID.randomUUID().toString());
            return server.raw(200, env.toString());
        };
        assertThatThrownBy(() -> client.balance()).isInstanceOf(MlbpException.Security.class);
    }

    @Test
    void validatesInputsLocally() {
        assertThatThrownBy(() -> client.topup("short", "0790000000", BigDecimal.TEN, null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> client.topup("order-000000000001", "0790000000", new BigDecimal("10.5"), null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(MlbpClient.wholeAfn(new BigDecimal("100.00"))).isEqualTo("100");
        assertThatThrownBy(() -> MlbpClientConfig.of("https://x.test/bp", "sandbox", sslDefault()))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> MlbpClientConfig.of("http://x.test", "sandbox", sslDefault()))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(server.seen).isEmpty();
    }

    // ------------------------------------------------------------------ fake server

    private static String ok(String state) {
        return "{\"success\":" + (state.equals("SUCCEEDED") || state.equals("UNKNOWN")) + ",\"code\":\"" + state
                + "\",\"message\":\"m\",\"data\":{\"transaction_idempotency_key\":\"order-000000000001\","
                + "\"operation\":\"TOPUP\",\"state\":\"" + state + "\",\"future_field\":1}}";
    }

    private static SSLContext sslDefault() {
        try {
            return SSLContext.getDefault();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] filled(int n, int v) {
        byte[] b = new byte[n];
        java.util.Arrays.fill(b, (byte) v);
        return b;
    }

    record Seen(String path, String authorization, String messageId, String nonce, JsonNode payload) {
    }

    static final class UncheckedIo extends RuntimeException {
        UncheckedIo(IOException e) {
            super(e);
        }
    }

    // ------------------------------------------------------------------ resilience

    /** Settable clock for breaker timing; stays within the response skew window. */
    static final class TestClock extends Clock {
        long offset;
        public java.time.ZoneId getZone() { return java.time.ZoneOffset.UTC; }
        public Clock withZone(java.time.ZoneId z) { return this; }
        public java.time.Instant instant() { return java.time.Instant.ofEpochMilli(System.currentTimeMillis() + offset); }
    }

    private MlbpClient clientWith(int maxRetries, MlbpResilience resilience, Clock clock) throws Exception {
        MlbpClientConfig config = new MlbpClientConfig(URI.create("https://bp.example.test"), "sandbox",
                SSLContext.getDefault(), null, null, maxRetries, Duration.ofMillis(1), null);
        return new MlbpClient(config, new MlbpSessionProvider.Static(SESSION), server, clock, resilience);
    }

    @Test
    void rateLimitedIsRetriedAfterRetryAfter() {
        List<Integer> calls = new ArrayList<>();
        server.handler = req -> {
            calls.add(1);
            return calls.size() == 1
                    ? server.raw(429, "<html>429</html>", Map.of("Retry-After", List.of("0")))
                    : server.reply(req, 200, ok("SUCCEEDED"));
        };
        Response<TransactionResult> r = client.topup("order-000000000001", "0790000000", BigDecimal.TEN, null);
        assertThat(r.data().state()).isEqualTo("SUCCEEDED");
        assertThat(server.seen).hasSize(2);
    }

    @Test
    void retryAfterLongerThanLimitIsNotWaitedFor() {
        server.handler = req -> server.raw(429, "{\"error\":\"RATE_LIMITED\"}", Map.of("Retry-After", List.of("120")));
        assertThatThrownBy(() -> client.balance())
                .isInstanceOf(MlbpException.Protocol.class)
                .satisfies(e -> assertThat(((MlbpException.Protocol) e).retryAfter()).isEqualTo(Duration.ofSeconds(120)));
        assertThatThrownBy(() -> client.topup("order-000000000001", "0790000000", BigDecimal.TEN, null))
                .isInstanceOf(MlbpException.OutcomeUnknown.class);
        assertThat(server.seen).hasSize(2);
    }

    @Test
    void retryAfterParsing() {
        assertThat(MlbpClient.retryAfter("3")).isEqualTo(Duration.ofSeconds(3));
        assertThat(MlbpClient.retryAfter(" 10 ")).isEqualTo(Duration.ofSeconds(10));
        assertThat(MlbpClient.retryAfter("Wed, 21 Oct 2026 07:28:00 GMT")).isNull();
        assertThat(MlbpClient.retryAfter("-1")).isNull();
        assertThat(MlbpClient.retryAfter(null)).isNull();
    }

    @Test
    void breakerOpensFailsFastWithoutSendingThenProbes() throws Exception {
        TestClock clock = new TestClock();
        MlbpClient c = clientWith(0, new MlbpResilience(3, Duration.ofSeconds(30), 10, 0.1, Duration.ofSeconds(30)),
                clock);
        server.handler = req -> {
            throw new UncheckedIo(new IOException("connection refused"));
        };
        for (int i = 0; i < 3; i++) {
            assertThatThrownBy(c::balance).isInstanceOf(MlbpException.OutcomeUnknown.class);
        }
        assertThat(server.seen).hasSize(3);

        // Open: nothing is sent, and the caller learns that for certain.
        assertThatThrownBy(() -> c.topup("order-000000000001", "0790000000", BigDecimal.TEN, null))
                .isInstanceOf(MlbpException.OutcomeUnknown.class); // other endpoint: still closed, sent
        assertThat(server.seen).hasSize(4);
        assertThatThrownBy(c::balance)
                .isInstanceOf(MlbpException.CircuitOpen.class)
                .satisfies(e -> assertThat(((MlbpException.CircuitOpen) e).retryIn()).isPositive());
        assertThat(server.seen).hasSize(4);

        // After open-duration one probe goes out; a failed probe reopens at once.
        clock.offset = 31_000;
        assertThatThrownBy(c::balance).isInstanceOf(MlbpException.OutcomeUnknown.class);
        assertThat(server.seen).hasSize(5);
        assertThatThrownBy(c::balance).isInstanceOf(MlbpException.CircuitOpen.class);

        // A successful probe closes it.
        clock.offset = 62_000;
        server.handler = req -> server.reply(req, 200, "{\"success\":true,\"code\":\"OK\",\"data\":null}");
        c.balance();
        c.balance();
        assertThat(server.seen).hasSize(7);
    }

    @Test
    void breakerTripDuringRetriesIsOutcomeUnknownForTopup() throws Exception {
        MlbpClient c = clientWith(3, new MlbpResilience(2, Duration.ofSeconds(30), 100, 0.1, Duration.ofSeconds(30)),
                Clock.systemUTC());
        server.handler = req -> server.reply(req, 503, ok("SERVICE_UNAVAILABLE"));
        assertThatThrownBy(() -> c.topup("order-000000000001", "0790000000", BigDecimal.TEN, null))
                .isInstanceOf(MlbpException.OutcomeUnknown.class)
                .hasCauseInstanceOf(MlbpException.CircuitOpen.class);
        assertThat(server.seen).hasSize(2);
    }

    @Test
    void retryBudgetStopsRetriesDuringOutage() throws Exception {
        MlbpClient c = clientWith(5, new MlbpResilience(100, Duration.ofSeconds(30), 4, 0.5, Duration.ofSeconds(30)),
                Clock.systemUTC());
        server.handler = req -> server.reply(req, 503, ok("SERVICE_UNAVAILABLE"));
        assertThatThrownBy(() -> c.topup("order-000000000001", "0790000000", BigDecimal.TEN, null))
                .isInstanceOf(MlbpException.OutcomeUnknown.class);
        // tokens 4 -> 3 -> 2: a retry needs more than half (2), so only two attempts.
        assertThat(server.seen).hasSize(2);

        // Successes refill the budget.
        server.handler = req -> server.reply(req, 200, ok("SUCCEEDED"));
        for (int i = 0; i < 4; i++) {
            c.transactionStatus("order-000000000001");
        }
        assertThat(c.resilience().tokens()).isEqualTo(4.0);
    }

    static final class FakeServer extends HttpClient {
        final List<Seen> seen = new ArrayList<>();
        Function<HttpRequest, HttpResponse<byte[]>> handler;
        private HttpRequest current;
        private JsonNode currentEnvelope;

        @Override
        @SuppressWarnings("unchecked")
        public <T> HttpResponse<T> send(HttpRequest req, HttpResponse.BodyHandler<T> h) throws IOException {
            try {
                currentEnvelope = JSON.readTree(body(req));
                current = req;
                MlbpCrypto.AadContext ctx = ctx(req);
                byte[] plain = MlbpCrypto.decrypt(SESSION.c2sKey(), MlbpCrypto.unb64(currentEnvelope.get("nonce").asText()),
                        MlbpCrypto.requestAad(ctx, currentEnvelope.get("message_id").asText(),
                                currentEnvelope.get("timestamp").asLong()),
                        MlbpCrypto.unb64(currentEnvelope.get("ciphertext").asText()),
                        MlbpCrypto.unb64(currentEnvelope.get("tag").asText()));
                seen.add(new Seen(req.uri().getPath(), req.headers().firstValue("Authorization").orElse(null),
                        currentEnvelope.get("message_id").asText(), currentEnvelope.get("nonce").asText(),
                        JSON.readTree(plain)));
                return (HttpResponse<T>) handler.apply(req);
            } catch (UncheckedIo e) {
                throw (IOException) e.getCause();
            } catch (IOException e) {
                throw e;
            } catch (Exception e) {
                throw new AssertionError("client sent an envelope the server cannot open", e);
            }
        }

        private static MlbpCrypto.AadContext ctx(HttpRequest req) {
            return new MlbpCrypto.AadContext("sandbox", SESSION.partnerId(), SESSION.sessionId(), SESSION.keyId(),
                    req.method(), req.uri().getPath());
        }

        HttpResponse<byte[]> reply(HttpRequest req, int status, String body) {
            return raw(status, envelope(req, status, status, body).toString());
        }

        HttpResponse<byte[]> replyWithAadStatus(HttpRequest req, int httpStatus, int sealedStatus, String body) {
            return raw(httpStatus, envelope(req, httpStatus, sealedStatus, body).toString());
        }

        ObjectNode envelope(HttpRequest req, int httpStatus, int sealedStatus, String body) {
            try {
                String requestId = currentEnvelope.get("message_id").asText();
                String id = UUID.randomUUID().toString();
                long ts = System.currentTimeMillis();
                byte[] nonce = MlbpCrypto.newNonce();
                MlbpCrypto.Sealed s = MlbpCrypto.encrypt(SESSION.s2cKey(), nonce,
                        MlbpCrypto.responseAad(ctx(req), id, ts, sealedStatus, requestId),
                        body.getBytes(StandardCharsets.UTF_8));
                ObjectNode env = JSON.createObjectNode();
                env.put("protocol_version", MlbpCrypto.VERSION);
                env.put("session_id", SESSION.sessionId());
                env.put("key_id", SESSION.keyId());
                env.put("message_id", id);
                env.put("response_to_message_id", requestId);
                env.put("timestamp", ts);
                env.put("nonce", MlbpCrypto.b64(nonce));
                env.put("ciphertext", MlbpCrypto.b64(s.ciphertext()));
                env.put("tag", MlbpCrypto.b64(s.tag()));
                return env;
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }

        HttpResponse<byte[]> raw(int status, String body) {
            return raw(status, body, Map.of());
        }

        HttpResponse<byte[]> raw(int status, String body, Map<String, List<String>> headers) {
            HttpRequest req = current;
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            return new HttpResponse<>() {
                public int statusCode() { return status; }
                public HttpRequest request() { return req; }
                public Optional<HttpResponse<byte[]>> previousResponse() { return Optional.empty(); }
                public HttpHeaders headers() { return HttpHeaders.of(headers, (a, b) -> true); }
                public byte[] body() { return bytes; }
                public Optional<SSLSession> sslSession() { return Optional.empty(); }
                public URI uri() { return req.uri(); }
                public Version version() { return Version.HTTP_1_1; }
            };
        }

        private static byte[] body(HttpRequest req) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            req.bodyPublisher().orElseThrow().subscribe(new Flow.Subscriber<>() {
                public void onSubscribe(Flow.Subscription s) { s.request(Long.MAX_VALUE); }
                public void onNext(ByteBuffer b) {
                    byte[] chunk = new byte[b.remaining()];
                    b.get(chunk);
                    out.writeBytes(chunk);
                }
                public void onError(Throwable t) { throw new IllegalStateException(t); }
                public void onComplete() { }
            });
            return out.toByteArray();
        }

        public Optional<CookieHandler> cookieHandler() { return Optional.empty(); }
        public Optional<Duration> connectTimeout() { return Optional.empty(); }
        public Redirect followRedirects() { return Redirect.NEVER; }
        public Optional<ProxySelector> proxy() { return Optional.empty(); }
        public SSLContext sslContext() { return sslDefault(); }
        public SSLParameters sslParameters() { return new SSLParameters(); }
        public Optional<Authenticator> authenticator() { return Optional.empty(); }
        public Version version() { return Version.HTTP_1_1; }
        public Optional<Executor> executor() { return Optional.empty(); }
        public <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest r, HttpResponse.BodyHandler<T> h) {
            throw new UnsupportedOperationException();
        }
        public <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest r, HttpResponse.BodyHandler<T> h,
                                                                HttpResponse.PushPromiseHandler<T> p) {
            throw new UnsupportedOperationException();
        }
    }
}
