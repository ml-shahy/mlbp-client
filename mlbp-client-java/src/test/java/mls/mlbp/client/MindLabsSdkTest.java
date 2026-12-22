package mls.mlbp.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import mls.mlbp.client.MlbpModels.BalanceResult;
import mls.mlbp.client.MlbpModels.Response;
import mls.mlbp.client.MlbpModels.TransactionResult;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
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
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.Flow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Drives the SDK against an in-memory BP server that runs the server side of the handshake. */
class MindLabsSdkTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String SECRET = MlbpCrypto.b64(filled(32, 5));
    private static final String KID = "bp-hs-test";

    private FakeBp server;

    @BeforeEach
    void setUp() throws Exception {
        server = new FakeBp();
    }

    @Test
    void connectRechargeBalanceAndLogout() {
        MindLabsTransactionUnit unit = connect(config(true), "acme-api", "s3cret-password");
        assertThat(unit.username()).isEqualTo("acme-api");
        assertThat(server.handshakes).isEqualTo(1);

        Response<TransactionResult> r = unit.recharge("order-000000000001", "0790000000", new BigDecimal("100"), null);
        assertThat(r.success()).isTrue();
        assertThat(r.data().state()).isEqualTo("SUCCEEDED");
        Response<BalanceResult> b = unit.balance();
        assertThat(b.data().balance()).isEqualTo("1234.00");
        assertThat(server.paths).containsExactly(HandshakeSessionProvider.LOGIN_PATH, MlbpClient.TOPUP_PATH,
                MlbpClient.BALANCE_PATH);

        unit.close();
        assertThat(server.paths).last().isEqualTo(HandshakeSessionProvider.LOGOUT_PATH);
        assertThatThrownBy(unit::balance).isInstanceOf(MlbpException.class).hasMessageContaining("closed");
        unit.close(); // idempotent
    }

    @Test
    void pemCertificateAndKeyWorkLikeP12() {
        try (MindLabsTransactionUnit unit = connect(config(false), "acme-api", "s3cret-password")) {
            assertThat(unit.balance().success()).isTrue();
        }
    }

    @Test
    void expiredSessionIsRenewedAndRequestResentWithSameKey() {
        MindLabsTransactionUnit unit = connect(config(true), "acme-api", "s3cret-password");
        server.expireNextCall = true;
        Response<TransactionResult> r = unit.recharge("order-000000000002", "0790000000", new BigDecimal("50"), null);
        assertThat(r.success()).isTrue();
        assertThat(server.handshakes).isEqualTo(2);
        assertThat(server.logins).isEqualTo(2);
        assertThat(server.topupKeys).containsExactly("order-000000000002", "order-000000000002");
    }

    @Test
    void wrongPasswordFailsConnect() {
        assertThatThrownBy(() -> connect(config(true), "acme-api", "wrong"))
                .isInstanceOf(MindLabsLoginException.class)
                .extracting(e -> ((MindLabsLoginException) e).code()).isEqualTo("INVALID_LOGIN");
    }

    @Test
    void wrongClientSecretIsRejectedByServer() throws Exception {
        MindLabsConfig cfg = builder(true).clientSecret(MlbpCrypto.b64(filled(32, 9))).build();
        assertThatThrownBy(() -> connect(cfg, "acme-api", "s3cret-password"))
                .isInstanceOf(MlbpException.Protocol.class)
                .extracting(e -> ((MlbpException.Protocol) e).code()).isEqualTo("UNAUTHORIZED");
    }

    @Test
    void serverSignedWithUnpinnedKeyIsRejected() throws Exception {
        KeyPair other = ec();
        MindLabsConfig cfg = builder(true).serverSigningKey(KID, pem(other.getPublic())).build();
        assertThatThrownBy(() -> connect(cfg, "acme-api", "s3cret-password"))
                .isInstanceOf(MlbpException.Security.class).hasMessageContaining("signature");
        assertThat(server.finishes).isZero(); // never revealed the credential proof
    }

    @Test
    void unknownServerKidIsRejected() throws Exception {
        server.kid = "bp-hs-next";
        assertThatThrownBy(() -> connect(config(true), "acme-api", "s3cret-password"))
                .isInstanceOf(MlbpException.Security.class).hasMessageContaining("not pinned");
    }

    @Test
    void tamperedServerFinishIsRejected() {
        server.corruptServerFinish = true;
        assertThatThrownBy(() -> connect(config(true), "acme-api", "s3cret-password"))
                .isInstanceOf(MlbpException.Security.class).hasMessageContaining("man-in-the-middle");
    }

    @Test
    void echoedFieldMismatchIsRejected() {
        server.changeEcho = true;
        assertThatThrownBy(() -> connect(config(true), "acme-api", "s3cret-password"))
                .isInstanceOf(MlbpException.Security.class).hasMessageContaining("does not match");
    }

    @Test
    void createCrfRequestWritesKeyAndVerifiableCsr(@TempDir Path dir) throws Exception {
        MindLabs.CrfRequest crf = MindLabs.createCrfRequest(dir, "Acme Telecom", "ops@acme.example");
        assertThat(crf.csrPem()).startsWith("-----BEGIN CERTIFICATE REQUEST-----");
        if (Files.getFileStore(dir).supportsFileAttributeView("posix")) {
            assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(crf.keyFile()))).isEqualTo("rw-------");
        }
        // Parse PKCS#10: SEQ { info, alg, BIT STRING sig }, info = SEQ { version, name, spki, [0] attrs }
        byte[] der = MindLabsConfig.Builder.pem(crf.csrPem(), "CERTIFICATE REQUEST");
        List<byte[]> outer = children(der);
        byte[] info = outer.get(0);
        List<byte[]> infoParts = children(info);
        PublicKey pub = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(infoParts.get(2)));
        byte[] bits = value(outer.get(2));
        Signature v = Signature.getInstance("SHA256withECDSA");
        v.initVerify(pub);
        v.update(info);
        assertThat(v.verify(Arrays.copyOfRange(bits, 1, bits.length))).as("CSR self-signature").isTrue();
        assertThat(new String(infoParts.get(3), StandardCharsets.ISO_8859_1)).contains("ops@acme.example");
        assertThat(new String(infoParts.get(1), StandardCharsets.UTF_8)).contains("Acme Telecom");

        // The private key file matches the CSR's public key.
        PrivateKey key = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(
                MindLabsConfig.Builder.pem(Files.readString(crf.keyFile()), "PRIVATE KEY")));
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(key);
        s.update(new byte[]{1});
        byte[] sig = s.sign();
        v.initVerify(pub);
        v.update(new byte[]{1});
        assertThat(v.verify(sig)).isTrue();

        assertThatThrownBy(() -> MindLabs.createCrfRequest(dir, "Acme Telecom", "ops@acme.example"))
                .hasCauseInstanceOf(FileAlreadyExistsException.class);
        assertThatThrownBy(() -> MindLabs.createCrfRequest(dir.resolve("x"), "Acme", "not-an-email"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    // ------------------------------------------------------------------ helpers

    private MindLabsTransactionUnit connect(MindLabsConfig cfg, String user, String password) {
        return MindLabs.connect(cfg, user, password.toCharArray(), server, Clock.systemUTC());
    }

    private MindLabsConfig config(boolean p12) {
        try {
            return builder(p12).build();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private MindLabsConfig.Builder builder(boolean p12) throws Exception {
        MindLabsConfig.Builder b = MindLabsConfig.builder()
                .baseUrl("https://bp.example.test")
                .environment("sandbox")
                .partnerId("agent-1010001064")
                .clientSecret(SECRET)
                .serverSigningKey(KID, Files.readString(fixture("server-signing.pub.pem")))
                .maxRetries(0);
        return p12 ? b.clientCertificateP12(fixture("client.p12"), "test-only".toCharArray())
                : b.clientCertificatePem(fixture("client.crt"), fixture("client.key"));
    }

    private static Path fixture(String name) {
        try {
            return Path.of(MindLabsSdkTest.class.getResource("/mindlabs/" + name).toURI());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static KeyPair ec() throws Exception {
        java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance("EC");
        g.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
        return g.generateKeyPair();
    }

    private static String pem(PublicKey k) {
        return "-----BEGIN PUBLIC KEY-----\n" + Base64.getMimeEncoder().encodeToString(k.getEncoded())
                + "\n-----END PUBLIC KEY-----\n";
    }

    private static byte[] filled(int n, int v) {
        byte[] b = new byte[n];
        Arrays.fill(b, (byte) v);
        return b;
    }

    /** Full TLVs of the children of a constructed DER element. */
    private static List<byte[]> children(byte[] tlv) {
        byte[] v = value(tlv);
        List<byte[]> out = new ArrayList<>();
        for (int i = 0; i < v.length; ) {
            int[] hl = header(v, i);
            out.add(Arrays.copyOfRange(v, i, i + hl[0] + hl[1]));
            i += hl[0] + hl[1];
        }
        return out;
    }

    private static byte[] value(byte[] tlv) {
        int[] hl = header(tlv, 0);
        return Arrays.copyOfRange(tlv, hl[0], hl[0] + hl[1]);
    }

    /** {header length, value length} */
    private static int[] header(byte[] b, int at) {
        int len = b[at + 1] & 0xFF;
        if (len < 0x80) {
            return new int[]{2, len};
        }
        int n = len & 0x7F, l = 0;
        for (int i = 0; i < n; i++) {
            l = (l << 8) | (b[at + 2 + i] & 0xFF);
        }
        return new int[]{2 + n, l};
    }

    // ------------------------------------------------------------------ fake BP server

    static final class FakeBp extends HttpClient {
        final PrivateKey signingKey;
        final X509Certificate clientCert;
        String kid = KID;
        boolean corruptServerFinish;
        boolean changeEcho;
        boolean expireNextCall;
        int handshakes;
        int finishes;
        int logins;
        final List<String> paths = new ArrayList<>();
        final List<String> topupKeys = new ArrayList<>();
        private final Map<String, Pending> pending = new HashMap<>();
        private final Map<String, Live> live = new HashMap<>();
        private int seq;

        record Pending(byte[] th, MlbpHandshake.SessionKeys keys, String keyId) {
        }

        static final class Live {
            final String sessionId;
            final String keyId;
            final SecretKey c2s;
            final SecretKey s2c;
            boolean loggedIn;

            Live(String sessionId, String keyId, byte[] c2s, byte[] s2c) {
                this.sessionId = sessionId;
                this.keyId = keyId;
                this.c2s = new SecretKeySpec(c2s, "AES");
                this.s2c = new SecretKeySpec(s2c, "AES");
            }
        }

        FakeBp() throws Exception {
            signingKey = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(MindLabsConfig.Builder.pem(
                    Files.readString(fixture("server-signing.key")), "PRIVATE KEY")));
            try (InputStream in = Files.newInputStream(fixture("client.crt"))) {
                clientCert = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
            }
        }

        @Override
        @SuppressWarnings("unchecked")
        public <T> HttpResponse<T> send(HttpRequest req, HttpResponse.BodyHandler<T> h) throws IOException {
            try {
                JsonNode body = JSON.readTree(body(req));
                String path = req.uri().getPath();
                return (HttpResponse<T>) switch (path) {
                    case HandshakeSessionProvider.HANDSHAKE_PATH -> hello(req, body);
                    case HandshakeSessionProvider.FINISH_PATH -> finish(req, body);
                    default -> envelope(req, path, body);
                };
            } catch (IOException | RuntimeException e) {
                throw e;
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        }

        private HttpResponse<byte[]> hello(HttpRequest req, JsonNode h) throws Exception {
            handshakes++;
            byte[] thumb = MlbpCrypto.unb64(h.get("client_certificate_thumbprint").asText());
            assertThat(thumb).isEqualTo(MlbpHandshake.sha256(clientCert.getEncoded()));
            byte[] cn = MlbpCrypto.unb64(h.get("client_nonce").asText());
            byte[] cepk = MlbpCrypto.unb64(h.get("client_ephemeral_public_key").asText());
            String env = h.get("environment").asText(), partner = h.get("partner_id").asText();
            String hsId = h.get("client_handshake_id").asText();
            byte[] signed = MlbpHandshake.clientHelloSignedBytes(env, partner, hsId, cn, cepk, thumb,
                    h.get("requested_suite").asText(), h.get("issued_at").asLong());
            Signature v = Signature.getInstance("SHA256withECDSA");
            v.initVerify(clientCert.getPublicKey());
            v.update(signed);
            if (!v.verify(MlbpCrypto.unb64(h.get("client_signature").asText()))) {
                return raw(req, 401, "{\"error\":\"UNAUTHORIZED\"}");
            }
            KeyPair eph = MlbpHandshake.newX25519KeyPair();
            byte[] sepk = MlbpHandshake.rawPublic(eph.getPublic());
            byte[] sn = MlbpCrypto.newNonce();
            sn = Arrays.copyOf(MlbpHandshake.sha256(sn), 32);
            String sessionId = "sess_" + (++seq) + "_abcdef", keyId = "k1." + seq;
            long tt = System.currentTimeMillis() / 1000;
            byte[] th = MlbpHandshake.sha256(MlbpHandshake.transcriptBytes(env, partner, hsId, thumb, cn, cepk, sn, sepk,
                    sessionId, keyId, MlbpHandshake.SUITE, "mindlabs-bp", kid, tt));
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initSign(signingKey);
            s.update(MlbpHandshake.serverSignedBytes(th));
            byte[] z = MlbpHandshake.agree(eph.getPrivate(), cepk);
            pending.put(sessionId, new Pending(th, MlbpHandshake.deriveSessionKeys(z, cn, sn, th, env, partner,
                    sessionId, keyId), keyId));

            ObjectNode r = ((ObjectNode) h.deepCopy());
            r.remove(List.of("requested_suite", "issued_at", "client_signature"));
            if (changeEcho) {
                r.put("client_nonce", MlbpCrypto.b64(new byte[32]));
            }
            r.put("server_nonce", MlbpCrypto.b64(sn));
            r.put("server_ephemeral_public_key", MlbpCrypto.b64(sepk));
            r.put("session_id", sessionId);
            r.put("key_id", keyId);
            r.put("selected_suite", MlbpHandshake.SUITE);
            r.put("server_identity", "mindlabs-bp");
            r.put("server_signing_kid", kid);
            r.put("transcript_time", tt);
            r.put("server_signature", MlbpCrypto.b64(s.sign()));
            return raw(req, 200, r.toString());
        }

        private HttpResponse<byte[]> finish(HttpRequest req, JsonNode f) {
            finishes++;
            String sessionId = f.get("session_id").asText();
            Pending p = pending.remove(sessionId);
            byte[] proof = MlbpCrypto.unb64(f.get("credential_proof").asText());
            byte[] cf = MlbpCrypto.unb64(f.get("client_finish").asText());
            if (p == null || !MessageDigest.isEqual(proof, MlbpHandshake.credentialProof(MlbpCrypto.unb64(SECRET), p.th()))
                    || !MessageDigest.isEqual(cf, MlbpHandshake.clientFinish(p.keys().confirmClient(), p.th()))) {
                return raw(req, 401, "{\"error\":\"UNAUTHORIZED\"}");
            }
            byte[] sf = MlbpHandshake.serverFinish(p.keys().confirmServer(), p.th(), cf);
            if (corruptServerFinish) {
                sf[0] ^= 1;
            }
            String token = "tok_" + UUID.randomUUID();
            live.put(token, new Live(sessionId, p.keyId(), p.keys().c2s(), p.keys().s2c()));
            ObjectNode r = JSON.createObjectNode();
            r.put("server_finish", MlbpCrypto.b64(sf));
            r.put("access_token", token);
            r.put("token_type", "Bearer");
            r.put("expires_at", System.currentTimeMillis() + 8 * 3600_000L);
            r.put("idle_timeout_seconds", 900);
            r.put("login_required", true);
            return raw(req, 200, r.toString());
        }

        private HttpResponse<byte[]> envelope(HttpRequest req, String path, JsonNode env) throws Exception {
            String token = req.headers().firstValue("Authorization").orElse("").replace("Bearer ", "");
            Live s = live.get(token);
            if (s == null) {
                return raw(req, 401, "{\"error\":\"UNAUTHORIZED\"}");
            }
            MlbpCrypto.AadContext ctx = new MlbpCrypto.AadContext("sandbox", "agent-1010001064", s.sessionId, s.keyId,
                    "POST", path);
            String mid = env.get("message_id").asText();
            JsonNode p = JSON.readTree(MlbpCrypto.decrypt(s.c2s, MlbpCrypto.unb64(env.get("nonce").asText()),
                    MlbpCrypto.requestAad(ctx, mid, env.get("timestamp").asLong()),
                    MlbpCrypto.unb64(env.get("ciphertext").asText()), MlbpCrypto.unb64(env.get("tag").asText())));
            paths.add(path);
            if (path.equals(HandshakeSessionProvider.LOGIN_PATH)) {
                logins++;
                if (!"acme-api".equals(p.path("username").asText()) || !"s3cret-password".equals(p.path("password").asText())) {
                    return sealed(req, ctx, s, mid, 401, "{\"success\":false,\"code\":\"INVALID_LOGIN\",\"message\":\"bad\"}");
                }
                s.loggedIn = true;
                return sealed(req, ctx, s, mid, 200, "{\"success\":true,\"code\":\"OK\",\"data\":{\"username\":\"acme-api\","
                        + "\"expires_at\":" + (System.currentTimeMillis() + 3600_000) + ",\"idle_timeout_seconds\":900}}");
            }
            if (path.equals(HandshakeSessionProvider.LOGOUT_PATH)) {
                live.remove(token);
                return sealed(req, ctx, s, mid, 200, "{\"success\":true,\"code\":\"OK\",\"data\":{\"logged_out\":true}}");
            }
            if (!s.loggedIn) {
                return raw(req, 403, "{\"error\":\"LOGIN_REQUIRED\"}");
            }
            if (path.equals(MlbpClient.TOPUP_PATH)) {
                topupKeys.add(p.get("transaction_idempotency_key").asText());
            }
            if (expireNextCall) {
                expireNextCall = false;
                live.remove(token);
                return raw(req, 401, "{\"error\":\"SESSION_RENEWAL_REQUIRED\"}");
            }
            String data = path.equals(MlbpClient.BALANCE_PATH)
                    ? "{\"balance\":\"1234.00\",\"currency\":\"AFN\"}"
                    : "{\"transaction_idempotency_key\":\"" + p.path("transaction_idempotency_key").asText()
                    + "\",\"state\":\"SUCCEEDED\"}";
            return sealed(req, ctx, s, mid, 200, "{\"success\":true,\"code\":\"SUCCEEDED\",\"data\":" + data + "}");
        }

        private HttpResponse<byte[]> sealed(HttpRequest req, MlbpCrypto.AadContext ctx, Live s, String requestId,
                                            int status, String body) throws Exception {
            String id = UUID.randomUUID().toString();
            long ts = System.currentTimeMillis();
            byte[] nonce = MlbpCrypto.newNonce();
            MlbpCrypto.Sealed sealed = MlbpCrypto.encrypt(s.s2c, nonce, MlbpCrypto.responseAad(ctx, id, ts, status, requestId),
                    body.getBytes(StandardCharsets.UTF_8));
            ObjectNode env = JSON.createObjectNode();
            env.put("protocol_version", MlbpCrypto.VERSION);
            env.put("session_id", s.sessionId);
            env.put("key_id", s.keyId);
            env.put("message_id", id);
            env.put("response_to_message_id", requestId);
            env.put("timestamp", ts);
            env.put("nonce", MlbpCrypto.b64(nonce));
            env.put("ciphertext", MlbpCrypto.b64(sealed.ciphertext()));
            env.put("tag", MlbpCrypto.b64(sealed.tag()));
            return raw(req, status, env.toString());
        }

        private static HttpResponse<byte[]> raw(HttpRequest req, int status, String body) {
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            return new HttpResponse<>() {
                public int statusCode() { return status; }
                public HttpRequest request() { return req; }
                public Optional<HttpResponse<byte[]>> previousResponse() { return Optional.empty(); }
                public HttpHeaders headers() { return HttpHeaders.of(Map.of(), (a, b) -> true); }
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
        public SSLContext sslContext() {
            try {
                return SSLContext.getDefault();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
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
