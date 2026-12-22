package mls.mlbp.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import mls.mlbp.client.MlbpModels.LoginResult;
import mls.mlbp.client.MindLabs.ProgressListener;
import mls.mlbp.client.MindLabs.Step;
import mls.mlbp.client.MlbpModels.Response;

import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.UUID;

/**
 * Sessions from the MLBP-4.1 handshake (spec §6) followed by the encrypted login:
 * <ol>
 *   <li>ClientHello signed with the certificate key, over mTLS;</li>
 *   <li>ServerHello: every echoed field checked, transcript signature verified against a
 *       pinned server key, X25519 + HKDF session keys;</li>
 *   <li>finish: client-secret proof + key confirmation; the server's finish MAC is checked;</li>
 *   <li>login with username + API password inside the new session.</li>
 * </ol>
 * When the server ends a session (idle timeout, max lifetime) {@link MlbpClient} calls
 * {@link #invalidate} and the next {@link #current()} runs all of it again.
 */
public final class HandshakeSessionProvider implements MlbpSessionProvider {

    public static final String HANDSHAKE_PATH = "/bp/api/v3/session/handshake";
    public static final String FINISH_PATH = "/bp/api/v3/session/handshake/finish";
    public static final String LOGIN_PATH = "/bp/api/v3/session/login";
    public static final String LOGOUT_PATH = "/bp/api/v3/session/logout";

    private static final SecureRandom RANDOM = new SecureRandom();

    private final MindLabsConfig config;
    private final String username;
    private final char[] password;
    private MlbpClient client;
    private MlbpSession session;
    private LoginResult login;
    private boolean closed;
    private ProgressListener progress = ProgressListener.NONE;

    HandshakeSessionProvider(MindLabsConfig config, String username, char[] password) {
        this.config = config;
        this.username = username;
        this.password = password.clone();
    }

    /** Receives step events of the next handshakes; {@link ProgressListener#NONE} to stop. */
    synchronized void progress(ProgressListener listener) {
        this.progress = listener;
    }

    /** The transport is created with this provider, so it is attached right after. */
    void bind(MlbpClient client) {
        this.client = client;
    }

    @Override
    public synchronized MlbpSession current() {
        if (closed) {
            throw new MlbpException("MindLabs transaction unit is closed");
        }
        if (session == null) {
            open();
        }
        return session;
    }

    @Override
    public synchronized void invalidate(MlbpSession s) {
        if (session == s) {
            session = null;
        }
    }

    @Override
    public synchronized boolean canRenew() {
        return !closed;
    }

    synchronized LoginResult lastLogin() {
        return login;
    }

    /** Ends the server session (best effort) and forgets the password. Idempotent. */
    synchronized void logout() {
        if (closed) {
            return;
        }
        closed = true;
        try {
            if (session != null) {
                client.callIn(session, LOGOUT_PATH, client.json().createObjectNode(), JsonNode.class);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (IOException | MlbpException e) {
            // already gone server-side, or unreachable: it idles out within the idle timeout
        } finally {
            session = null;
            Arrays.fill(password, '\0');
        }
    }

    // ------------------------------------------------------------------ handshake + login

    private void open() {
        MlbpSession s;
        try {
            s = handshake();
        } catch (IOException e) {
            throw new MlbpException("MLBP handshake failed: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new MlbpException("MLBP handshake interrupted", e);
        } catch (GeneralSecurityException e) {
            throw new MlbpException.Security("MLBP handshake failed", e);
        }
        progress.started(Step.LOGIN);
        ObjectNode p = client.json().createObjectNode();
        p.put("username", username);
        p.put("password", new String(password));
        Response<LoginResult> r;
        try {
            r = client.callIn(s, LOGIN_PATH, p, LoginResult.class);
        } catch (IOException e) {
            throw new MlbpException("MindLabs login failed: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new MlbpException("MindLabs login interrupted", e);
        }
        if (!r.success()) {
            throw new MindLabsLoginException(r.code() == null ? "LOGIN_FAILED" : r.code(), r.message());
        }
        login = r.data();
        session = s;
        progress.done(Step.LOGIN, login == null ? username : login.username());
    }

    private MlbpSession handshake() throws IOException, InterruptedException, GeneralSecurityException {
        MlbpClientConfig c = client.config();
        String env = c.environment(), partner = config.partnerId();
        progress.started(Step.EPHEMERAL_KEY);
        KeyPair eph = MlbpHandshake.newX25519KeyPair();
        byte[] epk = MlbpHandshake.rawPublic(eph.getPublic());
        byte[] nonce = new byte[MlbpHandshake.NONCE_BYTES];
        RANDOM.nextBytes(nonce);
        progress.done(Step.EPHEMERAL_KEY, null);
        progress.started(Step.SIGN_HELLO);
        byte[] thumb = config.certificateThumbprint();
        String hsId = UUID.randomUUID().toString();
        long issuedAt = client.clock().millis() / 1000;
        byte[] sig = MlbpHandshake.signClientHello(config.signingKey(), MlbpHandshake.clientHelloSignedBytes(env,
                partner, hsId, nonce, epk, thumb, MlbpHandshake.SUITE, issuedAt));

        ObjectNode hello = client.json().createObjectNode();
        hello.put("protocol_version", MlbpCrypto.VERSION);
        hello.put("environment", env);
        hello.put("partner_id", partner);
        hello.put("client_handshake_id", hsId);
        hello.put("client_nonce", MlbpCrypto.b64(nonce));
        hello.put("client_ephemeral_public_key", MlbpCrypto.b64(epk));
        hello.put("client_certificate_thumbprint", MlbpCrypto.b64(thumb));
        hello.put("requested_suite", MlbpHandshake.SUITE);
        hello.put("issued_at", issuedAt);
        hello.put("client_signature", MlbpCrypto.b64(sig));
        progress.done(Step.SIGN_HELLO, null);
        progress.started(Step.SERVER_HELLO);
        JsonNode sh = client.postPlain(HANDSHAKE_PATH, hello);
        progress.done(Step.SERVER_HELLO, null);
        progress.started(Step.VERIFY_SERVER);

        // Everything we sent must come back unchanged (downgrade / splice protection).
        for (String f : new String[]{"protocol_version", "environment", "partner_id", "client_handshake_id",
                "client_nonce", "client_ephemeral_public_key", "client_certificate_thumbprint"}) {
            if (!hello.get(f).asText().equals(sh.path(f).asText(null))) {
                throw new MlbpException.Security("ServerHello field " + f + " does not match");
            }
        }
        if (!MlbpHandshake.SUITE.equals(sh.path("selected_suite").asText(null))) {
            throw new MlbpException.Security("ServerHello selected another suite");
        }
        String kid = sh.path("server_signing_kid").asText(null);
        PublicKey serverKey = config.serverSigningKey(kid);
        if (serverKey == null) {
            throw new MlbpException.Security("server signing key '" + kid + "' is not pinned");
        }
        JsonNode tt = sh.get("transcript_time");
        if (tt == null || !tt.canConvertToLong()
                || Math.abs(client.clock().millis() / 1000 - tt.asLong()) > c.clockSkew().toSeconds()) {
            throw new MlbpException.Security("ServerHello transcript_time outside allowed skew");
        }
        byte[] serverNonce, serverEpk, serverSig;
        String sessionId, keyId, identity;
        try {
            serverNonce = MlbpCrypto.unb64(sh.path("server_nonce").asText(null));
            serverEpk = MlbpCrypto.unb64(sh.path("server_ephemeral_public_key").asText(null));
            serverSig = MlbpCrypto.unb64(sh.path("server_signature").asText(null));
            sessionId = sh.path("session_id").asText(null);
            keyId = sh.path("key_id").asText(null);
            identity = sh.path("server_identity").asText(null);
        } catch (IllegalArgumentException e) {
            throw new MlbpException.Security("malformed ServerHello", e);
        }
        if (serverNonce.length != MlbpHandshake.NONCE_BYTES) {
            throw new MlbpException.Security("bad server nonce");
        }
        byte[] th;
        try {
            th = MlbpHandshake.sha256(MlbpHandshake.transcriptBytes(env, partner, hsId, thumb, nonce, epk,
                    serverNonce, serverEpk, sessionId, keyId, MlbpHandshake.SUITE, identity, kid, tt.asLong()));
        } catch (IllegalArgumentException | NullPointerException e) {
            throw new MlbpException.Security("malformed ServerHello", e);
        }
        if (!MlbpHandshake.verifyServer(serverKey, th, serverSig)) {
            throw new MlbpException.Security("server transcript signature invalid");
        }
        progress.done(Step.VERIFY_SERVER, "pinned key " + kid);
        progress.started(Step.DERIVE_KEYS);

        byte[] z = MlbpHandshake.agree(eph.getPrivate(), serverEpk);
        MlbpHandshake.SessionKeys keys = MlbpHandshake.deriveSessionKeys(z, nonce, serverNonce, th, env, partner,
                sessionId, keyId);
        Arrays.fill(z, (byte) 0);
        progress.done(Step.DERIVE_KEYS, null);
        try {
            progress.started(Step.CLIENT_SECRET);
            byte[] secret = config.clientSecret();
            byte[] proof = MlbpHandshake.credentialProof(secret, th);
            Arrays.fill(secret, (byte) 0);
            byte[] cf = MlbpHandshake.clientFinish(keys.confirmClient(), th);
            ObjectNode fin = client.json().createObjectNode();
            fin.put("session_id", sessionId);
            fin.put("client_handshake_id", hsId);
            fin.put("credential_proof", MlbpCrypto.b64(proof));
            fin.put("client_finish", MlbpCrypto.b64(cf));
            JsonNode done = client.postPlain(FINISH_PATH, fin);
            progress.done(Step.CLIENT_SECRET, null);
            progress.started(Step.SERVER_FINISH);

            byte[] serverFinish;
            try {
                serverFinish = MlbpCrypto.unb64(done.path("server_finish").asText(null));
            } catch (IllegalArgumentException e) {
                throw new MlbpException.Security("malformed handshake finish", e);
            }
            if (!MessageDigest.isEqual(serverFinish, MlbpHandshake.serverFinish(keys.confirmServer(), th, cf))) {
                throw new MlbpException.Security("server finish does not verify: possible man-in-the-middle");
            }
            String token = done.path("access_token").asText(null);
            if (token == null || token.isEmpty()) {
                throw new MlbpException.Security("handshake finish without access token");
            }
            progress.done(Step.SERVER_FINISH, "session " + sessionId);
            return new MlbpSession(partner, sessionId, keyId, token,
                    new SecretKeySpec(keys.c2s(), "AES"), new SecretKeySpec(keys.s2c(), "AES"));
        } finally {
            keys.destroy();
        }
    }
}
