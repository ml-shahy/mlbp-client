package mls.mlbp.client;

import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECKey;
import java.security.interfaces.RSAKey;
import java.security.interfaces.XECPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.XECPrivateKeySpec;
import java.security.spec.XECPublicKeySpec;
import java.util.Arrays;
import java.util.regex.Pattern;

/**
 * MLBP-4.1 handshake primitives (spec §6): canonical byte layouts, X25519, HKDF and the
 * finish MACs. Byte-for-byte identical to the BP server; pinned by the shared test vectors
 * ({@code clients/test-vectors/mlbp-4.1-vectors.json}, section "handshake").
 */
public final class MlbpHandshake {

    public static final String SUITE = "MLBP-4.1-X25519-ECDSA-P256-SHA256-AES-256-GCM";
    public static final int NONCE_BYTES = 32;
    public static final int X25519_BYTES = 32;

    private static final Pattern ID = Pattern.compile("[\\x21-\\x7E]{1,512}");

    private MlbpHandshake() {
    }

    /** HKDF output, in spec §6.5 order. */
    public record SessionKeys(byte[] c2s, byte[] s2c, byte[] confirmClient, byte[] confirmServer, byte[] control) {
        public void destroy() {
            for (byte[] b : new byte[][]{c2s, s2c, confirmClient, confirmServer, control}) {
                Arrays.fill(b, (byte) 0);
            }
        }
    }

    public static byte[] clientHelloSignedBytes(String env, String partnerId, String handshakeId, byte[] clientNonce,
                                                byte[] clientEpk, byte[] thumbprint, String suite, long issuedAt) {
        return new Enc().utf8("MLBP-4.1 CLIENT_HELLO").id(MlbpCrypto.VERSION).id(env).id(partnerId).id(handshakeId)
                .bytes(clientNonce).bytes(clientEpk).bytes(thumbprint).id(suite).u64(issuedAt).done();
    }

    public static byte[] transcriptBytes(String env, String partnerId, String handshakeId, byte[] thumbprint,
                                         byte[] clientNonce, byte[] clientEpk, byte[] serverNonce, byte[] serverEpk,
                                         String sessionId, String keyId, String suite, String serverIdentity,
                                         String serverKid, long transcriptTime) {
        return new Enc().id(MlbpCrypto.VERSION).id(env).id(partnerId).id(handshakeId).bytes(thumbprint)
                .bytes(clientNonce).bytes(clientEpk).bytes(serverNonce).bytes(serverEpk).id(sessionId).id(keyId)
                .id(suite).id(serverIdentity).id(serverKid).u64(transcriptTime).done();
    }

    public static byte[] serverSignedBytes(byte[] th) {
        return new Enc().utf8("MLBP-4.1 SERVER_TRANSCRIPT").bytes(th).done();
    }

    public static SessionKeys deriveSessionKeys(byte[] z, byte[] clientNonce, byte[] serverNonce, byte[] th,
                                                String env, String partnerId, String sessionId, String keyId) {
        byte[] salt = sha256(new Enc().utf8("MLBP-4.1 HKDF SALT").bytes(clientNonce).bytes(serverNonce).bytes(th).done());
        byte[] info = new Enc().utf8("MLBP-4.1 SESSION KEYS").id(env).id(partnerId).id(sessionId).id(keyId)
                .bytes(th).done();
        byte[] okm = hkdfSha256(salt, z, info, 160);
        try {
            return new SessionKeys(Arrays.copyOfRange(okm, 0, 32), Arrays.copyOfRange(okm, 32, 64),
                    Arrays.copyOfRange(okm, 64, 96), Arrays.copyOfRange(okm, 96, 128), Arrays.copyOfRange(okm, 128, 160));
        } finally {
            Arrays.fill(okm, (byte) 0);
        }
    }

    public static byte[] credentialProof(byte[] clientSecret, byte[] th) {
        return hmacSha256(clientSecret, new Enc().utf8("MLBP-4.1 CLIENT CREDENTIAL PROOF").bytes(th).done());
    }

    public static byte[] clientFinish(byte[] confirmClient, byte[] th) {
        return hmacSha256(confirmClient, new Enc().utf8("MLBP-4.1 CLIENT FINISH").bytes(th).done());
    }

    public static byte[] serverFinish(byte[] confirmServer, byte[] th, byte[] clientFinish) {
        return hmacSha256(confirmServer, new Enc().utf8("MLBP-4.1 SERVER FINISH").bytes(th)
                .bytes(sha256(clientFinish)).done());
    }

    // ------------------------------------------------------------------ signatures

    /** EC keys: SHA256withECDSA (DER). RSA keys: RSASSA-PSS, SHA-256, MGF1-SHA-256, 32-byte salt. */
    public static byte[] signClientHello(PrivateKey key, byte[] data) throws GeneralSecurityException {
        Signature s = partnerSignature(key);
        s.initSign(key);
        s.update(data);
        return s.sign();
    }

    static Signature partnerSignature(Key key) throws GeneralSecurityException {
        if (key instanceof ECKey) {
            return Signature.getInstance("SHA256withECDSA");
        }
        if (key instanceof RSAKey) {
            Signature s = Signature.getInstance("RSASSA-PSS");
            s.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
            return s;
        }
        throw new GeneralSecurityException("client key must be EC or RSA, not " + key.getAlgorithm());
    }

    public static boolean verifyServer(PublicKey serverKey, byte[] th, byte[] signature) {
        try {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(serverKey);
            s.update(serverSignedBytes(th));
            return s.verify(signature);
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }

    // ------------------------------------------------------------------ X25519 (raw little-endian keys)

    public static KeyPair newX25519KeyPair() {
        try {
            return KeyPairGenerator.getInstance("X25519").generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("X25519 unavailable", e);
        }
    }

    /** Test vectors only. */
    public static PrivateKey x25519Private(byte[] raw) throws GeneralSecurityException {
        return KeyFactory.getInstance("X25519").generatePrivate(new XECPrivateKeySpec(NamedParameterSpec.X25519, raw));
    }

    public static byte[] rawPublic(PublicKey key) {
        byte[] be = ((XECPublicKey) key).getU().toByteArray();
        byte[] le = new byte[X25519_BYTES];
        for (int i = 0; i < be.length && i < X25519_BYTES; i++) {
            le[i] = be[be.length - 1 - i];
        }
        return le;
    }

    /** X25519(sk, 9). Test vectors only. */
    public static byte[] rawPublicOf(PrivateKey sk) throws GeneralSecurityException {
        byte[] base = new byte[X25519_BYTES];
        base[0] = 9;
        return agree(sk, base);
    }

    /** Rejects malformed peer keys and small-order points (all-zero secret). */
    public static byte[] agree(PrivateKey sk, byte[] peerRaw) throws GeneralSecurityException {
        if (peerRaw == null || peerRaw.length != X25519_BYTES || (peerRaw[31] & 0x80) != 0) {
            throw new GeneralSecurityException("malformed X25519 public key");
        }
        byte[] be = new byte[X25519_BYTES];
        for (int i = 0; i < X25519_BYTES; i++) {
            be[i] = peerRaw[X25519_BYTES - 1 - i];
        }
        PublicKey peer = KeyFactory.getInstance("X25519")
                .generatePublic(new XECPublicKeySpec(NamedParameterSpec.X25519, new BigInteger(1, be)));
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        ka.init(sk);
        ka.doPhase(peer, true);
        byte[] z = ka.generateSecret();
        if (MessageDigest.isEqual(z, new byte[z.length])) {
            throw new GeneralSecurityException("all-zero X25519 shared secret");
        }
        return z;
    }

    // ------------------------------------------------------------------ hash / MAC / KDF

    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static byte[] hmacSha256(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** RFC 5869 HKDF-SHA-256. */
    static byte[] hkdfSha256(byte[] salt, byte[] ikm, byte[] info, int length) {
        byte[] prk = hmacSha256(salt, ikm);
        byte[] out = new byte[length];
        byte[] t = new byte[0];
        for (int i = 1, pos = 0; pos < length; i++) {
            byte[] block = new byte[t.length + info.length + 1];
            System.arraycopy(t, 0, block, 0, t.length);
            System.arraycopy(info, 0, block, t.length, info.length);
            block[block.length - 1] = (byte) i;
            t = hmacSha256(prk, block);
            int n = Math.min(t.length, length - pos);
            System.arraycopy(t, 0, out, pos, n);
            pos += n;
        }
        Arrays.fill(prk, (byte) 0);
        return out;
    }

    /** u16 length-prefixed fields; labels are utf8, identifiers printable ASCII. */
    private static final class Enc {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream(512);

        Enc bytes(byte[] v) {
            if (v.length > 0xFFFF) {
                throw new IllegalArgumentException("field too long");
            }
            out.write(v.length >>> 8);
            out.write(v.length);
            out.writeBytes(v);
            return this;
        }

        Enc id(String v) {
            if (v == null || !ID.matcher(v).matches()) {
                throw new IllegalArgumentException("non-canonical identifier: " + v);
            }
            return bytes(v.getBytes(StandardCharsets.US_ASCII));
        }

        Enc utf8(String v) {
            return bytes(v.getBytes(StandardCharsets.UTF_8));
        }

        Enc u64(long v) {
            for (int i = 7; i >= 0; i--) {
                out.write((int) (v >>> (i * 8)));
            }
            return this;
        }

        byte[] done() {
            return out.toByteArray();
        }
    }
}
