package mls.mlbp.client;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.regex.Pattern;

/**
 * MLBP-4.1 wire primitives: canonical AAD and AES-256-GCM.
 * Must stay byte-identical to the server's {@code AadBuilder} (see test-vectors/).
 */
public final class MlbpCrypto {

    public static final String VERSION = "MLBP-4.1";
    public static final String C2S = "C2S";
    public static final String S2C = "S2C";
    public static final int NONCE_BYTES = 12;
    public static final int TAG_BYTES = 16;

    private static final Pattern ID = Pattern.compile("[\\x21-\\x7E]{1,512}");
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64D = Base64.getUrlDecoder();

    private MlbpCrypto() {
    }

    /** Everything the AAD binds besides message id, timestamp and (responses) status. */
    public record AadContext(String environment, String partnerId, String sessionId, String keyId,
                             String httpMethod, String externalPath) {
    }

    public record Sealed(byte[] ciphertext, byte[] tag) {
    }

    public static byte[] requestAad(AadContext c, String messageId, long timestampMillis) {
        return base(c, C2S, messageId, timestampMillis).toByteArray();
    }

    public static byte[] responseAad(AadContext c, String messageId, long timestampMillis,
                                     int httpStatus, String responseToMessageId) {
        Encoder e = base(c, S2C, messageId, timestampMillis);
        e.u16(httpStatus);
        e.id(responseToMessageId);
        return e.toByteArray();
    }

    private static Encoder base(AadContext c, String direction, String messageId, long ts) {
        Encoder e = new Encoder();
        e.id(VERSION);
        e.id(c.environment());
        e.id(direction);
        e.id(c.partnerId());
        e.id(c.sessionId());
        e.id(c.keyId());
        e.id(c.httpMethod());
        e.id(c.externalPath());
        e.id(messageId);
        e.u64(ts);
        return e;
    }

    public static byte[] newNonce() {
        byte[] n = new byte[NONCE_BYTES];
        RANDOM.nextBytes(n);
        return n;
    }

    public static Sealed encrypt(SecretKey key, byte[] nonce, byte[] aad, byte[] plaintext)
            throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BYTES * 8, nonce));
        c.updateAAD(aad);
        byte[] out = c.doFinal(plaintext);
        return new Sealed(Arrays.copyOf(out, out.length - TAG_BYTES),
                Arrays.copyOfRange(out, out.length - TAG_BYTES, out.length));
    }

    /** @throws javax.crypto.AEADBadTagException if anything bound by the tag was altered */
    public static byte[] decrypt(SecretKey key, byte[] nonce, byte[] aad, byte[] ciphertext, byte[] tag)
            throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BYTES * 8, nonce));
        c.updateAAD(aad);
        byte[] in = new byte[ciphertext.length + tag.length];
        System.arraycopy(ciphertext, 0, in, 0, ciphertext.length);
        System.arraycopy(tag, 0, in, ciphertext.length, tag.length);
        return c.doFinal(in);
    }

    public static String b64(byte[] b) {
        return B64.encodeToString(b);
    }

    /** Strict: unpadded base64url only. */
    public static byte[] unb64(String s) {
        if (s == null || s.indexOf('=') >= 0) {
            throw new IllegalArgumentException("expected unpadded base64url");
        }
        return B64D.decode(s);
    }

    /** uint16 length-prefixed identifiers, big-endian fixed-width integers. */
    static final class Encoder {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream(256);

        void id(String v) {
            if (v == null || !ID.matcher(v).matches()) {
                throw new IllegalArgumentException("non-canonical AAD field: " + v);
            }
            byte[] b = v.getBytes(StandardCharsets.US_ASCII);
            u16(b.length);
            out.writeBytes(b);
        }

        void u16(int v) {
            if (v < 0 || v > 0xFFFF) {
                throw new IllegalArgumentException("u16 out of range");
            }
            out.write(v >>> 8);
            out.write(v);
        }

        void u64(long v) {
            for (int i = 7; i >= 0; i--) {
                out.write((int) (v >>> (i * 8)));
            }
        }

        byte[] toByteArray() {
            return out.toByteArray();
        }
    }
}
