package mls.mlbp.client;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.util.Base64;

/**
 * An established MLBP session: the result of the handshake.
 *
 * @param accessToken short-lived, certificate-bound bearer token
 * @param c2sKey      encrypts requests only
 * @param s2cKey      decrypts responses only
 */
public record MlbpSession(String partnerId, String sessionId, String keyId, String accessToken,
                          SecretKey c2sKey, SecretKey s2cKey) {

    public static MlbpSession of(String partnerId, String sessionId, String keyId, String accessToken,
                                 String c2sKeyBase64Url, String s2cKeyBase64Url) {
        return new MlbpSession(partnerId, sessionId, keyId, accessToken,
                aes(c2sKeyBase64Url, "c2s"), aes(s2cKeyBase64Url, "s2c"));
    }

    private static SecretKey aes(String b64, String name) {
        if (b64 == null) {
            throw new IllegalArgumentException(name + " key is required");
        }
        byte[] raw = Base64.getUrlDecoder().decode(b64);
        if (raw.length != 32) {
            throw new IllegalArgumentException(name + " key must be 32 bytes");
        }
        return new SecretKeySpec(raw, "AES");
    }

    @Override
    public String toString() {
        return "MlbpSession[partnerId=" + partnerId + ", sessionId=" + sessionId + ", keyId=" + keyId + "]";
    }
}
