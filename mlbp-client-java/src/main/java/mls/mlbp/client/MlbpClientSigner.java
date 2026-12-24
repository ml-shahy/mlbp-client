package mls.mlbp.client;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECKey;
import java.security.interfaces.RSAKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Objects;

/**
 * Makes the partner's ClientHello signature (spec §6.2) with the private key of the
 * MindLabs-issued client certificate. EC keys: SHA256withECDSA, DER. RSA keys:
 * RSASSA-PSS, SHA-256, MGF1-SHA-256, 32-byte salt.
 *
 * <p>The SDK uses {@link #of} by default, with the key from the PKCS12/PEM file or from a
 * {@link java.security.KeyStore} such as a PKCS#11 HSM token
 * ({@link MindLabsConfig.Builder#pkcs11}), so the key never has to leave the HSM.
 * Implement this interface yourself only when the signing key lives somewhere JCA
 * cannot reach (a cloud KMS, a signing service): mTLS still needs the key in a KeyStore.
 */
public interface MlbpClientSigner {

    /** Public key of the client certificate: decides the signature algorithm. */
    PublicKey publicKey();

    /** Signature over {@code data} in the format above. */
    byte[] sign(byte[] data) throws GeneralSecurityException;

    /**
     * JCA signer. Works for software keys and for HSM key handles that cannot be exported:
     * the algorithm comes from the certificate's public key, and JCA picks the provider
     * (e.g. SunPKCS11) that owns the key.
     */
    static MlbpClientSigner of(PrivateKey key, PublicKey certificateKey) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(certificateKey, "certificateKey");
        return new MlbpClientSigner() {
            @Override
            public PublicKey publicKey() {
                return certificateKey;
            }

            @Override
            public byte[] sign(byte[] data) throws GeneralSecurityException {
                Signature s = algorithm(certificateKey);
                s.initSign(key);
                s.update(data);
                return s.sign();
            }

            @Override
            public String toString() {
                return "MlbpClientSigner[" + certificateKey.getAlgorithm() + ", " + key.getClass().getSimpleName() + "]";
            }
        };
    }

    /** Signature object for the partner algorithm of this key's type. */
    static Signature algorithm(java.security.Key key) throws GeneralSecurityException {
        if (key instanceof ECKey || "EC".equals(key.getAlgorithm())) {
            return Signature.getInstance("SHA256withECDSA");
        }
        if (key instanceof RSAKey || "RSA".equals(key.getAlgorithm())) {
            Signature s = Signature.getInstance("RSASSA-PSS");
            s.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
            return s;
        }
        throw new GeneralSecurityException("client key must be EC or RSA, not " + key.getAlgorithm());
    }

    /** Checks a signature from {@code signer} verifies under its public key. */
    static void probe(MlbpClientSigner signer) throws GeneralSecurityException {
        byte[] data = "mindlabs key match probe".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] sig = signer.sign(data);
        Signature v = algorithm(signer.publicKey());
        v.initVerify(signer.publicKey());
        v.update(data);
        if (!v.verify(sig)) {
            throw new IllegalArgumentException("client certificate and private key do not match");
        }
    }
}
