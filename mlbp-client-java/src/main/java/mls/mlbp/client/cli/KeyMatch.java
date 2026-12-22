package mls.mlbp.client.cli;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;

/** Does a PKCS#8 PEM private key belong to a certificate? (sign with one, verify with the other) */
final class KeyMatch {

    private KeyMatch() {
    }

    static boolean matches(Path keyPem, X509Certificate cert) {
        try {
            String text = Files.readString(keyPem, StandardCharsets.US_ASCII);
            int from = text.indexOf("-----BEGIN PRIVATE KEY-----"), to = text.indexOf("-----END PRIVATE KEY-----");
            if (from < 0 || to < 0) {
                return false;
            }
            byte[] der = Base64.getMimeDecoder().decode(text.substring(from + 27, to));
            String alg = cert.getPublicKey().getAlgorithm();
            PrivateKey key = KeyFactory.getInstance(alg).generatePrivate(new PKCS8EncodedKeySpec(der));
            String sigAlg = "EC".equals(alg) ? "SHA256withECDSA" : "SHA256withRSA";
            byte[] probe = "mlbpsdk key match".getBytes(StandardCharsets.US_ASCII);
            Signature s = Signature.getInstance(sigAlg);
            s.initSign(key);
            s.update(probe);
            byte[] sig = s.sign();
            Signature v = Signature.getInstance(sigAlg);
            v.initVerify(cert.getPublicKey());
            v.update(probe);
            return v.verify(sig);
        } catch (Exception e) {
            return false;
        }
    }
}
