package mls.mlbp.client.cli;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Properties;

/**
 * Where MindLabs is and how to recognise it, so the partner never types it: the defaults built
 * into the jar ({@value #DEFAULTS_RESOURCE}, if MindLabs ships one), overridden by the
 * {@value #FILE_NAME} MindLabs e-mails with the certificate. Nothing in it is secret.
 *
 * <p>Written by the server's {@code mls.bp.mlbp.pki.PartnerConnectionFile}; keep the keys in step.
 */
record ConnectionFile(String baseUrl, String environment, String kid, byte[] signingKey, byte[] trustedCa,
                      Path source) {

    static final String FILE_NAME = "mindlabs-connection.properties";
    static final String DEFAULTS_RESOURCE = "/mlbpsdk-defaults.properties";
    static final String SIGNING_KEY_FILE = "mindlabs-server-signing.pub.pem";
    static final String TRUSTED_CA_FILE = "mindlabs-server-ca.pem";

    /** @return the merged details, or null when the base URL, kid or signing key is still unknown */
    static ConnectionFile find(Path folder) throws IOException {
        Properties p = new Properties();
        try (InputStream in = ConnectionFile.class.getResourceAsStream(DEFAULTS_RESOURCE)) {
            if (in != null) {
                p.load(new java.io.InputStreamReader(in, StandardCharsets.UTF_8));
            }
        }
        Path file = folder.resolve(FILE_NAME);
        Path source = null;
        if (Files.isRegularFile(file)) {
            Properties f = new Properties();
            try (Reader r = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
                f.load(r);
            }
            p.putAll(f);
            source = file;
        }
        String base = trim(p.getProperty("base-url")), kid = trim(p.getProperty("server-signing-kid"));
        String key = trim(p.getProperty("server-signing-key"));
        if (base == null || kid == null || key == null) {
            return null;
        }
        String env = trim(p.getProperty("environment"));
        String ca = trim(p.getProperty("trusted-ca"));
        try {
            byte[] keyDer = Base64.getMimeDecoder().decode(key);
            KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(keyDer));
            byte[] caDer = ca == null ? null : Base64.getMimeDecoder().decode(ca);
            if (caDer != null) {
                CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(caDer));
            }
            String error = MlbpSdk.badBaseUrl(base);
            if (error != null) {
                throw new IllegalArgumentException("base-url " + error);
            }
            return new ConnectionFile(base.replaceAll("/+$", ""), env == null ? "production" : env, kid, keyDer,
                    caDer, source);
        } catch (IllegalArgumentException | java.security.GeneralSecurityException e) {
            throw new IllegalArgumentException((source == null ? "built-in connection details" : file)
                    + " is damaged (" + e.getMessage() + "): ask MindLabs to send it again", e);
        }
    }

    Path writeSigningKey(Path folder) throws IOException {
        return write(folder.resolve(SIGNING_KEY_FILE), "PUBLIC KEY", signingKey);
    }

    /** @return the trusted CA file, or null when the server has a public certificate (the usual case) */
    Path writeTrustedCa(Path folder) throws IOException {
        return trustedCa == null ? null : write(folder.resolve(TRUSTED_CA_FILE), "CERTIFICATE", trustedCa);
    }

    X509Certificate trustedCaCertificate() throws Exception {
        return trustedCa == null ? null : (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(trustedCa));
    }

    private static Path write(Path file, String type, byte[] der) throws IOException {
        String pem = "-----BEGIN " + type + "-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(der)
                + "\n-----END " + type + "-----\n";
        Files.writeString(file, pem, StandardCharsets.US_ASCII);
        return file;
    }

    private static String trim(String v) {
        return v == null || v.isBlank() ? null : v.strip();
    }
}
