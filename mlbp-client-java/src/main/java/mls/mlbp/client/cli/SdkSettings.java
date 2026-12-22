package mls.mlbp.client.cli;

import mls.mlbp.client.MindLabsConfig;

import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Enumeration;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;

/**
 * {@code mlbpsdk.properties}: everything the CLI needs except the API password, which is always
 * asked. Relative paths are relative to the file's directory. Secrets may live in the file
 * (written with mode 0600) or in environment variables, which win.
 */
final class SdkSettings {

    static final String FILE_NAME = "mlbpsdk.properties";
    static final String ENV_FILE = "MLBPSDK_CONFIG";
    static final String ENV_SECRET = "MINDLABS_CLIENT_SECRET";
    static final String ENV_P12_PASSWORD = "MINDLABS_P12_PASSWORD";

    static final String BASE_URL = "base-url";
    static final String ENVIRONMENT = "environment";
    static final String PARTNER_ID = "partner-id";
    static final String CERTIFICATE = "certificate";
    static final String PRIVATE_KEY = "private-key";
    static final String P12 = "p12";
    static final String P12_PASSWORD = "p12-password";
    static final String TRUSTED_CA = "trusted-ca";
    static final String SERVER_KID = "server-signing-kid";
    static final String SERVER_KEY = "server-signing-key";
    static final String CLIENT_SECRET = "client-secret";

    private static final String[][] LAYOUT = {
            {"# MindLabs MLBP SDK settings. Written by: mlbpsdk --setup"},
            {"# Keep this file private (mode 0600). Environment variables " + ENV_SECRET + " and"},
            {"# " + ENV_P12_PASSWORD + " override the secrets below."},
            {""},
            {"# Endpoint", BASE_URL, ENVIRONMENT, PARTNER_ID},
            {"# Your client certificate: PEM certificate + PKCS#8 key, or a PKCS#12 bundle",
                    CERTIFICATE, PRIVATE_KEY, P12, P12_PASSWORD},
            {"# CA of the server's TLS certificate; empty = the Java default trust store", TRUSTED_CA},
            {"# MindLabs server signing key (pinned)", SERVER_KID, SERVER_KEY},
            {"# Client secret from the MindLabs BP admin", CLIENT_SECRET},
    };

    private final Path file;
    private final Properties props;
    private final Map<String, String> env;

    SdkSettings(Path file, Properties props, Map<String, String> env) {
        this.file = file.toAbsolutePath().normalize();
        this.props = props;
        this.env = env;
    }

    /**
     * Where the settings are: {@code --config}, then $MLBPSDK_CONFIG, then ./mlbpsdk.properties, then
     * ~/.mlbpsdk/mlbpsdk.properties. When none exists, the first candidate that applies (for --setup).
     */
    static Path locate(String explicit, Map<String, String> env, Path workDir, Path home) {
        if (explicit != null && !explicit.isBlank()) {
            return Path.of(explicit);
        }
        if (env.get(ENV_FILE) != null && !env.get(ENV_FILE).isBlank()) {
            return Path.of(env.get(ENV_FILE));
        }
        Path local = workDir.resolve(FILE_NAME);
        Path user = home.resolve(".mlbpsdk").resolve(FILE_NAME);
        return Files.exists(local) || !Files.exists(user) ? local : user;
    }

    static SdkSettings load(Path file, Map<String, String> env) throws IOException {
        Properties p = new Properties();
        try (Reader r = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            p.load(r);
        }
        return new SdkSettings(file, p, env);
    }

    static SdkSettings empty(Path file, Map<String, String> env) {
        return new SdkSettings(file, new Properties(), env);
    }

    Path file() {
        return file;
    }

    String get(String key) {
        String v = props.getProperty(key);
        return v == null || v.isBlank() ? null : v.strip();
    }

    void set(String key, String value) {
        if (value == null || value.isBlank()) {
            props.remove(key);
        } else {
            props.setProperty(key, value.strip());
        }
    }

    Path path(String key) {
        String v = get(key);
        return v == null ? null : file.getParent().resolve(expandHome(v)).normalize();
    }

    static String expandHome(String v) {
        return v.equals("~") || v.startsWith("~/")
                ? System.getProperty("user.home") + v.substring(1) : v;
    }

    boolean usesP12() {
        return get(P12) != null;
    }

    /** From $MINDLABS_CLIENT_SECRET, else the file; null if neither. */
    String clientSecret() {
        String e = env.get(ENV_SECRET);
        return e != null && !e.isBlank() ? e.strip() : get(CLIENT_SECRET);
    }

    char[] p12Password() {
        String e = env.get(ENV_P12_PASSWORD);
        String v = e != null && !e.isEmpty() ? e : props.getProperty(P12_PASSWORD);
        return v == null ? null : v.toCharArray();
    }

    /** The non-secret settings that must be present; returns the first missing key, or null. */
    String firstMissing() {
        for (String k : new String[]{BASE_URL, ENVIRONMENT, PARTNER_ID, SERVER_KID, SERVER_KEY}) {
            if (get(k) == null) {
                return k;
            }
        }
        if (!usesP12() && (get(CERTIFICATE) == null || get(PRIVATE_KEY) == null)) {
            return get(CERTIFICATE) == null ? CERTIFICATE : PRIVATE_KEY;
        }
        return null;
    }

    /** The client certificate itself (for display and checks; the SDK loads it again). */
    X509Certificate certificate(char[] p12Password) throws Exception {
        if (usesP12()) {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(path(P12))) {
                ks.load(in, p12Password);
            }
            for (Enumeration<String> e = ks.aliases(); e.hasMoreElements(); ) {
                String a = e.nextElement();
                if (ks.isKeyEntry(a) && ks.getCertificate(a) instanceof X509Certificate c) {
                    return c;
                }
            }
            throw new IllegalArgumentException(path(P12) + " holds no certificate with a private key");
        }
        return readCertificate(path(CERTIFICATE));
    }

    static X509Certificate readCertificate(Path pem) throws Exception {
        try (InputStream in = Files.newInputStream(pem)) {
            for (Certificate c : CertificateFactory.getInstance("X.509").generateCertificates(in)) {
                if (c instanceof X509Certificate x) {
                    return x;
                }
            }
        }
        throw new IllegalArgumentException("no certificate in " + pem);
    }

    MindLabsConfig build(String clientSecret, char[] p12Password) throws IOException {
        MindLabsConfig.Builder b = MindLabsConfig.builder()
                .baseUrl(get(BASE_URL))
                .environment(get(ENVIRONMENT) == null ? null : get(ENVIRONMENT).toLowerCase(Locale.ROOT))
                .partnerId(get(PARTNER_ID))
                .clientSecret(clientSecret)
                .serverSigningKey(get(SERVER_KID), Files.readString(path(SERVER_KEY), StandardCharsets.US_ASCII));
        if (usesP12()) {
            b.clientCertificateP12(path(P12), p12Password);
        } else {
            b.clientCertificatePem(path(CERTIFICATE), path(PRIVATE_KEY));
        }
        if (get(TRUSTED_CA) != null) {
            b.trustedCaPem(path(TRUSTED_CA));
        }
        return b.build();
    }

    /** Writes the file atomically with mode 0600 (owner only) where the file system allows. */
    void save() throws IOException {
        StringBuilder sb = new StringBuilder();
        for (String[] group : LAYOUT) {
            sb.append(group[0]).append('\n');
            for (int i = 1; i < group.length; i++) {
                String v = get(group[i]);
                if (v != null) {
                    sb.append(group[i]).append('=').append(escape(v)).append('\n');
                }
            }
            if (group.length > 1) {
                sb.append('\n');
            }
        }
        Path dir = file.getParent();
        Files.createDirectories(dir);
        boolean posix = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
        Path tmp = posix
                ? Files.createTempFile(dir, ".mlbpsdk", ".tmp",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
                : Files.createTempFile(dir, ".mlbpsdk", ".tmp");
        try {
            Files.writeString(tmp, sb, StandardCharsets.UTF_8);
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    /** Properties escaping for values: backslashes (Windows paths) and a leading space. */
    private static String escape(String v) {
        String s = v.replace("\\", "\\\\");
        return s.startsWith(" ") ? "\\" + s : s;
    }
}
