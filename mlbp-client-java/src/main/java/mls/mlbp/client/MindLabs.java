package mls.mlbp.client;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.util.Base64;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * MindLabs Business Partner SDK.
 *
 * <pre>{@code
 * // 1. Once: key + certificate request file. Send ONLY the .csr to the MindLabs BP admin.
 * MindLabs.CrfRequest crf = MindLabs.createCrfRequest(Path.of("mindlabs-cert"), "Acme Telecom", "ops@acme.example");
 *
 * // 2. With the certificate the admin e-mails back, the client secret and the server key:
 * try (MindLabsTransactionUnit unit = MindLabs.connect(config, "acme-api", password)) {
 *     unit.balance();
 *     unit.recharge("0790000000", new BigDecimal("100"));
 * }
 * }</pre>
 */
public final class MindLabs {

    private static final Pattern EMAIL = Pattern.compile("[^@\\s]+@[^@\\s]+\\.[^@\\s]+");

    private MindLabs() {
    }

    /**
     * mTLS + MLBP-4.1 handshake + encrypted login. The password array is copied; clear yours after.
     *
     * @throws MindLabsLoginException username / API password rejected
     * @throws MlbpException.Security the server could not prove it is MindLabs (wrong pinned key, MITM)
     */
    public static MindLabsTransactionUnit connect(MindLabsConfig config, String username, char[] password) {
        return connect(config, username, password, ProgressListener.NONE);
    }

    /**
     * Same as {@link #connect(MindLabsConfig, String, char[])}, reporting each step of the first
     * handshake and login to {@code progress} (on the calling thread). Later automatic renewals
     * are not reported.
     */
    public static MindLabsTransactionUnit connect(MindLabsConfig config, String username, char[] password,
                                                  ProgressListener progress) {
        return connect(config, username, password, null, Clock.systemUTC(), progress);
    }

    static MindLabsTransactionUnit connect(MindLabsConfig config, String username, char[] password,
                                           HttpClient http, Clock clock) {
        return connect(config, username, password, http, clock, ProgressListener.NONE);
    }

    static MindLabsTransactionUnit connect(MindLabsConfig config, String username, char[] password,
                                           HttpClient http, Clock clock, ProgressListener progress) {
        Objects.requireNonNull(config, "config");
        if (username == null || username.isBlank() || password == null || password.length == 0) {
            throw new IllegalArgumentException("username and password are required");
        }
        HandshakeSessionProvider sessions = new HandshakeSessionProvider(config, username, password);
        MlbpClient client = new MlbpClient(config.clientConfig(), sessions, http, clock);
        sessions.bind(client);
        sessions.progress(progress == null ? ProgressListener.NONE : progress);
        try {
            sessions.current(); // connect + log in now, so bad credentials fail here
        } finally {
            sessions.progress(ProgressListener.NONE);
        }
        return new MindLabsTransactionUnit(client, sessions);
    }

    // ------------------------------------------------------------------ progress

    /** The steps of the handshake and login, in order. */
    public enum Step {
        EPHEMERAL_KEY("Generating ephemeral X25519 key pair"),
        SIGN_HELLO("Signing ClientHello with certificate key"),
        SERVER_HELLO("Exchanging hello with MindLabs"),
        VERIFY_SERVER("Verifying server identity"),
        DERIVE_KEYS("Deriving AES-256-GCM session keys"),
        CLIENT_SECRET("Proving client secret"),
        SERVER_FINISH("Verifying server finish"),
        LOGIN("Logging in");

        private final String label;

        Step(String label) {
            this.label = label;
        }

        /** Human-readable description, e.g. "Verifying server identity". */
        public String label() {
            return label;
        }
    }

    /**
     * Receives {@link Step} events during {@link #connect}. Each {@code started} is followed by
     * {@code done}, unless the step fails: then connect throws and no {@code done} comes.
     */
    public interface ProgressListener {
        ProgressListener NONE = new ProgressListener() {
            @Override
            public void started(Step step) {
            }

            @Override
            public void done(Step step, String detail) {
            }
        };

        void started(Step step);

        /** @param detail short extra information (e.g. the pinned key id), or null */
        void done(Step step, String detail);
    }

    // ------------------------------------------------------------------ CRF (certificate request file)

    /**
     * @param keyFile your private key (PKCS#8 PEM, mode 0600): keep it, never send it
     * @param csrFile the certificate request (PKCS#10 PEM): send this to MindLabs
     */
    public record CrfRequest(Path keyFile, Path csrFile, String csrPem) {
    }

    public static CrfRequest createCrfRequest(Path dir, String companyName, String email) {
        return createCrfRequest(dir, companyName, email, null, null, "client");
    }

    /**
     * Creates an EC P-256 key and a PKCS#10 request in {@code dir}: {@code <name>.key} (0600)
     * and {@code <name>.csr}. Never overwrites. The e-mail goes into subjectAltName; the
     * issued certificate is e-mailed there.
     *
     * @param commonName defaults to companyName
     * @param country    optional ISO 3166 two-letter code
     */
    public static CrfRequest createCrfRequest(Path dir, String companyName, String email, String commonName,
                                              String country, String name) {
        if (companyName == null || companyName.isBlank() || companyName.length() > 64) {
            throw new IllegalArgumentException("companyName is required (max 64 chars)");
        }
        if (email == null || !EMAIL.matcher(email).matches() || !StandardCharsets.US_ASCII.newEncoder().canEncode(email)) {
            throw new IllegalArgumentException("a valid ASCII e-mail address is required");
        }
        if (country != null && !country.matches("[A-Z]{2}")) {
            throw new IllegalArgumentException("country must be a two-letter code");
        }
        if (name == null || !name.matches("[A-Za-z0-9._-]{1,64}")) {
            throw new IllegalArgumentException("bad file name");
        }
        try {
            Files.createDirectories(dir);
            Path keyFile = dir.resolve(name + ".key"), csrFile = dir.resolve(name + ".csr");
            for (Path p : new Path[]{keyFile, csrFile}) {
                if (Files.exists(p)) {
                    throw new FileAlreadyExistsException(p + " exists; refusing to overwrite a key or request");
                }
            }
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair kp = g.generateKeyPair();
            byte[] csr = Der.csr(kp, commonName == null ? companyName : commonName, companyName, country, email);
            String csrPem = pem("CERTIFICATE REQUEST", csr);
            writePrivate(keyFile, pem("PRIVATE KEY", kp.getPrivate().getEncoded()).getBytes(StandardCharsets.US_ASCII));
            Files.writeString(csrFile, csrPem, StandardCharsets.US_ASCII, StandardOpenOption.CREATE_NEW);
            return new CrfRequest(keyFile, csrFile, csrPem);
        } catch (IOException e) {
            throw new IllegalStateException("could not write CRF files: " + e.getMessage(), e);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("could not create key / request", e);
        }
    }

    private static void writePrivate(Path file, byte[] content) throws IOException {
        boolean posix = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
        FileAttribute<?>[] attrs = posix
                ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))}
                : new FileAttribute<?>[0];
        Files.createFile(file, attrs);
        try (OutputStream out = Files.newOutputStream(file, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
            out.write(content);
        }
    }

    private static String pem(String type, byte[] der) {
        return "-----BEGIN " + type + "-----\n"
                + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(der)
                + "\n-----END " + type + "-----\n";
    }

    /** Minimal DER writer for a PKCS#10 request (RFC 2986); avoids a BouncyCastle dependency. */
    static final class Der {
        private static final String OID_CN = "2.5.4.3", OID_O = "2.5.4.10", OID_C = "2.5.4.6";
        private static final String OID_EXT_REQ = "1.2.840.113549.1.9.14", OID_SAN = "2.5.29.17";
        private static final String OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2";

        static byte[] csr(KeyPair kp, String cn, String org, String country, String email)
                throws GeneralSecurityException {
            byte[] name = country == null
                    ? seq(rdn(OID_CN, utf8(cn)), rdn(OID_O, utf8(org)))
                    : seq(rdn(OID_C, tlv(0x13, country.getBytes(StandardCharsets.US_ASCII))),
                    rdn(OID_O, utf8(org)), rdn(OID_CN, utf8(cn)));
            byte[] san = seq(tlv(0x81, email.getBytes(StandardCharsets.US_ASCII)));     // [1] rfc822Name
            byte[] extensions = seq(seq(oid(OID_SAN), tlv(0x04, san)));
            byte[] attributes = tlv(0xA0, seq(oid(OID_EXT_REQ), tlv(0x31, extensions)));  // [0] SET OF Attribute
            byte[] info = seq(tlv(0x02, new byte[]{0}), name, kp.getPublic().getEncoded(), attributes);
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initSign(kp.getPrivate());
            s.update(info);
            byte[] sig = s.sign();
            byte[] bits = new byte[sig.length + 1];
            System.arraycopy(sig, 0, bits, 1, sig.length);
            return seq(info, seq(oid(OID_ECDSA_SHA256)), tlv(0x03, bits));
        }

        private static byte[] rdn(String oid, byte[] value) {
            return tlv(0x31, seq(oid(oid), value));
        }

        private static byte[] utf8(String v) {
            return tlv(0x0C, v.getBytes(StandardCharsets.UTF_8));
        }

        static byte[] oid(String dotted) {
            String[] p = dotted.split("\\.");
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            base128(out, new BigInteger(p[0]).multiply(BigInteger.valueOf(40)).add(new BigInteger(p[1])));
            for (int i = 2; i < p.length; i++) {
                base128(out, new BigInteger(p[i]));
            }
            return tlv(0x06, out.toByteArray());
        }

        private static void base128(ByteArrayOutputStream out, BigInteger v) {
            int groups = Math.max(1, (v.bitLength() + 6) / 7);
            for (int g = groups - 1; g >= 0; g--) {
                int b = v.shiftRight(g * 7).intValue() & 0x7F;
                out.write(g == 0 ? b : b | 0x80);
            }
        }

        static byte[] seq(byte[]... parts) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            for (byte[] p : parts) {
                out.writeBytes(p);
            }
            return tlv(0x30, out.toByteArray());
        }

        static byte[] tlv(int tag, byte[] value) {
            ByteArrayOutputStream out = new ByteArrayOutputStream(value.length + 6);
            out.write(tag);
            int n = value.length;
            if (n < 0x80) {
                out.write(n);
            } else if (n <= 0xFF) {
                out.write(0x81);
                out.write(n);
            } else if (n <= 0xFFFF) {
                out.write(0x82);
                out.write(n >>> 8);
                out.write(n);
            } else {
                throw new IllegalArgumentException("DER value too long");
            }
            out.writeBytes(value);
            return out.toByteArray();
        }
    }
}
