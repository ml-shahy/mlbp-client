package mls.mlbp.client.cli;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.io.StringReader;
import java.net.ConnectException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Map;
import java.util.Set;
import javax.net.ssl.SSLHandshakeException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MlbpSdkCliTest {

    @TempDir
    Path dir;

    private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();

    private MlbpSdk sdk(String input) {
        Term term = new Term(new StringReader(input), new PrintStream(bytes, true, StandardCharsets.UTF_8),
                null, false, 0);
        return new MlbpSdk(term, Map.of(), dir, dir.resolve("home"));
    }

    private String out() {
        return bytes.toString(StandardCharsets.UTF_8);
    }

    // ------------------------------------------------------------------ arguments

    @Test
    void parsesTheDocumentedForms() throws Exception {
        assertThat(MlbpSdk.parse(new String[]{"--csr"}).mode()).isEqualTo(MlbpSdk.Mode.CSR);
        assertThat(MlbpSdk.parse(new String[]{"--setup"}).mode()).isEqualTo(MlbpSdk.Mode.SETUP);
        assertThat(MlbpSdk.parse(new String[]{}).mode()).isEqualTo(MlbpSdk.Mode.HELP);

        MlbpSdk.Options o = MlbpSdk.parse(new String[]{"--userName=acme.ops", "--config=x.properties", "--verbose"});
        assertThat(o.mode()).isEqualTo(MlbpSdk.Mode.LOGIN);
        assertThat(o.userName()).isEqualTo("acme.ops");
        assertThat(o.config()).isEqualTo("x.properties");
        assertThat(o.verbose()).isTrue();

        assertThat(MlbpSdk.parse(new String[]{"-u", "ops"}).userName()).isEqualTo("ops");
    }

    @Test
    void rejectsUnknownAndConflictingOptions() {
        assertThatThrownBy(() -> MlbpSdk.parse(new String[]{"--bogus"}))
                .isInstanceOf(MlbpSdk.UsageException.class);
        assertThatThrownBy(() -> MlbpSdk.parse(new String[]{"--csr", "--setup"}))
                .isInstanceOf(MlbpSdk.UsageException.class);
    }

    @Test
    void unknownOptionExitsWithUsageCode() {
        assertThat(sdk("").run(new String[]{"--bogus"})).isEqualTo(2);
    }

    // ------------------------------------------------------------------ csr

    @Test
    void csrAsksOnlyCompanyAndEmailAndPreparesTheEmail() throws Exception {
        int code = sdk("Acme Trading LLC\nops@acme.example\n").run(new String[]{"--csr"});

        assertThat(code).as(out()).isZero();
        Path key = dir.resolve("mindlabs-cert/client.key");
        Path csr = dir.resolve("mindlabs-cert/client.csr");
        assertThat(key).exists();
        assertThat(csr).exists();
        if (Files.getFileStore(key).supportsFileAttributeView("posix")) {
            assertThat(Files.getPosixFilePermissions(key))
                    .containsExactlyInAnyOrder(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);
        }
        assertThat(Files.readString(csr)).startsWith("-----BEGIN CERTIFICATE REQUEST-----");
        String subject = opensslSubject(csr);
        if (subject != null) {
            assertThat(subject).contains("Acme Trading LLC");
        }
        assertThat(out())
                .contains("To:       " + MlbpSdk.SUPPORT_EMAIL)
                .contains("Subject:  Certificate request - Acme Trading LLC")
                .contains("copy from here")
                .contains("BEGIN CERTIFICATE REQUEST")
                .doesNotContain("PRIVATE KEY-----");
        String mail = Files.readString(dir.resolve("mindlabs-cert/client-email-to-mindlabs.txt"));
        assertThat(mail).startsWith("To: " + MlbpSdk.SUPPORT_EMAIL).contains(Files.readString(csr).strip());
    }

    @Test
    void csrNeverOverwritesAnExistingKey() throws Exception {
        Files.createDirectories(dir.resolve("mindlabs-cert"));
        Files.writeString(dir.resolve("mindlabs-cert/client.key"), "keep me");

        assertThat(sdk("Acme\nops@acme.example\n").run(new String[]{"--csr"})).as(out()).isZero();
        assertThat(Files.readString(dir.resolve("mindlabs-cert/client.key"))).isEqualTo("keep me");
        assertThat(dir.resolve("mindlabs-cert/client-2.key")).exists();
    }

    @Test
    void advancedCsrAsksEveryDetail() throws Exception {
        String answers = String.join("\n", "Acme", "ops@acme.example", "Acme API", "AFG", "af", "certs", "partner")
                + "\n";
        assertThat(sdk(answers).run(new String[]{"--csr", "--advanced"})).as(out()).isZero();
        assertThat(dir.resolve("certs/partner.key")).exists();
        assertThat(out()).contains("two letters").contains("Public key SHA-256");
        String subject = opensslSubject(dir.resolve("certs/partner.csr"));
        if (subject != null) {
            assertThat(subject).contains("Acme API").contains("AF");
        }
    }

    @Test
    void invalidAnswersAreAskedAgain() {
        sdk("Acme\nnot-an-email\nops@acme.example\n").run(new String[]{"--csr"});
        assertThat(out()).contains("please enter a valid e-mail address");
    }

    @Test
    void endOfInputIsReportedNotThrown() {
        assertThat(sdk("Acme\n").run(new String[]{"--csr"})).isEqualTo(1);
        assertThat(out()).contains("input ended");
    }

    /** Verifies the CSR signature and prints its subject with openssl, or null if openssl is not installed. */
    private static String opensslSubject(Path csr) throws Exception {
        Process p;
        try {
            p = new ProcessBuilder("openssl", "req", "-in", csr.toString(), "-noout", "-verify", "-subject")
                    .redirectErrorStream(true).start();
        } catch (java.io.IOException noOpenssl) {
            return null;
        }
        String text = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertThat(p.waitFor()).as(text).isZero();
        return text;
    }

    // ------------------------------------------------------------------ setup

    private static final String SECRET = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    private Path mindlabsFiles(boolean withKey, boolean withConnection) throws Exception {
        Path folder = Files.createDirectories(dir.resolve("mindlabs-cert"));
        // a partner certificate like the ones MindLabs issues (not a CA, CN=mlbp-agent-<n>)
        Path p12 = dir.resolve("gen.p12");
        String keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        Process kt = new ProcessBuilder(keytool, "-genkeypair", "-keystore", p12.toString(), "-storetype", "PKCS12",
                "-storepass", "changeit", "-alias", "c", "-keyalg", "EC", "-groupname", "secp256r1",
                "-dname", "CN=mlbp-agent-1010001064, O=Acme", "-validity", "30").redirectErrorStream(true).start();
        String ktOut = new String(kt.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertThat(kt.waitFor()).as(ktOut).isZero();
        java.security.KeyStore ks = java.security.KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(p12)) {
            ks.load(in, "changeit".toCharArray());
        }
        Files.delete(p12);
        var enc = java.util.Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII));
        Files.writeString(folder.resolve("mlbp-client-1010001064-1.crt.pem"), "-----BEGIN CERTIFICATE-----\n"
                + enc.encodeToString(ks.getCertificate("c").getEncoded()) + "\n-----END CERTIFICATE-----\n");
        Files.copy(resource("client.crt"), folder.resolve("mlbp-issuing-ca.pem"));   // a CA: must be skipped
        if (withKey) {
            Files.copy(resource("client.key"), folder.resolve("old-other.key"));    // not the matching key
            Files.writeString(folder.resolve("client.key"), "-----BEGIN PRIVATE KEY-----\n"
                    + enc.encodeToString(ks.getKey("c", "changeit".toCharArray()).getEncoded())
                    + "\n-----END PRIVATE KEY-----\n");
        }
        if (withConnection) {
            String pem = Files.readString(resource("server-signing.pub.pem"));
            String b64 = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
            Files.writeString(folder.resolve(ConnectionFile.FILE_NAME), "base-url=https://mlbp.example.com\n"
                    + "environment=sandbox\nserver-signing-kid=bp-hs-test\nserver-signing-key=" + b64 + "\n");
        }
        return folder;
    }

    private static Path resource(String name) throws Exception {
        return Path.of(MlbpSdkCliTest.class.getResource("/mindlabs/" + name).toURI());
    }

    @Test
    void setupFindsEverythingAndAsksOnlyForTheSecretCode() throws Exception {
        mindlabsFiles(true, true);
        // folder (default), secret code: the agent number comes from the certificate
        int code = sdk("\n" + SECRET + "\n").run(new String[]{"--setup"});

        assertThat(code).as(out()).isZero();
        assertThat(out()).contains("This computer is set up");
        SdkSettings s = SdkSettings.load(dir.resolve(SdkSettings.FILE_NAME), Map.of());
        assertThat(s.get(SdkSettings.PARTNER_ID)).isEqualTo("agent-1010001064");
        assertThat(s.get(SdkSettings.BASE_URL)).isEqualTo("https://mlbp.example.com");
        assertThat(s.get(SdkSettings.SERVER_KID)).isEqualTo("bp-hs-test");
        assertThat(s.get(SdkSettings.CLIENT_SECRET)).isEqualTo(SECRET);
        assertThat(s.path(SdkSettings.PRIVATE_KEY).getFileName().toString()).isEqualTo("client.key");
        assertThat(s.path(SdkSettings.SERVER_KEY)).exists();
        assertThat(s.get(SdkSettings.TRUSTED_CA)).isNull();
    }

    @Test
    void setupExplainsAMissingConnectionFileInPlainWords() throws Exception {
        mindlabsFiles(true, false);
        assertThat(sdk("\n").run(new String[]{"--setup"})).isEqualTo(1);
        assertThat(out()).contains("The file " + ConnectionFile.FILE_NAME + " is missing")
                .doesNotContain("--verbose");
    }

    @Test
    void setupExplainsAMissingPrivateKeyInPlainWords() throws Exception {
        mindlabsFiles(false, true);
        assertThat(sdk("\n").run(new String[]{"--setup"})).isEqualTo(1);
        assertThat(out()).contains("Your private key is missing");
    }

    @Test
    void wrongSecretCodeIsAskedAgain() throws Exception {
        mindlabsFiles(true, true);
        assertThat(sdk("\nnot-the-code\n" + SECRET + "\n").run(new String[]{"--setup"}))
                .as(out()).isZero();
        assertThat(out()).contains("that is not the code MindLabs sent");
    }

    // ------------------------------------------------------------------ login

    @Test
    void firstLoginOnANewComputerStartsSetup() {
        assertThat(sdk("").run(new String[]{"--userName=ops"})).isEqualTo(1);
        assertThat(out()).contains("not set up yet").contains("Folder with the files from MindLabs");
    }

    @Test
    void loginWithAMissingConfigFileSaysSo() {
        assertThat(sdk("pw\n").run(new String[]{"--userName=ops", "--config=" + dir.resolve("nope.properties")}))
                .isEqualTo(1);
        assertThat(out()).contains("No settings found");
    }

    // ------------------------------------------------------------------ settings

    @Test
    void settingsRoundTripAndArePrivate() throws Exception {
        Path file = dir.resolve(SdkSettings.FILE_NAME);
        SdkSettings s = SdkSettings.empty(file, Map.of());
        s.set(SdkSettings.BASE_URL, "https://mlbp.example.com");
        s.set(SdkSettings.SERVER_KID, "bp-hs-1");
        s.set(SdkSettings.CLIENT_SECRET, "abc");
        s.save();

        SdkSettings back = SdkSettings.load(file, Map.of());
        assertThat(back.get(SdkSettings.BASE_URL)).isEqualTo("https://mlbp.example.com");
        assertThat(back.get(SdkSettings.SERVER_KID)).isEqualTo("bp-hs-1");
        if (Files.getFileStore(file).supportsFileAttributeView("posix")) {
            assertThat(Files.getPosixFilePermissions(file))
                    .isEqualTo(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
        }
    }

    @Test
    void secretShapeIsChecked() {
        assertThat(MlbpSdk.badSecret("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")).isNull();
        assertThat(MlbpSdk.badSecret("short")).isNotNull();
    }

    // ------------------------------------------------------------------ formatting

    @Test
    void formatsAmountsAndTimes() {
        assertThat(MlbpSdk.money("1254300.75")).isEqualTo("1,254,300.75");
        assertThat(MlbpSdk.timestamp("2026-12-20T23:05:53.123456789")).isEqualTo("2026-12-20 23:05:53");
        assertThat(MlbpSdk.timestamp("not a time")).isEqualTo("not a time");
    }

    // ------------------------------------------------------------------ diagnosis

    @Test
    void failuresAreExplainedInPlainWords() {
        assertThat(Diagnosis.explain(Diagnosis.Phase.TLS, new ConnectException("Connection refused")).hints())
                .anyMatch(h -> h.contains("server may be down"));
        assertThat(Diagnosis.explain(Diagnosis.Phase.DNS, new UnknownHostException("mlbp.invalid")).title())
                .contains("Cannot find host");
        assertThat(Diagnosis.explain(Diagnosis.Phase.TLS,
                new SSLHandshakeException("PKIX path building failed")).title())
                .contains("not trusted");
    }
}
